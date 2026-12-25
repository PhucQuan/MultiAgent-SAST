"""Giảm false positive: gộp cảnh báo trùng, ý kiến độc lập thứ hai và luật gộp phiếu."""
import json
import re

import pytest

from aegis.detect.merge import merge_same_sink
from aegis.ir.models import Evidence, EvidencePack, Finding, Label, Verdict
from aegis.trace import Surface
from aegis.trace.routes import generate_routes
from aegis.triage.second_opinion import CallerIndex, SecondOpinion, build_pack


def _f(fid="f", line=6, sev="medium", cwe="CWE-89", rule="r", engine="semgrep"):
    return Finding(id=fid, rule_id=rule, cwe=cwe, message="m", file="app.py", line=line, engine=engine, severity=sev)


# ---- gộp trùng ----------------------------------------------------------------------------------------
def test_same_sink_from_three_engines_becomes_one_finding():
    group = [_f("b", 9, "low", "CWE-78", "B102", "bandit"), _f("s", 9, "critical", "CWE-95", "exec-detected"),
             _f("t", 9, "medium", "CWE-94", "trace.CWE-94", "trace")]
    kept, also = merge_same_sink(group, lambda f: 0 if f.engine == "trace" else 1)
    assert [f.id for f in kept] == ["t"] and kept[0].severity == "critical"      # không hạ thấp rủi ro khi gộp
    assert also == {"t": ["B102", "exec-detected"]}


def test_different_weaknesses_on_one_line_stay_separate():
    kept, also = merge_same_sink([_f("a", 9, cwe="CWE-89"), _f("b", 9, cwe="CWE-79"), _f("c", 10, cwe="CWE-89")], lambda f: 0)
    assert len(kept) == 3 and not also


# ---- luật gộp phiếu -----------------------------------------------------------------------------------
@pytest.fixture
def root(tmp_path):
    (tmp_path / "app.py").write_text(
        "import db\n\n\ndef load(key):\n    # look a row up\n    return db.run('select ' + key)\n\n\n"
        "def job():\n    return load('fixed')\n", encoding="utf-8")
    return tmp_path


class Vote:
    def __init__(self, label, grounded=True):
        self.label, self.grounded, self.prompts = label, grounded, []

    def chat(self, system, user):
        self.prompts.append(user)
        ref = re.search(r"\[code_slice @ ([^\]]+)\]", user)[1] if self.grounded else "other.py:1-3"
        ids = re.findall(r"candidate id=(\S+)", user)
        return json.dumps({"verdicts": [{"id": i, "label": self.label, "confidence": 0.9, "reasoning": "second", "cited_refs": [ref]}
                                        for i in ids]})


REFUSED = ["batch:8", "ungrounded_fp_downgraded"]


def _run(root, llm, sev="medium", events=(), strategy="S1", label=Label.ABSTAIN, tiebreaker=None):
    f = _f(sev=sev)
    first = Verdict(finding_id="f", label=label, reasoning="FIRST-ANSWER", strategy=strategy, policy_events=list(events))
    so = SecondOpinion(llm, root, Surface(root), tiebreaker=tiebreaker)
    ((_, v),), stats = so.run([(f, first)], {}, workers=1)
    return v, stats


@pytest.mark.parametrize("sev,events,vote,grounded,expected,event", [
    ("high", REFUSED, "false_positive", True, Label.FP, "consensus:false_positive"),
    ("high", [], "false_positive", True, Label.ABSTAIN, "second_opinion:undecided"),      # một phiếu không loại được High
    ("medium", [], "false_positive", True, Label.FP, "second_opinion:false_positive"),
    ("medium", REFUSED, "false_positive", False, Label.ABSTAIN, "second_opinion:undecided"),   # trích dẫn bịa
    ("medium", [], "true_positive", True, Label.TP, "second_opinion:true_positive"),
    ("medium", REFUSED, "abstain", True, Label.ABSTAIN, "second_opinion:undecided"),
    ("medium", REFUSED, "true_positive", True, Label.TP, "disagreement:kept"),
])
def test_votes_are_combined_by_code(root, sev, events, vote, grounded, expected, event):
    v, _ = _run(root, Vote(vote, grounded), sev, events)
    assert v.label is expected and v.policy_events[-1] == event


def test_second_reviewer_never_sees_the_first_answer_but_sees_callers(root):
    llm = Vote("abstain")
    _run(root, llm, events=REFUSED)
    assert "FIRST-ANSWER" not in llm.prompts[0]
    assert "load('fixed')" in llm.prompts[0] and "[caller @ app.py:9-10]" in llm.prompts[0]


def test_failed_call_or_already_decided_finding_is_never_dismissed(root):
    class Broken:
        def chat(self, s, u):
            raise RuntimeError("down")
    v, _ = _run(root, Broken(), events=REFUSED)
    assert v.label is Label.ABSTAIN
    llm = Vote("false_positive")
    for kw in ({"label": Label.TP}, {"strategy": "budget_defer"}, {"strategy": "S0_none"}):
        v, stats = _run(root, llm, **kw)
        assert v.label is not Label.FP and stats["reviewed"] == 0
    assert not llm.prompts


@pytest.mark.parametrize("label,ref,expected,event", [
    (Label.FP, "app.py:4-6", Label.FP, "tiebreak:false_positive"),
    (Label.FP, "ghost.py:1-2", Label.TP, "tiebreak:undecided"),
    (Label.TP, "app.py:4-6", Label.TP, "tiebreak:true_positive"),
])
def test_third_agent_settles_a_disagreement(root, label, ref, expected, event):
    class Third:
        def triage(self, f, pack):
            pack.items.append(Evidence(kind="tool", ref="app.py:4-6", content="read by a tool"))
            return Verdict(finding_id=f.id, label=label, cited_refs=[ref], reasoning="third")
    v, stats = _run(root, Vote("true_positive"), events=REFUSED, tiebreaker=Third())
    assert v.label is expected and v.policy_events[-1] == event and stats["disagreements"] == 1


def test_pack_keeps_what_the_first_reviewer_saw(root):
    base = EvidencePack(finding_id="f", items=[Evidence(kind="definition", ref="cfg.py:1-2", content="X = 1")])
    pack = build_pack(root, _f(), CallerIndex(Surface(root)), base)
    assert "cfg.py:1-2" in pack.refs() and any(e.kind == "caller" for e in pack.items)


# ---- luật detector ------------------------------------------------------------------------------------
def _cwes(tmp_path, code):
    (tmp_path / "v.py").write_text(code, encoding="utf-8")
    return {(r.cwe, r.line) for r in generate_routes(Surface(tmp_path))}


def test_only_html_answers_are_xss(tmp_path):
    found = _cwes(tmp_path, """from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
app = FastAPI()
@app.get('/a')
def a(request: Request):
    return HTMLResponse('<b>' + request.query_params['q'])
@app.get('/b')
def b(request: Request):
    return Response(request.query_params['q'], media_type='text/plain')
""")
    lines = {line for cwe, line in found if cwe == "CWE-79"}
    assert 6 in lines and 9 not in lines


def test_function_taking_a_non_http_request_is_not_an_html_answer(tmp_path):
    assert not {c for c, _ in _cwes(tmp_path, "def wrap(request, handler):\n    return handler(request)\n") if c == "CWE-79"}


def test_redirect_to_fixed_path_is_safe_but_double_slash_is_not(tmp_path):
    found = _cwes(tmp_path, """from flask import Flask, redirect, request
app = Flask(__name__)
@app.route('/a')
def a():
    return redirect('/items/' + request.args['q'])
@app.route('/b')
def b():
    return redirect('/' + request.args['q'])
@app.route('/c')
def c():
    return redirect(request.args['q'])
""")
    assert {line for cwe, line in found if cwe == "CWE-601"} == {8, 11}


def test_extra_arguments_of_a_fixed_module_are_not_command_injection(tmp_path):
    found = _cwes(tmp_path, """import subprocess, sys
from flask import Flask, request
app = Flask(__name__)
@app.route('/a')
def a():
    x = request.args.getlist('x')
    subprocess.run([sys.executable, '-m', 'pkg', *x])
    subprocess.run(['sh', '-c', *x])
    subprocess.run([sys.executable, *x])
    return ''
""")
    assert {line for cwe, line in found if cwe == "CWE-78"} == {8, 9}


def test_semgrep_gets_more_time_on_large_repositories():
    from aegis.web.scan_service import semgrep_timeout
    assert semgrep_timeout(10) == 605 and semgrep_timeout(2723) > 1900 and semgrep_timeout(10**6) == 3600
