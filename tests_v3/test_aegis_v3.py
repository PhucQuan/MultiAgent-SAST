import json
from pathlib import Path

import yaml

from aegis.context.sca import Advisory, Retriever, parse_sbom, sca_findings
from aegis.detect.sarif import parse_sarif
from aegis.eval.metrics import score, split
from aegis.eval.run import run_strategies, to_markdown
from aegis.evidence.builder import build_evidence
from aegis.hunt.agent import HuntAgent
from aegis.ir.models import Finding, Label, TaintSpec, Verdict
from aegis.llm.client import ScriptedLLM, extract_json
from aegis.spec import call_edges, emitter, taint_labeler, verifier
from aegis.triage.policy import apply_policy
from aegis.triage.strategies.agent_tools import AgentWithTools, ToolBox
from aegis.triage.strategies.court import Court, WithAbstain
from aegis.triage.strategies.simple import NoTriage, SingleLLM, _single_system

APP = '''import os
import shlex

def run(cmd):
    os.system(cmd)

def safe(name):
    os.system("ls " + shlex.quote(name))

def handler(req):
    run(req.args["c"])
'''


def make_project(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    return tmp_path


def test_extract_json_fenced():
    assert extract_json('x ```json\n{"a": 1}\n``` y') == {"a": 1}
    assert extract_json("không có json") is None


def test_parse_sarif():
    doc = {"runs": [{"tool": {"driver": {"rules": [{"id": "r1", "properties": {"tags": ["CWE-78: OS Command"]}}]}},
                     "results": [{"ruleId": "r1", "level": "error", "message": {"text": "m"},
                                  "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                                                                       "region": {"startLine": 5}}}]}]}]}
    f = parse_sarif(doc, "semgrep")[0]
    assert (f.cwe, f.severity, f.file, f.line) == ("CWE-78", "high", "a.py", 5) and f.id


def test_evidence_has_slice_sanitizer_callers(tmp_path):
    root = make_project(tmp_path)
    f = Finding(engine="semgrep", rule_id="r", file="app.py", line=5, cwe="CWE-78")
    pack = build_evidence(f, root)
    kinds = {e.kind for e in pack.items}
    assert {"code_slice", "call_path"} <= kinds
    assert any("app.py:" in r for r in pack.refs())


def test_call_edges_grounding(tmp_path):
    (tmp_path / "a.py").write_text("class A:\n    def go(self): pass\nclass B:\n    def go(self): pass\n"
                                   "def f(x):\n    x.go()\n", encoding="utf-8")
    edges = call_edges.ambiguous_edges(tmp_path)
    assert any(e.source == "llm" and not e.resolved for e in edges)
    # LLM bịa thêm hàm không tồn tại -> bị loại
    llm = ScriptedLLM(lambda s, u: '{"resolved": ["a.py::go", "evil.py::go"]}')
    out = call_edges.resolve_with_llm(llm, tmp_path, edges)
    assert all(r == "a.py::go" for e in out for r in e.resolved)


def test_taint_labeler_grounding():
    llm = ScriptedLLM(lambda s, u: json.dumps({"sources": ["request.args.get", "ma_quai"],
                                               "sinks": ["os.system"], "sanitizers": ["shlex.quote"]}))
    spec = taint_labeler.label(llm, "CWE-78", ["request.args.get", "os.system", "shlex.quote"])
    assert "ma_quai" not in spec.sources and spec.sinks == ["os.system"]


def test_emitter_semgrep_and_codeql():
    spec = TaintSpec(cwe="CWE-78", sources=["request.args.get"], sinks=["os.system"], sanitizers=["shlex.quote"])
    rule = yaml.safe_load(emitter.to_semgrep_rule(spec))["rules"][0]
    assert rule["mode"] == "taint" and rule["pattern-sinks"][0]["pattern"] == "os.system(...)"
    assert "sinkModel" in emitter.to_codeql_mad(spec)


def test_spec_verifier_accepts_only_pos_hit_neg_miss():
    spec = TaintSpec(cwe="CWE-78", sources=["a"], sinks=["b"])
    llm = ScriptedLLM(lambda s, u: '{"positive":"POS","negative":"NEG"}')
    ok = verifier.verify(llm, spec, runner=lambda rule, code: code == "POS")
    bad = verifier.verify(llm, spec, runner=lambda rule, code: True)
    assert ok.verified and not bad.verified
    assert not verifier.verify(llm, TaintSpec(cwe="x"), runner=lambda r, c: True).verified


class FakeBackend:
    name = "fake"

    def __init__(self, ok_after=2, results=1):
        self.calls, self.ok_after, self.results = 0, ok_after, results

    def compile(self, q, lang):
        self.calls += 1
        return self.calls >= self.ok_after, "error: lỗi cú pháp"

    def run(self, q, lang, target):
        return [Finding(file="A.java", line=i + 1) for i in range(self.results)]


def _hunt_llm(s, u):
    if "giả thuyết" in s.lower() and "Trả JSON" in s:
        return '[{"cwe":"CWE-89","hypothesis":"h"}]'
    return "```ql\nselect 1\n```"


def test_hunt_compile_loop_and_stats():
    be = FakeBackend(ok_after=3)
    agent = HuntAgent(ScriptedLLM(_hunt_llm), be, max_fix=3)
    out = agent.hunt("tóm tắt", "/x")
    assert len(out) == 1 and out[0].origin == "hunt" and out[0].cwe == "CWE-89"
    assert agent.stats.fix_rounds == 2 and agent.stats.compiled == 1


def test_hunt_gives_up_and_rejects_broad():
    a = HuntAgent(ScriptedLLM(_hunt_llm), FakeBackend(ok_after=99), max_fix=1)
    assert a.hunt("x", "/x") == [] and a.stats.failed_compile == 1
    b = HuntAgent(ScriptedLLM(_hunt_llm), FakeBackend(ok_after=1, results=300), max_results=200)
    assert b.hunt("x", "/x") == [] and b.stats.rejected_too_broad == 1


def test_sca_reachability_filters_noise(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.1\nrequests==2.0\n", encoding="utf-8")
    (tmp_path / "m.py").write_text("import yaml\nyaml.load(open('x'))\n", encoding="utf-8")
    assert {d.name for d in parse_sbom(tmp_path)} == {"pyyaml", "requests"}
    advs = [Advisory("CVE-1", "pyyaml", ["yaml.load"], "CWE-502", "unsafe load"),
            Advisory("CVE-2", "requests", ["requests.Session.rebuild_auth"], "", "x")]
    reach, dropped = sca_findings(tmp_path, advs)
    assert [f.rule_id for f in reach] == ["CVE-1"] and [a.id for a in dropped] == ["CVE-2"]


def test_retriever():
    r = Retriever([("CWE-89", "SQL injection parameterized queries"), ("CWE-79", "cross site scripting escape html")])
    assert r.search("sql query injection")[0].ref == "CWE-89"


def test_ask_json_uses_structured_mode_when_available():
    from aegis.triage.base import ask_json

    class JsonModeLLM:
        def __init__(self):
            self.json_calls = 0

        def chat_json(self, system, user):
            self.json_calls += 1
            return '{"ok":true}'

        def chat(self, system, user):
            raise AssertionError("phải ưu tiên chế độ JSON có cấu trúc")

    llm = JsonModeLLM()
    assert ask_json(llm, "s", "u") == {"ok": True}
    assert llm.json_calls == 1


def _verdict_json(label, conf=0.9, refs=None):
    return json.dumps({"label": label, "confidence": conf, "reasoning": "r", "cited_refs": refs or []})


def test_s0_s1_and_policy_downgrades(tmp_path):
    root = make_project(tmp_path)
    f = Finding(engine="s", rule_id="r", file="app.py", line=5, severity="high")
    pack = build_evidence(f, root)
    ref = next(iter(pack.refs()))
    assert NoTriage().triage(f, pack).label is Label.TP

    good = SingleLLM(ScriptedLLM(lambda s, u: _verdict_json("false_positive", 0.9, [ref]))).triage(f, pack)
    assert apply_policy(good, f, pack, "research").label is Label.FP
    assert apply_policy(good, f, pack, "product").label is Label.ABSTAIN           # recall guard High
    fake = SingleLLM(ScriptedLLM(lambda s, u: _verdict_json("false_positive", 0.9, ["bịa.py:1-2"]))).triage(f, pack)
    assert "ungrounded_fp_downgraded" in apply_policy(fake, f, pack, "research").policy_events

    forged = fake.model_copy(update={"cited_refs": ["other.py:999"], "extra_refs": ["other.py:999"]})
    guarded = apply_policy(forged, f, pack, "research")
    assert guarded.label is Label.ABSTAIN
    assert "ungrounded_fp_downgraded" in guarded.policy_events
    junk = SingleLLM(ScriptedLLM(lambda s, u: "không phải json")).triage(f, pack)
    assert junk.label is Label.ABSTAIN                                                # fail-open
    assert good.llm_calls == 1 and good.prompt_tokens > 0

    replies = iter(["không phải json", _verdict_json("true_positive")])
    retried = SingleLLM(ScriptedLLM(lambda s, u: next(replies))).triage(f, pack)
    assert retried.label is Label.TP and retried.llm_calls == 2
    abstain = SingleLLM(ScriptedLLM(lambda s, u: _verdict_json("abstain"))).triage(f, pack)
    assert abstain.label is Label.ABSTAIN and abstain.llm_calls == 1


def test_targeted_triage_prompt_covers_control_flow_and_vulnerability_specific_checks():
    path_prompt = _single_system(Finding(engine="trace", file="app.py", line=1, cwe="CWE-22"))
    xpath_prompt = _single_system(Finding(engine="trace", file="app.py", line=1, cwe="CWE-643"))
    sql_prompt = _single_system(Finding(engine="semgrep", file="app.py", line=1, cwe="CWE-89"))

    assert "nhánh if/match" in path_prompt
    assert "điều kiện từ chối có return" in path_prompt
    assert "thư mục anh em" in path_prompt
    assert "không được giải mã" in xpath_prompt
    assert "không suy rộng kết luận này sang thư viện khác" in xpath_prompt.casefold()
    assert "nhánh if/match" not in sql_prompt


def test_court_transcript_and_abstain(tmp_path):
    root = make_project(tmp_path)
    f = Finding(engine="s", rule_id="r", file="app.py", line=5)
    pack = build_evidence(f, root)
    ref = next(iter(pack.refs()))

    def handler(system, user):
        if "Công tố viên" in system:
            return f'{{"argument":"tainted","cited_refs":["{ref}"]}}'
        if "Luật sư" in system:
            return f'{{"argument":"guard","cited_refs":["{ref}"],"found_mitigation":true}}'
        if "Phản biện" in system:
            return '{"argument":"rebut","cited_refs":[]}'
        return _verdict_json("false_positive", 0.6, [ref])

    court = Court(ScriptedLLM(handler), rounds=1)
    v = court.triage(f, pack)
    roles = [e["role"] for e in v.transcript]
    assert roles == ["prosecutor", "defense", "prosecutor_rebuttal", "defense_rebuttal"]
    assert v.llm_calls == 5 and v.label is Label.FP
    s4 = WithAbstain(Court(ScriptedLLM(handler)), tau=0.8).triage(f, pack)
    assert s4.label is Label.ABSTAIN and any(e.startswith("abstain_conf") for e in s4.policy_events)

    def missing_support(system, user):
        if "Luật sư" in system:
            assert "tainted" not in user
            return '{"role":"judge","argument":"guard","found_mitigation":true,"cited_refs":["other.py:999-1"]}'
        return handler(system, user)

    unsupported = Court(ScriptedLLM(missing_support), rounds=0).triage(f, pack)
    assert unsupported.label is Label.ABSTAIN
    assert unsupported.transcript[1]["role"] == "defense"
    assert "court:insufficient_evidence" in unsupported.policy_events


def test_agent_tools_collects_evidence_and_blocks_traversal(tmp_path):
    root = make_project(tmp_path)
    (tmp_path / "secret.txt").write_text("x", encoding="utf-8")
    f = Finding(engine="s", rule_id="r", file="app.py", line=5)
    pack = build_evidence(f, root)
    tb = ToolBox(root)
    assert tb.read_file("../../etc/passwd", 1, 5) is None
    assert tb.read_file("app.py", 1, 3).ref == "app.py:1-3"
    steps = iter(['{"action":"grep","pattern":"shlex"}',
                  '{"action":"final","label":"false_positive","confidence":0.9,"reasoning":"r","cited_refs":["app.py:2-2"]}'])
    agent = AgentWithTools(ScriptedLLM(lambda s, u: next(steps)), tb)
    v = agent.triage(f, pack)
    assert v.label is Label.FP and "app.py:2-2" in v.extra_refs
    assert apply_policy(v, f, pack, "research").label is Label.FP  # ref do tool thu thập được chấp nhận


def test_metrics_and_split():
    truth = {"a": True, "b": True, "c": False, "d": False}
    v = {i: Verdict(finding_id=i, label=lab) for i, lab in
         [("a", Label.TP), ("b", Label.FP), ("c", Label.FP), ("d", Label.ABSTAIN)]}
    s = score(truth, v)
    assert (s.tp, s.fn, s.tn, s.fp) == (1, 1, 1, 1)
    assert s.fp_reduction == 0.5 and s.recall_loss == 0.5 and s.abstain_rate == 0.25
    dev, test = split([str(i) for i in range(200)])
    assert set(dev).isdisjoint(test) and 30 < len(dev) < 90
    assert split([str(i) for i in range(200)]) == (dev, test)  # xác định


def test_eval_runner_end_to_end(tmp_path):
    root = make_project(tmp_path)
    f1 = Finding(engine="s", rule_id="r", file="app.py", line=5, severity="medium")
    f2 = Finding(engine="s", rule_id="r", file="app.py", line=9, severity="medium")
    truth = {f1.id: False, f2.id: True}

    def handler(system, user):
        ref = user.split("[code_slice @ ")[1].split("]")[0]
        return _verdict_json("false_positive" if "app.py:5" in user.split("\n")[1] or f":{f1.line}" in user.split("\n")[1]
                             else "true_positive", 0.9, [ref])

    res = run_strategies([f1, f2], truth, root, [NoTriage(), SingleLLM(ScriptedLLM(handler))],
                         mode="research", verdict_dir=tmp_path / "out")
    assert res["S0_none"].fp_reduction == 0 and res["S1_single"].fp_reduction == 1.0
    assert res["S1_single"].recall_loss == 0.0
    assert (tmp_path / "out" / "S1_single.json").exists()
    assert "S1_single" in to_markdown(res)


def test_extract_json_prefers_outermost_list():
    assert extract_json('[{"a": 1}, {"a": 2}]') == [{"a": 1}, {"a": 2}]
    assert extract_json('Kết quả: {"x": [1, 2]}') == {"x": [1, 2]}


def test_ref_grounding_accepts_subrange_rejects_outside():
    from aegis.triage.policy import ref_grounded
    valid = {"a.py:10-30", "agentgg:injection/x"}
    assert ref_grounded("a.py:12-14", valid) and ref_grounded("a.py:20", valid)
    assert ref_grounded("code_slice @ a.py:10-30", valid) and ref_grounded("agentgg:injection/x", valid)
    assert not ref_grounded("a.py:5-12", valid) and not ref_grounded("b.py:12", valid)
    assert not ref_grounded("a.py:999-1", valid)


def test_ask_json_unwraps_list():
    from aegis.triage.base import ask_json
    assert ask_json(ScriptedLLM(lambda s, u: '[{"a": 1}]'), "s", "u") == {"a": 1}
    assert ask_json(ScriptedLLM(lambda s, u: "[1, 2]"), "s", "u") is None


def test_cascade_only_escalates_uncertain_cases(tmp_path):
    from aegis.triage.strategies.cascade import Cascade

    class Fixed:
        def __init__(self, name, label, conf, tokens):
            self.name, self.label, self.conf, self.tokens = name, label, conf, tokens

        def triage(self, f, pack):
            return Verdict(finding_id=f.id, label=self.label, confidence=self.conf, strategy=self.name,
                           prompt_tokens=self.tokens, llm_calls=1)

    f = Finding(file="a.py", line=1)
    pack = build_evidence(f, make_project(tmp_path))
    court = Fixed("S3", Label.FP, 0.99, 1000)
    sure = Cascade(Fixed("S1", Label.TP, 0.95, 100), court, theta=0.9).triage(f, pack)
    assert sure.label is Label.TP and sure.llm_calls == 1 and "cascade:first_only" in sure.policy_events
    unsure = Cascade(Fixed("S1", Label.FP, 0.85, 100), court, theta=0.9).triage(f, pack)
    assert unsure.label is Label.FP and unsure.confidence == 0.99
    assert unsure.prompt_tokens == 1100 and unsure.llm_calls == 2 and "cascade:escalated" in unsure.policy_events
    failed = Cascade(Fixed("S1", Label.ABSTAIN, 0.0, 100), court, theta=0.9).triage(f, pack)
    assert "cascade:escalated" in failed.policy_events  # S1 không kết luận được => hỏi hội đồng


SLICE_SRC = '''import os
def handler(request):
    uid = request.args["id"]
    other = 5
    if not uid.isdigit():
        return "bad"
    q = "SELECT * FROM t WHERE id=" + uid
    cur.execute(q)
    return other
'''


def test_backward_slice_keeps_relevant_lines_and_guard():
    from aegis.evidence.slice import backward_slice
    r = backward_slice(SLICE_SRC, 8)
    assert set(r.lines) == {2, 3, 5, 6, 7, 8}          # không có dòng `other = 5`
    assert "dữ liệu từ người dùng" in r.notes[3] and r.notes[5] == "kiểm tra biến"
    assert backward_slice("def f(:", 1) is None          # code lỗi cú pháp không làm hỏng pipeline


def test_dataflow_evidence_is_optional(tmp_path):
    (tmp_path / "app.py").write_text(SLICE_SRC, encoding="utf-8")
    f = Finding(file="app.py", line=8)
    assert not any(e.kind == "dataflow" for e in build_evidence(f, tmp_path).items)
    assert any(e.kind == "dataflow" for e in build_evidence(f, tmp_path, dataflow=True).items)


def test_salvage_label_from_truncated_answer_but_not_from_thinking():
    from aegis.triage.base import ask_json
    cut = '{"label": "false_positive", "confidence": 0.9, "cited_refs": ["app.py:3-5"], "reasoning": "bị cắt giữa chừ'
    d = ask_json(ScriptedLLM(lambda s, u: cut), "s", "u")
    assert d["label"] == "false_positive" and d["cited_refs"] == ["app.py:3-5"]
    assert ask_json(ScriptedLLM(lambda s, u: '<think>có thể "label": "false_positive" nhưng chưa chắc'), "s", "u") is None


def test_s2_new_tools(tmp_path):
    (tmp_path / "app.py").write_text(SLICE_SRC + "\ndef main(r):\n    return handler(r)\n", encoding="utf-8")
    tb = ToolBox(tmp_path)
    assert tb.slice("app.py", 8).kind == "dataflow"
    assert tb.callers("handler").content.startswith("app.py:")
    assert "def handler" in tb.function("app.py", "handler").content
    assert tb.function("../x.py", "handler") is None and tb.slice("../x.py", 1) is None


def test_evidence_refuses_paths_outside_project(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "ok.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    (tmp_path / "secret.py").write_text("TOKEN = 'abc'\n", encoding="utf-8")
    assert build_evidence(Finding(file="ok.py", line=1), proj).items
    assert build_evidence(Finding(file="../secret.py", line=1), proj).items == []
    assert build_evidence(Finding(file=str(tmp_path / "secret.py"), line=1), proj).items == []   # đường dẫn tuyệt đối ngoài dự án
    assert build_evidence(Finding(file=str(proj / "ok.py"), line=1), proj).items                 # tuyệt đối nhưng nằm trong dự án


def test_sbom_survives_odd_input(tmp_path):
    (tmp_path / "requirements.txt").write_text("# note\n-r other.txt\ngit+https://x/y.git\nPyYAML==5.1\nMy_Pkg>=1\n", encoding="utf-8")
    (tmp_path / "package.json").write_text("{ không phải json", encoding="utf-8")
    names = {d.name for d in parse_sbom(tmp_path)}
    assert names == {"pyyaml", "my-pkg"}


def test_llm_client_does_not_cache_truncated_answers(tmp_path):
    from types import SimpleNamespace as NS

    from aegis.llm.client import OpenAICompatLLM

    replies = iter([("cắt cụt", "length"), ("đầy đủ", "stop")])

    def create(**kw):
        text, why = next(replies)
        return NS(choices=[NS(message=NS(content=text), finish_reason=why)], usage=NS(prompt_tokens=10, completion_tokens=5))

    llm = OpenAICompatLLM("m", base_url="http://127.0.0.1:9", api_key="k", cache_dir=tmp_path / "c")
    llm.client = NS(chat=NS(completions=NS(create=create)))
    assert llm.chat("s", "u") == "cắt cụt" and not list((tmp_path / "c").glob("*.json"))
    assert llm.chat("s", "u") == "đầy đủ" and len(list((tmp_path / "c").glob("*.json"))) == 1
    assert llm.chat("s", "u") == "đầy đủ" and llm.usage.cache_hits == 1 and llm.usage.calls == 2


def test_llm_errors_redact_api_keys():
    from types import SimpleNamespace as NS

    from aegis.llm.client import _retry_delay, _safe_error_message

    message = _safe_error_message(RuntimeError("throttled api_key: secret-token-123456789"), "secret-token-123456789")
    assert "secret-token-123456789" not in message
    assert "[REDACTED]" in message
    rate_limit = NS(status_code=429, response=NS(headers={"retry-after": "2.5"}))
    assert _retry_delay(rate_limit, 0) == 2.5


def test_benchmark_route_selection_does_not_read_expected_cwe():
    from types import SimpleNamespace as NS

    from scripts.run_trace_e2e import select_best_routes

    lower = NS(file="testcode/BenchmarkTest00001.py", cwe="CWE-79", score=1.0)
    higher = NS(file="testcode/BenchmarkTest00001.py", cwe="CWE-22", score=3.0)
    chosen = select_best_routes([lower, higher], {"BenchmarkTest00001"})
    assert chosen["BenchmarkTest00001"] is higher


def test_benchmark_route_selection_per_cwe_keeps_each_type():
    from types import SimpleNamespace as NS

    from scripts.run_trace_e2e import select_best_routes

    a = NS(file="testcode/BenchmarkTest00001.py", cwe="CWE-79", score=1.0)
    b = NS(file="testcode/BenchmarkTest00001.py", cwe="CWE-22", score=3.0)
    c = NS(file="testcode/BenchmarkTest00001.py", cwe="CWE-22", score=2.0)
    chosen = select_best_routes([a, b, c], {"BenchmarkTest00001"}, per_cwe=True)
    assert sorted(map(id, chosen.values())) == sorted([id(a), id(b)])


def test_package_entrypoint_imports():
    import importlib

    assert hasattr(importlib.import_module("aegis.cli"), "main")


def test_workdir_redirects_cache_and_temp(tmp_path, monkeypatch):
    import os
    import tempfile

    from aegis import workdir

    monkeypatch.setattr(tempfile, "tempdir", tempfile.tempdir)       # khôi phục sau test
    for k in ("TMP", "TEMP", "TMPDIR"):
        monkeypatch.setenv(k, os.environ.get(k, ""))
    monkeypatch.delenv("AEGIS_WORK", raising=False)
    monkeypatch.chdir(tmp_path)
    assert workdir.configured() is None and workdir.cache_dir() == Path(".aegis_cache/llm") and workdir.apply() is None
    monkeypatch.setenv("AEGIS_WORK", str(tmp_path / "work"))
    assert workdir.cache_dir() == tmp_path / "work" / "llm_cache"
    assert workdir.apply() == tmp_path / "work" and os.environ["TEMP"] == str(tmp_path / "work" / "tmp")
    assert tempfile.gettempdir() == str(tmp_path / "work" / "tmp")


def test_llm_answer_survives_cache_write_failure(tmp_path, monkeypatch):
    from types import SimpleNamespace as NS

    from aegis.llm.client import OpenAICompatLLM

    def create(**kw):
        return NS(choices=[NS(message=NS(content="ok"), finish_reason="stop")], usage=NS(prompt_tokens=1, completion_tokens=1))

    llm = OpenAICompatLLM("m", base_url="http://127.0.0.1:9", api_key="k", cache_dir=tmp_path / "c")
    llm.client = NS(chat=NS(completions=NS(create=create)))

    def boom(self, *a, **k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "write_text", boom)
    assert llm.chat("s", "u") == "ok"          # ghi đệm hỏng nhưng câu trả lời không bị mất
    monkeypatch.undo()
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    assert OpenAICompatLLM("m", base_url="http://127.0.0.1:9", api_key="k", cache_dir=blocker / "sub").cache_dir is None


def test_pipeline_normalizes_finding_paths_relative_to_root(tmp_path):
    from aegis.pipeline import _dedupe, _relative_to

    (tmp_path / "pkg").mkdir()
    absolute = str(tmp_path / "pkg" / "a.py")
    assert _relative_to(tmp_path, absolute) == "pkg/a.py"
    assert _relative_to(tmp_path, "pkg" + chr(92) + "a.py") == "pkg/a.py"
    from aegis.ir.models import Finding

    a = Finding(engine="semgrep", rule_id="r", cwe="CWE-78", file=_relative_to(tmp_path, absolute), line=5, message="m", origin="detector")
    b = Finding(engine="trace", rule_id="t", cwe="CWE-78", file="pkg/a.py", line=5, message="m", origin="trace")
    assert len(_dedupe([a, b])) == 1


def test_dedupe_prefers_trace_finding_on_collision():
    from aegis.ir.models import Finding
    from aegis.pipeline import _dedupe

    a = Finding(engine="semgrep", rule_id="r", cwe="CWE-78", file="a.py", line=5, message="m", origin="detector")
    b = Finding(engine="trace", rule_id="t", cwe="CWE-78", file="a.py", line=5, message="m", origin="trace")
    out = _dedupe([a, b])
    assert len(out) == 1 and out[0].origin == "trace"
    assert _dedupe([b, a])[0].origin == "trace"


def test_token_scope_counts_triage_inside_benchmark_case():
    """Bộ chạy benchmark mở một phép đo cho mỗi ca; triage bên trong mở phép đo riêng. Token phải cộng lên cả hai."""
    from aegis.ir.models import Evidence, EvidencePack, Finding
    from aegis.llm.client import ScriptedLLM, begin_scope
    from aegis.triage.strategies.simple import SingleLLM

    llm = ScriptedLLM(lambda s, u: '{"label":"true_positive","confidence":0.9,"reasoning":"x","cited_refs":["a.py:1-2"]}')
    f = Finding(engine="t", rule_id="r", cwe="CWE-78", file="a.py", line=1, severity="high", message="m")
    pack = EvidencePack(finding_id=f.id, items=[Evidence(kind="code_slice", ref="a.py:1-2", content="1: os.system(x)")])
    outer = begin_scope()
    v1 = SingleLLM(llm).triage(f, pack)
    v2 = SingleLLM(llm).triage(f, pack)
    assert v1.llm_calls == 1 and v2.llm_calls == 1
    assert outer.calls == 2 and outer.prompt_tokens == v1.prompt_tokens + v2.prompt_tokens > 0
    fresh = begin_scope()  # ca benchmark tiếp theo bắt đầu lại từ 0
    assert fresh.calls == 0


def test_output_language_is_opt_in(monkeypatch):
    """Benchmarks leave AEGIS_OUTPUT_LANGUAGE unset, so prompts (and their cache keys) stay byte-for-byte the same."""
    from aegis.llm.client import with_output_language

    monkeypatch.delenv("AEGIS_OUTPUT_LANGUAGE", raising=False)
    assert with_output_language("SYS") == "SYS"
    monkeypatch.setenv("AEGIS_OUTPUT_LANGUAGE", "English")
    out = with_output_language("SYS")
    assert out.startswith("SYS") and "in English" in out and "user's own language" in out
