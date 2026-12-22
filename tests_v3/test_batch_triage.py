"""Coverage triage: every candidate reaches the model; citations are checked per candidate; failures stay visible."""
from __future__ import annotations

import json
import re
import textwrap

from aegis.ir.models import Finding, Label
from aegis.triage.batch import BatchTriage, build_pack
from aegis.triage.policy import apply_policy

SRC = textwrap.dedent('''
    from flask import request

    def search(db):
        q = request.args["q"]
        return db.execute("SELECT * FROM t WHERE n = '" + q + "'")

    def health(db):
        table = "health"
        return db.execute("SELECT 1 FROM " + table)
''')


class _LLM:
    """Answers by id: the first candidate TP, the second FP citing its own function, the third FP with a bad ref."""
    def __init__(self):
        self.calls = 0

    def chat(self, system, user):
        self.calls += 1
        ids = re.findall(r"candidate id=(\S+)", user)
        refs = re.findall(r"\[code_slice @ ([^\]]+)\]", user)
        out = []
        for i, fid in enumerate(ids):
            if fid == "f1":
                out.append({"id": fid, "label": "true_positive", "confidence": 0.8, "reasoning": "q from request", "cited_refs": []})
            elif fid == "f2":
                own = [r for r in refs if r.endswith("-11") or ":8-" in r]
                out.append({"id": fid, "label": "false_positive", "confidence": 0.9, "reasoning": "constant table",
                            "cited_refs": own[:1]})
            else:
                out.append({"id": fid, "label": "false_positive", "confidence": 0.9, "reasoning": "x", "cited_refs": ["other.py:1-2"]})
            del i
        return json.dumps({"verdicts": out})


def _f(fid, line, file="app.py"):
    return Finding(id=fid, engine="semgrep", rule_id="sqli", cwe="CWE-89", severity="high", file=file, line=line, message="sql")


def test_every_candidate_gets_a_verdict_and_citations_are_checked(tmp_path):
    (tmp_path / "app.py").write_text(SRC, encoding="utf-8")
    fs = [_f("f1", 6), _f("f2", 10), _f("f3", 10)]
    llm = _LLM()
    out = BatchTriage(llm, tmp_path, size=8).run(fs, apply_policy, workers=1)
    labels = {f.id: v.label for f, v in out}
    assert llm.calls == 1                       # one call for three candidates
    assert labels == {"f1": Label.TP, "f2": Label.FP, "f3": Label.ABSTAIN}
    assert "ungrounded_fp_downgraded" in dict((f.id, v) for f, v in out)["f3"].policy_events
    assert [f.id for f, _ in out] == ["f1", "f2", "f3"]


def test_pack_has_enclosing_function_and_sink_line(tmp_path):
    (tmp_path / "app.py").write_text(SRC, encoding="utf-8")
    refs = build_pack(tmp_path, _f("x", 6)).refs()
    assert "app.py:4-6" in refs and "app.py:6-6" in refs


def test_non_python_file_gets_a_window(tmp_path):
    (tmp_path / "a.js").write_text("\n".join(f"line{i}" for i in range(1, 61)), encoding="utf-8")
    refs = build_pack(tmp_path, _f("j", 30, "a.js")).refs()
    assert "a.js:5-45" in refs


def test_model_failure_keeps_candidates_visible(tmp_path):
    (tmp_path / "app.py").write_text(SRC, encoding="utf-8")

    class Broken:
        def chat(self, s, u):
            raise RuntimeError("server down")

    out = BatchTriage(Broken(), tmp_path).run([_f("a", 6), _f("b", 10)], apply_policy, workers=2)
    assert all(v.label is Label.ABSTAIN for _, v in out)
