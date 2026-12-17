import json
from pathlib import Path

import pytest

from aegis.eval.owasp import build_cases, load_expected, stratified
from aegis.ir.models import Finding, Label, Verdict
from aegis.knowledge.agentgg import DEFAULT_HOME, AgentGGKnowledge
from aegis.llm.client import ScriptedLLM, load_env
from aegis.pipeline import Config, Pipeline
from aegis.report import to_markdown, to_sarif, write_all
from aegis.triage.strategies.court import Court
from aegis.triage.strategies.simple import NoTriage
from aegis.witness.shannon import match_findings, parse_report, promote

ROOT = Path(__file__).resolve().parents[1]
needs_agentgg = pytest.mark.skipif(not DEFAULT_HOME.is_dir(), reason="AgentGG không có trong repo")


@needs_agentgg
def test_agentgg_loads_and_matches_playbook():
    k = AgentGGKnowledge()
    assert len(k) > 200
    f = Finding(file="a.py", line=1, rule_id="python.subprocess-shell-true",
                message="subprocess call with shell=True command injection", cwe="CWE-78")
    ev = k.evidence(f, k=1, language="python")
    assert ev and ev[0].kind == "doc" and ev[0].ref.startswith("agentgg:")


@needs_agentgg
def test_agentgg_regex_lane_finds_os_system(tmp_path):
    (tmp_path / "x.py").write_text("import os\nos.system('ls ' + user)\n", encoding="utf-8")
    hits = AgentGGKnowledge().regex_scan(tmp_path)
    assert any(h.engine == "agentgg" and h.file == "x.py" for h in hits)


def test_shannon_parse_and_match_on_sample_report():
    md = (ROOT / "integrations/shannon/sample-reports/shannon-report-crapi.md")
    if not md.exists():
        pytest.skip("sample report không có")
    ex = parse_report(md.read_text(encoding="utf-8"))
    assert any(e.family == "INJ" for e in ex)
    f = Finding(file="workshop/api/shop/apply_coupon.py", line=10, cwe="CWE-89", message="sql coupon_code")
    matched = match_findings([f], ex)
    assert f.id in matched
    v = promote(Verdict(finding_id=f.id, label=Label.FP, confidence=0.9), matched[f.id])
    assert v.label is Label.TP and any(e.startswith("shannon_confirmed") for e in v.policy_events)


class FakeDetector:
    name = "fake"

    def run(self, target):
        return [Finding(engine="fake", rule_id="r", file="app.py", line=4, cwe="CWE-78", severity="high"),
                Finding(engine="fake", rule_id="r", file="app.py", line=4, cwe="CWE-78", severity="high")]


def test_pipeline_end_to_end_with_reports(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("import os\n\ndef f(req):\n    os.system(req.args['c'])\n", encoding="utf-8")
    pipe = Pipeline(NoTriage(), Config(agentgg_playbooks=False, workers=2), detectors=[FakeDetector()])
    res = pipe.run(proj)
    assert res.stats["findings"] == 1  # dedupe giữa engine
    paths = write_all(res.items, tmp_path / "out")
    sarif = json.loads(Path(paths["sarif"]).read_text(encoding="utf-8"))
    details = sarif["runs"][0]["results"][0]["properties"]["aegis"]
    assert sarif["version"] == "2.1.0" and details["verdict"] == "abstain" and details["confidence"] is None
    report = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert report[0]["verdict"]["label"] == "abstain" and report[0]["verdict"]["confidence"] is None
    assert "needs human review (abstain) **1**" in Path(paths["md"]).read_text(encoding="utf-8")


def test_pipeline_combines_route_proposal_s1_and_path_verification(tmp_path):
    from aegis.triage.strategies.simple import SingleLLM

    project = tmp_path / "integrated"
    project.mkdir()
    (project / "util.py").write_text(
        "import subprocess\ndef go(cmd):\n    subprocess.run(cmd, shell=True)\n", encoding="utf-8")
    (project / "app.py").write_text(
        "from flask import request\nfrom util import go\ndef init(app):\n"
        "    @app.route('/x')\n    def h():\n"
        "        p = request.args.get('q')\n        c = 'echo ' + p\n"
        "        go(c)\n        return ''\n", encoding="utf-8")

    class EmptyDetector:
        name = "empty"

        def run(self, target):
            return []

    def reply(system, user):
        if "đường đi của dữ liệu" in system:
            return ('{"hops":[{"file":"app.py","line":6},{"file":"app.py","line":7},'
                    '{"file":"app.py","line":8},{"file":"util.py","line":3}]}')
        return '{"label":"true_positive","confidence":0.9,"reasoning":"evidence","cited_refs":[]}'

    llm = ScriptedLLM(reply)
    result = Pipeline(
        SingleLLM(llm),
        Config(agentgg_playbooks=False, trace_routes=True, verify_paths=True, mode="research"),
        llm=llm,
        detectors=[EmptyDetector()],
    ).run(project)

    assert result.stats["trace_routes"]["candidates"] > 0
    assert len(result.items) == 1
    assert result.items[0][1].strategy == "verified(S1_single)"
    assert "path_ok" in result.items[0][1].policy_events


def test_pipeline_fail_open_and_fp_suppression_in_sarif(tmp_path):
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "app.py").write_text("import os\nos.system('ls')\n", encoding="utf-8")
    pipe = Pipeline(Court(ScriptedLLM(lambda s, u: "hỏng")), Config(agentgg_playbooks=False), detectors=[FakeDetector()])
    res = pipe.run(proj)
    assert all(v.label is Label.ABSTAIN for _, v in res.items)  # LLM hỏng => không suppress
    f = Finding(file="a.py", line=1)
    v = Verdict(finding_id=f.id, label=Label.FP, reasoning="constant", cited_refs=["a.py:1-3"])
    assert "suppressions" in to_sarif([(f, v)])["runs"][0]["results"][0]
    assert "dropped (FP) **1**" in to_markdown([(f, v)])


def test_load_env_last_wins(tmp_path):
    (tmp_path / ".env").write_text("OPENAI_COMPATIBLE_MODEL=a\n", encoding="utf-8")
    (tmp_path / ".env.local").write_text("OPENAI_COMPATIBLE_MODEL=b\n# C=1\n", encoding="utf-8")
    assert load_env(str(tmp_path / ".env"), str(tmp_path / ".env.local"))["OPENAI_COMPATIBLE_MODEL"] == "b"


def test_owasp_case_building(tmp_path):
    csv_path = tmp_path / "expectedresults-0.1.csv"
    csv_path.write_text("# test name, category, real vulnerability, cwe\n"
                        "BenchmarkTest00001,cmdi,true,78\nBenchmarkTest00002,cmdi,false,78\n"
                        "BenchmarkTest00003,cmdi,true,78\n", encoding="utf-8")
    sar = {"runs": [{"tool": {"driver": {"rules": [{"id": "r", "properties": {"tags": ["CWE-78"]}},
                                                    {"id": "q", "properties": {"tags": ["CWE-22"]}}]}},
                     "results": [
                         {"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "D:\\x\\BenchmarkTest00001.py"}, "region": {"startLine": 3}}}]},
                         {"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "D:\\x\\BenchmarkTest00001.py"}, "region": {"startLine": 9}}}]},
                         {"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "D:\\x\\BenchmarkTest00002.py"}, "region": {"startLine": 3}}}]},
                         {"ruleId": "q", "message": {"text": "m"}, "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "D:\\x\\BenchmarkTest00003.py"}, "region": {"startLine": 3}}}]}]}]}
    sp = tmp_path / "s.sarif"
    sp.write_text(json.dumps(sar), encoding="utf-8")
    findings, truth, missed, cat = build_cases(sp, load_expected(csv_path))
    assert sorted(truth) == ["BenchmarkTest00001:CWE-78", "BenchmarkTest00002:CWE-78"]  # dedupe + lọc sai CWE
    assert truth["BenchmarkTest00001:CWE-78"] is True and truth["BenchmarkTest00002:CWE-78"] is False
    assert missed == 1  # Test00003 là lỗ hổng thật mà detector không bắt đúng CWE
    assert len(stratified(findings, cat, truth, 1)) >= 1


def test_scan_reports_missing_directory_clearly(tmp_path, capsys):
    from aegis.cli import main

    with pytest.raises(FileNotFoundError):
        Pipeline(NoTriage(), Config(agentgg_playbooks=False), detectors=[FakeDetector()]).run(tmp_path / "khong-co")
    assert main(["scan", str(tmp_path / "khong-co"), "--strategy", "S0"]) == 2
    assert "does not exist" in capsys.readouterr().err


def test_semgrep_empty_output_gives_actionable_error(monkeypatch, tmp_path):
    import subprocess
    from types import SimpleNamespace

    from aegis.detect import semgrep as sg

    monkeypatch.setattr(sg.shutil, "which", lambda _: "semgrep")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(stdout="", stderr="", returncode=2))
    with pytest.raises(sg.BackendUnavailable) as e:
        sg.SemgrepDetector().run(str(tmp_path))
    assert "code 2" in str(e.value) and "target path" in str(e.value)


def test_pipeline_java_routes_rule_verdicts_and_llm_for_flow(tmp_path):
    """Lệnh quét Java: luật quyết thuật toán băm (MD5 yếu, SHA-256 an toàn), mô hình chỉ xử lý tuyến có luồng dữ liệu."""
    from aegis.triage.strategies.simple import SingleLLM

    project = tmp_path / "javaproj"
    project.mkdir()
    (project / "A.java").write_text(
        "public class A { void m(HttpServletRequest request) throws Exception {\n"
        'String p = request.getParameter("x");\n'
        'Runtime.getRuntime().exec("ls " + p);\n'
        'java.security.MessageDigest a = java.security.MessageDigest.getInstance("MD5");\n'
        'java.security.MessageDigest b = java.security.MessageDigest.getInstance("SHA-256");\n'
        "} }\n", encoding="utf-8")

    class EmptyDetector:
        name = "empty"

        def run(self, target):
            return []

    calls = []

    def reply(system, user):
        calls.append(user)
        return '{"label":"true_positive","confidence":0.9,"reasoning":"evidence","cited_refs":[]}'

    result = Pipeline(SingleLLM(ScriptedLLM(reply)),
                      Config(agentgg_playbooks=False, trace_routes=True, language="java", mode="research"),
                      llm=ScriptedLLM(reply), detectors=[EmptyDetector()]).run(project)
    (cmd,) = [v for f, v in result.items if f.cwe == "CWE-78"]
    assert cmd.label is Label.TP and not cmd.strategy.startswith("rule_")   # tuyến có luồng dữ liệu do mô hình quyết
    rule = [(f.cwe, v.label) for f, v in result.items if v.strategy.startswith("rule_")]
    assert sorted(ln.value for c, ln in rule if c == "CWE-328") == ["false_positive", "true_positive"]
    assert len(calls) == 1            # chỉ tuyến exec có luồng dữ liệu mới gọi mô hình
    assert result.stats["trace_routes"]["language"] == "java"
