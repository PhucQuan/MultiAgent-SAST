"""Hồi quy an toàn cho Semgrep -> DFG bridge."""

from aegis_sast.core.models import Severity, TriageStatus
from aegis_sast.integrations.semgrep_runner import SemgrepMatch
from aegis_sast.integrations.taint_bridge import TaintBridge
from aegis_sast.core.models import VulnerabilityType


def test_missing_dfg_trace_never_suppresses_a_semgrep_finding():
    """Không truy vết được không phải là bằng chứng code an toàn."""
    match = SemgrepMatch(
        check_id="python.lang.security.audit.subprocess-shell-true",
        file_path="missing.py",
        line=2,
        col=1,
        end_line=2,
        end_col=40,
        message="Dangerous shell invocation",
        severity=Severity.HIGH,
        metadata={"cwe": ["CWE-78"]},
        code_snippet="subprocess.run(user, shell=True)",
        fingerprint="missing-dfg-command-injection",
        language="python",
    )

    finding = TaintBridge()._bridge_single_match(
        match=match,
        graph=None,
        source_lines=["user = input()", "subprocess.run(user, shell=True)"],
    )

    assert finding is not None
    assert finding.triage_status is TriageStatus.NEEDS_REVIEW
    assert finding.metadata["dfg_trace_success"] is False
    assert finding.metadata["untrusted_source_status"] == "unknown"
    assert finding.evidence.metadata["untrusted_source_status"] == "unknown"


def test_guard_or_unverified_trace_does_not_hide_warning(tmp_path):
    from aegis_sast.analysis.python_flow_graph import PythonFlowGraphBuilder
    path = tmp_path / "app.py"
    code = ("import os\n"
            "def handle(request):\n"
            "    value = request.args.get('name')\n"
            "    if value.startswith('safe'):\n"
            "        pass\n"
            "    os.system(value)\n")
    path.write_text(code, encoding="utf-8")
    graph = PythonFlowGraphBuilder(path, code).build()
    match = SemgrepMatch(check_id="python.command-injection", file_path=str(path),
        line=6, col=1, end_line=6, end_col=30, message="Command injection",
        severity=Severity.HIGH, metadata={"cwe": ["CWE-78"]},
        code_snippet="os.system(value)", fingerprint="guard-case", language="python")
    finding = TaintBridge()._bridge_single_match(match=match, graph=graph, source_lines=code.splitlines())
    assert finding is not None
    assert finding.triage_status is not TriageStatus.SUPPRESSED
    assert "Marked as SUPPRESSED" not in finding.explanation


def test_cwe_matching_uses_complete_ids_not_prefixes():
    bridge = TaintBridge()
    assert bridge._map_cwe_to_vuln_type(["CWE-79: XSS"], "rule") is VulnerabilityType.XSS
    assert bridge._map_cwe_to_vuln_type(["CWE-798: credentials"], "rule") is None
    assert bridge._map_cwe_to_vuln_type(["CWE-780: other"], "rule") is None
    assert bridge._map_cwe_to_vuln_type(["CWE-614: cookie"], "rule") is VulnerabilityType.INSECURE_COOKIE
    assert bridge._map_cwe_to_vuln_type(["CWE-327: crypto"], "insecure-hash-md5") is VulnerabilityType.WEAK_HASH
    assert bridge._map_cwe_to_vuln_type(["CWE-327: crypto"], "weak-cipher") is None


def test_semgrep_technology_list_is_not_treated_as_language(tmp_path):
    path = tmp_path / "app.py"
    match = SemgrepMatch(check_id="python.command-injection", file_path=str(path),
        line=1, col=1, end_line=1, end_col=10, message="Command injection",
        severity=Severity.HIGH, metadata={"cwe": ["CWE-78"]},
        code_snippet="os.system(x)", fingerprint="language-case", language="['python', 'flask']")
    finding = TaintBridge()._bridge_single_match(match=match, graph=None, source_lines=["os.system(x)"])
    assert finding.language == "python"
