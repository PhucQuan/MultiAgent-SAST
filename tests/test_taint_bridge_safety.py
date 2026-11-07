"""Hồi quy an toàn cho Semgrep -> DFG bridge."""

from aegis_sast.core.models import Severity, TriageStatus
from aegis_sast.integrations.semgrep_runner import SemgrepMatch
from aegis_sast.integrations.taint_bridge import TaintBridge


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
