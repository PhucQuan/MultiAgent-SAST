"""Kiểm thử contract nối pipeline chính với AITriageService."""

from datetime import datetime
from pathlib import Path

from aegis_sast.ai.adapter import apply_verdict, to_multi_agent_finding
from aegis_sast.ai.contracts import (
    RecommendedAction,
    TriageStatus as AITriageStatus,
    TriageVerdict,
)
from aegis_sast.core.models import (
    CodeLocation,
    DataFlowPath,
    ScanResult,
    Severity,
    TaintSink,
    TaintSource,
    TriageStatus,
    Vulnerability,
    VulnerabilityType,
)
from aegis_sast.orchestration import ScanPipelineRequest, ScanPipelineService
from aegis_sast.orchestration.state import RepoProfile
from aegis_sast.triage import TriageEngine


def _vulnerability() -> Vulnerability:
    return Vulnerability(
        id="multi-agent-1",
        vuln_type=VulnerabilityType.COMMAND_INJECTION,
        severity=Severity.HIGH,
        dataflow=DataFlowPath(
            source=TaintSource(
                CodeLocation("app.py", 1, 1, "cmd = input()"),
                "USER_INPUT",
                "cmd",
                "input",
            ),
            sink=TaintSink(
                CodeLocation("app.py", 2, 1, "os.system(cmd)"),
                VulnerabilityType.COMMAND_INJECTION,
                "os.system",
                "os.system(",
            ),
        ),
    )


def _record():
    return TriageEngine().triage_vulnerability(_vulnerability())


def _verdict(*, status, applies, safe=False):
    return TriageVerdict(
        finding_id="multi-agent-1",
        status=status,
        confidence=0.91,
        rationale="Đánh giá dựa trên đường dữ liệu.",
        recommended_action=(
            RecommendedAction.SUPPRESS_WITH_EXPIRY
            if status is AITriageStatus.FALSE_POSITIVE
            else RecommendedAction.REPORT
        ),
        safe_suppression=safe,
        provider="openai_compatible",
        applies_to_output=applies,
        ai_mode="active" if applies else "shadow",
    )


def test_core_finding_converts_to_multi_agent_contract():
    payload = to_multi_agent_finding(_record().finding)

    assert payload["finding_id"] == "multi-agent-1"
    assert payload["language"] == "python"
    assert payload["severity"] == "high"
    assert payload["evidence"]["data_flow_path"][0]["kind"] == "source"
    assert payload["evidence"]["data_flow_path"][-1]["kind"] == "sink"


def test_shadow_verdict_is_recorded_but_does_not_change_output():
    record = _record()
    reviewed = apply_verdict(
        record,
        _verdict(status=AITriageStatus.TRUE_POSITIVE, applies=False),
    )

    assert reviewed.decision.status == record.decision.status
    assert reviewed.finding.metadata["triage"]["multi_agent_applied"] is False
    assert reviewed.finding.metadata["triage"]["multi_agent_review"]["provider"] == (
        "openai_compatible"
    )


def test_false_positive_cannot_suppress_without_static_proof():
    reviewed = apply_verdict(
        _record(),
        _verdict(
            status=AITriageStatus.FALSE_POSITIVE,
            applies=True,
            safe=False,
        ),
    )

    assert reviewed.decision.status is TriageStatus.NEEDS_REVIEW
    assert reviewed.decision.manual_review_required is True


def test_false_positive_can_suppress_after_static_proof():
    reviewed = apply_verdict(
        _record(),
        _verdict(
            status=AITriageStatus.FALSE_POSITIVE,
            applies=True,
            safe=True,
        ),
    )

    assert reviewed.decision.status is TriageStatus.SUPPRESSED


def test_scan_pipeline_uses_multi_agent_service_in_shadow_mode(tmp_path):
    target = tmp_path / "app.py"
    target.write_text("cmd = input()\nos.system(cmd)\n", encoding="utf-8")
    scan_result = ScanResult(
        target_path=str(target),
        start_time=datetime.now(),
        end_time=datetime.now(),
        vulnerabilities=[_vulnerability()],
        files_scanned=1,
    )
    profile = RepoProfile(
        target_path=str(target),
        scan_profile="python-deep",
        detected_languages=["python"],
        files_scanned=1,
    )

    class Registry:
        def get_supported_languages(self):
            return ["python"]

        def get_import_failures(self):
            return {}

    class MultiAgentStub:
        def __init__(self):
            self.calls = 0

        def triage(self, request):
            self.calls += 1
            assert request.normalized_finding["vuln_type"] == "COMMAND_INJECTION"
            return _verdict(status=AITriageStatus.TRUE_POSITIVE, applies=False)

    agent = MultiAgentStub()

    class Pipeline(ScanPipelineService):
        @staticmethod
        def _create_repo_profile(registry, target_path: Path):
            return profile

        @staticmethod
        def _build_detector(request, config):
            return object()

        @staticmethod
        def _run_scan(detector, target_path, request):
            return scan_result

    result = Pipeline(
        registry_factory=Registry,
        multi_agent_service_factory=lambda: agent,
    ).run(
        ScanPipelineRequest(
            target_path=target,
            enable_ai_verification=True,
            export_reports=False,
            scan_engine="deterministic",
        )
    )

    assert agent.calls == 1
    assert result.ai_enabled is True
    assert result.workflow_metadata["ai_mode"] == "shadow"
    assert result.workflow_metadata["ai_triage_applied"] is False
    assert result.workflow_state.traces[-1].node_name == "multi_agent_triage"
