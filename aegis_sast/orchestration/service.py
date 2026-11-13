"""Reusable scan orchestration service decoupled from the CLI entrypoint."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Optional

from aegis_sast.core.config import AegisConfig, get_config, set_config
from aegis_sast.core.models import ScanResult
from aegis_sast.core.registry import get_registry
from aegis_sast.integrations import SARIFFormatter
from aegis_sast.knowledge import KnowledgeLoader
from aegis_sast.orchestration.repo_intake import RepoIntake
from aegis_sast.orchestration.state import RepoProfile, ScanWorkflowState
from aegis_sast.orchestration.workflow import ScanWorkflow
from aegis_sast.reporting.json_exporter import JSONExporter
from aegis_sast.reporting.markdown_exporter import MarkdownExporter
from aegis_sast.triage import AITriageRunner, TriageRecord

if TYPE_CHECKING:  # pragma: no cover - typing only
    from aegis_sast.analysis.vulnerability_detector import VulnerabilityDetector


@dataclass
class ScanPipelineRequest:
    """Input contract for one CLI/API-driven scan pipeline run."""

    target_path: Path
    rules_path: Optional[Path] = None
    append_rules_paths: list[Path] = field(default_factory=list)
    enable_ai_verification: bool = True
    max_analysis_depth: int = 5
    exclude_dir_names: list[str] = field(default_factory=list)
    exclude_globs: list[str] = field(default_factory=list)
    output_formats: list[str] = field(default_factory=lambda: ["json", "markdown"])
    output_dir: Path = field(default_factory=lambda: Path("reports"))
    export_reports: bool = True
    scan_engine: str = "semgrep"
    rule_profile: str = "auto"
    semgrep_no_git_ignore: bool = False

    def __post_init__(self) -> None:
        """Normalize filesystem inputs and list values."""
        self.target_path = Path(self.target_path)
        self.rules_path = Path(self.rules_path) if self.rules_path is not None else None
        self.append_rules_paths = [Path(path) for path in self.append_rules_paths]
        self.exclude_dir_names = [
            value.strip()
            for value in self.exclude_dir_names
            if isinstance(value, str) and value.strip()
        ]
        self.exclude_globs = [
            value.strip()
            for value in self.exclude_globs
            if isinstance(value, str) and value.strip()
        ]
        self.output_dir = Path(self.output_dir)
        self.output_formats = [value.lower() for value in self.output_formats]
        self.scan_engine = (self.scan_engine or "semgrep").strip().lower()
        self.rule_profile = (self.rule_profile or "auto").strip().lower()


@dataclass
class ScanPipelineResult:
    """Stable result contract returned by the scan orchestration service."""

    request: ScanPipelineRequest
    config: AegisConfig
    repo_profile: RepoProfile
    scan_result: ScanResult
    supported_languages: list[str]
    import_failures: dict[str, str]
    workflow_state: Optional[ScanWorkflowState] = None
    triage_records: list[TriageRecord] = field(default_factory=list)
    workflow_metadata: dict[str, Any] = field(default_factory=dict)
    exported_reports: dict[str, Path] = field(default_factory=dict)
    ai_requested: bool = False
    ai_enabled: bool = False
    ai_error: Optional[str] = None

    @property
    def exit_code(self) -> int:
        """Return the conventional CLI exit code for the finished scan."""
        if self.scan_result.critical_count > 0:
            return 2
        if self.scan_result.total_vulnerabilities > 0:
            return 1
        return 0


class ScanPipelineService:
    """Run deterministic scan, optional AI triage, and report export."""

    def __init__(
        self,
        *,
        registry_factory: Callable[[], Any] = get_registry,
        workflow_factory: Optional[Callable[[], ScanWorkflow]] = None,
        ai_client_factory: Optional[Callable[[], Any]] = None,
        multi_agent_service_factory: Optional[Callable[[], Any]] = None,
    ) -> None:
        self.registry_factory = registry_factory
        self.workflow_factory = workflow_factory or (
            lambda: ScanWorkflow(KnowledgeLoader())
        )
        self.ai_client_factory = ai_client_factory
        self.multi_agent_service_factory = multi_agent_service_factory

    def run(
        self,
        request: ScanPipelineRequest,
        *,
        progress_callback: Optional[Callable[[dict[str, Any]], None]] = None,
        progress_every: int = 100,
    ) -> ScanPipelineResult:
        """Execute the full scan pipeline for one target."""
        progress_every = max(progress_every, 1)
        self._emit_progress(
            progress_callback,
            {
                "event": "stage",
                "stage": "prepare-config",
                "message": "Preparing scan configuration.",
            },
        )
        config = self._prepare_config(request)
        if request.enable_ai_verification and self.ai_client_factory is not None:
            config.enable_ai_verification = True
            set_config(config)
        registry = self.registry_factory()
        self._emit_progress(
            progress_callback,
            {
                "event": "stage",
                "stage": "repo-intake",
                "message": "Profiling target repository.",
            },
        )
        repo_profile = self._create_repo_profile(registry, request.target_path)
        self._emit_progress(
            progress_callback,
            {
                "event": "repo-profile",
                "target_path": repo_profile.target_path,
                "scan_profile": repo_profile.scan_profile,
                "detected_languages": repo_profile.detected_languages,
                "framework_hints": repo_profile.framework_hints,
                "supported_file_count": repo_profile.metadata.get("supported_file_count"),
            },
        )
        scan_result = None
        is_custom_stub = (
            type(self)._run_scan is not ScanPipelineService._run_scan
            or type(self)._build_detector is not ScanPipelineService._build_detector
        )
        engine_metadata: dict[str, Any] = {
            "scan_engine_requested": request.scan_engine,
            "rule_profile": request.rule_profile,
        }
        if not is_custom_stub and request.scan_engine == "semgrep":
            scan_result, engine_metadata = self._run_semgrep_bridge_scan(
                request,
                repo_profile=repo_profile,
                progress_callback=progress_callback,
            )

        if scan_result is None:
            engine_metadata.setdefault("scan_engine_used", "deterministic")
            if request.scan_engine == "semgrep":
                engine_metadata.setdefault("scan_fallback", True)
            detector = self._build_detector(request, config)
            scan_result = self._run_scan_with_progress(
                detector,
                request,
                progress_callback=progress_callback,
                progress_every=progress_every,
            )
        repo_profile.files_scanned = scan_result.files_scanned or repo_profile.files_scanned
        repo_profile.metadata.setdefault("actual_files_scanned", scan_result.files_scanned)
        self._emit_progress(
            progress_callback,
            {
                "event": "scan-summary",
                "files_scanned": scan_result.files_scanned,
                "findings": scan_result.total_vulnerabilities,
                "errors": len(scan_result.errors),
                "duration_seconds": scan_result.duration,
            },
        )

        ai_requested = request.enable_ai_verification
        ai_client = None
        multi_agent_service = None
        ai_error = None
        ai_enabled = False

        if ai_requested:
            # Factory legacy chỉ còn dành cho tương thích/test. Đường mặc định
            # phải đi qua façade multi-agent duy nhất để eligibility, budget và
            # suppression policy luôn được thực thi.
            if self.ai_client_factory is not None:
                ai_client, ai_error = self._build_ai_client(config)
                ai_enabled = ai_client is not None
            else:
                multi_agent_service, ai_error = self._build_multi_agent_service(
                    config
                )
                ai_enabled = multi_agent_service is not None
            if ai_enabled:
                self._emit_progress(
                    progress_callback,
                    {
                        "event": "stage",
                        "stage": "ai-ready",
                        "message": "AI triage overlay is available for this run.",
                    },
                )
            elif ai_error:
                self._emit_progress(
                    progress_callback,
                    {
                        "event": "ai-unavailable",
                        "message": ai_error,
                    },
                )

        workflow_state = None
        triage_records: list[TriageRecord] = []
        workflow_metadata: dict[str, Any] = {}
        if scan_result.vulnerabilities:
            self._emit_progress(
                progress_callback,
                {
                    "event": "stage",
                    "stage": "workflow",
                    "message": "Running deterministic triage workflow.",
                },
            )
            workflow_state = self._run_workflow(
                scan_result,
                repo_profile,
                ai_client=ai_client,
            )
            triage_records = list(workflow_state.triage_records)
            workflow_metadata = dict(workflow_state.metadata)
            if multi_agent_service and triage_records:
                self._emit_progress(
                    progress_callback,
                    {
                        "event": "stage",
                        "stage": "multi-agent-triage",
                        "message": "Running evidence-grounded multi-agent triage.",
                    },
                )
                triage_records, workflow_metadata = self._apply_multi_agent_triage(
                    multi_agent_service,
                    triage_records,
                    workflow_metadata,
                    repo_profile=repo_profile,
                )
                workflow_state.triage_records = list(triage_records)
                workflow_state.findings = [record.finding for record in triage_records]
                workflow_state.metadata = dict(workflow_metadata)
                workflow_state.add_trace(
                    "multi_agent_triage",
                    "Applied AITriageService verdicts under the configured AI mode.",
                    metadata=workflow_metadata.get("multi_agent_triage_summary", {}),
                )
            elif ai_client and workflow_metadata.get("ai_triage_applied"):
                self._emit_progress(
                    progress_callback,
                    {
                        "event": "stage",
                        "stage": "ai-triage",
                        "message": "Applied AI triage overlay via LangGraph bridge.",
                    },
                )
            elif ai_client and triage_records:
                self._emit_progress(
                    progress_callback,
                    {
                        "event": "stage",
                        "stage": "ai-triage",
                        "message": "Applying AI triage overlay.",
                    },
                )
                triage_records, workflow_metadata = self._apply_ai_triage_overlay(
                    ai_client,
                    triage_records,
                    workflow_metadata,
                )
                workflow_state.triage_records = list(triage_records)
                workflow_state.findings = [record.finding for record in triage_records]
                workflow_state.metadata = dict(workflow_metadata)
        workflow_metadata = {**engine_metadata, **workflow_metadata}
        workflow_metadata.setdefault(
            "threat_model", repo_profile.metadata.get("threat_model")
        )
        workflow_metadata.setdefault(
            "threat_model_loaded",
            bool(repo_profile.metadata.get("threat_model_loaded")),
        )

        exported_reports: dict[str, Path] = {}
        if request.export_reports:
            self._emit_progress(
                progress_callback,
                {
                    "event": "stage",
                    "stage": "export",
                    "message": "Exporting report artifacts.",
                },
            )
            exported_reports = self._export_reports(
                request.output_formats,
                request.output_dir,
                scan_result,
                triage_records,
                workflow_metadata=workflow_metadata or None,
            )
            for format_name, output_path in exported_reports.items():
                self._emit_progress(
                    progress_callback,
                    {
                        "event": "report-exported",
                        "format": format_name,
                        "path": str(output_path),
                    },
                )

        return ScanPipelineResult(
            request=request,
            config=config,
            repo_profile=repo_profile,
            scan_result=scan_result,
            supported_languages=sorted(registry.get_supported_languages()),
            import_failures=dict(registry.get_import_failures()),
            workflow_state=workflow_state,
            triage_records=triage_records,
            workflow_metadata=workflow_metadata,
            exported_reports=exported_reports,
            ai_requested=ai_requested,
            ai_enabled=ai_enabled,
            ai_error=ai_error,
        )

    def _run_scan_with_progress(
        self,
        detector: Any,
        request: ScanPipelineRequest,
        *,
        progress_callback: Optional[Callable[[dict[str, Any]], None]],
        progress_every: int,
    ) -> ScanResult:
        """Run the detector and forward progress updates when requested."""
        if progress_callback is None:
            return self._run_scan(detector, request.target_path, request)

        self._emit_progress(
            progress_callback,
            {
                "event": "stage",
                "stage": "detector",
                "message": "Running deterministic detector.",
            },
        )

        target = request.target_path
        if target.is_dir():
            return detector.analyze_directory(
                target,
                exclude_dir_names=request.exclude_dir_names,
                exclude_globs=request.exclude_globs,
                progress_callback=progress_callback,
                progress_every=progress_every,
            )

        start_time = datetime.now()
        self._emit_progress(
            progress_callback,
            {
                "event": "scan-start",
                "total_files": 1,
                "files_scanned": 0,
                "files_processed": 0,
                "findings": 0,
                "errors": 0,
            },
        )
        vulnerabilities = detector.analyze_file(target, project_root=target.parent)
        end_time = datetime.now()

        scan_result = ScanResult(
            target_path=str(target),
            start_time=start_time,
            end_time=end_time,
            vulnerabilities=vulnerabilities,
            files_scanned=1,
        )
        self._emit_progress(
            progress_callback,
            {
                "event": "progress",
                "total_files": 1,
                "files_scanned": 1,
                "files_processed": 1,
                "findings": len(vulnerabilities),
                "errors": 0,
                "current_file": str(target),
            },
        )
        self._emit_progress(
            progress_callback,
            {
                "event": "complete",
                "total_files": 1,
                "files_scanned": 1,
                "files_processed": 1,
                "findings": len(vulnerabilities),
                "errors": 0,
                "duration_seconds": scan_result.duration,
            },
        )
        return scan_result

    def _run_semgrep_bridge_scan(
        self,
        request: ScanPipelineRequest,
        *,
        repo_profile: RepoProfile,
        progress_callback: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> tuple[Optional[ScanResult], dict[str, Any]]:
        """Execute Semgrep OSS rules and bridge findings with Tree-sitter DFG."""
        try:
            from aegis_sast.integrations.semgrep_adapter import (
                ImportedNormalizedVulnerability,
            )
            from aegis_sast.integrations.semgrep_runner import SemgrepRunner
            from aegis_sast.integrations.taint_bridge import TaintBridge

            self._emit_progress(
                progress_callback,
                {
                    "event": "stage",
                    "stage": "semgrep-oss",
                    "message": "Executing Semgrep OSS community ruleset.",
                },
            )

            start_time = datetime.now()
            # Build the full set of rule paths: explicit override + profile append rules.
            # This is the key fix: append_rules_paths (from reviewed rule profiles used
            # by the benchmark runner) were previously silently ignored here.
            append_rule_strs = [
                str(p) for p in request.append_rules_paths if p
            ]
            runner = SemgrepRunner(
                rules_path=str(request.rules_path) if request.rules_path else None,
                append_rules_paths=append_rule_strs if append_rule_strs else None,
            )
            run_options = {"exclude_dir_names": request.exclude_dir_names,
                           "exclude_globs": request.exclude_globs}
            if request.semgrep_no_git_ignore:
                run_options["no_git_ignore"] = True
            matches = runner.run(str(request.target_path), **run_options)

            if runner.last_error:
                fallback_reason = runner.last_error
                self._emit_progress(
                    progress_callback,
                    {
                        "event": "semgrep-fallback",
                        "message": (
                            "Semgrep failed; using the deterministic YAML/Tree-sitter "
                            f"fallback: {fallback_reason}"
                        ),
                    },
                )
                return None, {
                    "scan_engine_requested": "semgrep",
                    "scan_engine_used": "deterministic",
                    "scan_fallback": True,
                    "scan_fallback_reason": fallback_reason,
                    "rule_profile": runner.config_description,
                    "semgrep_command": runner.last_command,
                    "semgrep_match_count": getattr(runner, "last_match_count", 0),
                }

            self._emit_progress(
                progress_callback,
                {
                    "event": "stage",
                    "stage": "taint-bridge",
                    "message": f"Bridging {len(matches)} Semgrep matches with Tree-sitter DFG taint engine.",
                },
            )

            project_root = (
                request.target_path
                if request.target_path.is_dir()
                else request.target_path.parent
            )
            bridge = TaintBridge()
            findings = bridge.bridge_matches(matches, project_root=project_root)

            # Pha 2: Inter-procedural Cross-File Taint Engine
            cross_file_error = None
            if request.target_path.is_dir() or project_root.exists():
                try:
                    from aegis_sast.analysis.cross_file_taint import CrossFileTaintEngine

                    self._emit_progress(
                        progress_callback,
                        {
                            "event": "stage",
                            "stage": "cross-file-dfg",
                            "message": "Analyzing inter-procedural cross-file call graph & dataflow.",
                        },
                    )
                    cross_engine = CrossFileTaintEngine(
                        project_root,
                        max_depth=request.max_analysis_depth,
                        exclude_dir_names=set(request.exclude_dir_names),
                        exclude_globs=request.exclude_globs,
                    )
                    cross_findings = cross_engine.analyze_project()
                    if cross_findings:
                        self._emit_progress(
                            progress_callback,
                            {
                                "event": "stage",
                                "stage": "cross-file-findings",
                                "message": f"Discovered {len(cross_findings)} inter-procedural vulnerability chains.",
                            },
                        )
                        findings = bridge._deduplicate_findings(cross_findings + findings)
                except Exception as cross_err:
                    cross_file_error = f"{type(cross_err).__name__}: {cross_err}"

            vulnerabilities = [
                ImportedNormalizedVulnerability(finding=f) for f in findings
            ]

            files_scanned = getattr(runner, "last_scanned_count", None)
            if files_scanned is None:
                files_scanned = len({m.file_path for m in matches})

            end_time = datetime.now()
            return ScanResult(
                target_path=str(request.target_path),
                start_time=start_time,
                end_time=end_time,
                vulnerabilities=vulnerabilities,
                files_scanned=files_scanned,
            ), {
                "scan_engine_requested": "semgrep",
                "scan_engine_used": "semgrep",
                "scan_fallback": False,
                "rule_profile": runner.config_description,
                "semgrep_command": runner.last_command,
                "semgrep_match_count": runner.last_match_count,
                "semgrep_files_scanned": files_scanned,
                "cross_file_error": cross_file_error,
            }
        except RuntimeError as exc:
            # RuntimeError from SemgrepRunner means semgrep binary is missing or
            # a rule file path does not exist.  These are actionable setup errors –
            # fall back with a loud warning so the user knows to fix the environment.
            import warnings
            warnings.warn(
                f"[ScanPipelineService] Semgrep bridge failed: {exc}\n"
                f"  Falling back to deterministic detector.  "
                f"Fix the issue above to get full Semgrep OSS coverage.",
                RuntimeWarning,
                stacklevel=2,
            )
            self._emit_progress(
                progress_callback,
                {
                    "event": "semgrep-fallback",
                    "message": f"Semgrep bridge failed: {exc}. Falling back to deterministic detector.",
                },
            )
            return None, {
                "scan_engine_requested": "semgrep",
                "scan_engine_used": "deterministic",
                "scan_fallback": True,
                "scan_fallback_reason": str(exc),
                "rule_profile": request.rule_profile,
            }
        except Exception as exc:
            self._emit_progress(
                progress_callback,
                {
                    "event": "semgrep-fallback",
                    "message": f"Semgrep bridge notice: {exc}. Falling back to deterministic detector.",
                },
            )
            return None, {
                "scan_engine_requested": "semgrep",
                "scan_engine_used": "deterministic",
                "scan_fallback": True,
                "scan_fallback_reason": str(exc),
                "rule_profile": request.rule_profile,
            }

    @staticmethod
    def _prepare_config(request: ScanPipelineRequest) -> AegisConfig:
        """Materialize one runtime config object for the current pipeline run."""
        base_config = get_config()
        config = replace(
            base_config,
            max_analysis_depth=request.max_analysis_depth,
            enable_ai_verification=(
                base_config.enable_ai_verification and request.enable_ai_verification
            ),
            custom_rules_path=request.rules_path,
            output_formats=list(request.output_formats),
            output_dir=request.output_dir,
        )
        set_config(config)
        return config

    @staticmethod
    def _create_repo_profile(registry: Any, target: Path) -> RepoProfile:
        """Build repo intake metadata for the current target."""
        return RepoIntake(registry).analyze_target(target)

    @staticmethod
    def _build_detector(
        request: ScanPipelineRequest,
        config: AegisConfig,
    ) -> "VulnerabilityDetector":
        """Create a detector bound to one rule-engine configuration."""
        from aegis_sast.analysis.rule_engine import RuleEngine
        from aegis_sast.analysis.vulnerability_detector import VulnerabilityDetector

        rule_engine = RuleEngine(
            config.custom_rules_path,
            # Semgrep profiles may be directories containing many YAML rules.
            # They belong to SemgrepRunner and must never be opened as one
            # deterministic Aegis YAML document during fallback.
            extra_rules_paths=[
                path for path in request.append_rules_paths if path.is_file()
            ],
        )
        return VulnerabilityDetector(rule_engine, request.max_analysis_depth)

    def _run_workflow(
        self,
        scan_result: ScanResult,
        repo_profile: RepoProfile,
        ai_client: Any | None = None,
    ) -> ScanWorkflowState:
        """Execute the post-detection triage workflow."""
        workflow = self.workflow_factory()
        if ai_client is None:
            return workflow.run(scan_result, repo_profile=repo_profile)

        try:
            from aegis_sast.orchestration.langgraph_bridge import run_scan_workflow_graph

            state = run_scan_workflow_graph(
                scan_result,
                repo_profile=repo_profile,
                workflow=workflow,
                ai_client=ai_client,
            )
            state.metadata.setdefault("workflow_backend", "langgraph-bridge")
            return state
        except RuntimeError:
            state = workflow.run(scan_result, repo_profile=repo_profile)
            state.metadata.setdefault("workflow_backend", "scan-workflow")
            return state

    def _build_ai_client(
        self,
        config: AegisConfig,
    ) -> tuple[Any | None, Optional[str]]:
        """Return the configured AI client or a stable fallback reason."""
        if not config.enable_ai_verification:
            return None, None

        try:
            if self.ai_client_factory is not None:
                client = self.ai_client_factory()
            else:
                from aegis_sast.llm import create_llm_client

                client = create_llm_client(config)
        except Exception as exc:
            config.enable_ai_verification = False
            set_config(config)
            return None, str(exc)

        active_backend = getattr(client, "client", client)
        if active_backend is None or not config.enable_ai_verification:
            config.enable_ai_verification = False
            set_config(config)
            return (
                None,
                "AI verification is unavailable with the current configuration.",
            )

        return client, None

    def _build_multi_agent_service(
        self,
        config: AegisConfig,
    ) -> tuple[Any | None, Optional[str]]:
        """Khởi tạo façade multi-agent mới mà không làm hỏng chế độ no-AI."""
        if not config.enable_ai_verification:
            return None, None
        try:
            if self.multi_agent_service_factory is not None:
                return self.multi_agent_service_factory(), None

            # Validate cấu hình tại ranh giới khởi tạo để lỗi thiếu key/model
            # trở thành ai_error có thể báo cáo, không làm hỏng scan tất định.
            from ai.config import get_settings
            from aegis_sast.ai.api import AITriageService

            settings = get_settings()
            return AITriageService(), None
        except Exception as exc:
            return None, f"Multi-agent unavailable: {exc}"

    @staticmethod
    def _run_scan(detector: Any, target: Path, request: ScanPipelineRequest) -> ScanResult:
        """Run the detector against the provided target."""
        if target.is_dir():
            return detector.analyze_directory(
                target,
                exclude_dir_names=request.exclude_dir_names,
                exclude_globs=request.exclude_globs,
            )

        start_time = datetime.now()
        vulnerabilities = detector.analyze_file(target, project_root=target.parent)
        end_time = datetime.now()
        return ScanResult(
            target_path=str(target),
            start_time=start_time,
            end_time=end_time,
            vulnerabilities=vulnerabilities,
            files_scanned=1,
        )

    @staticmethod
    def _emit_progress(
        progress_callback: Optional[Callable[[dict[str, Any]], None]],
        payload: dict[str, Any],
    ) -> None:
        """Forward one structured progress payload when a callback is provided."""
        if progress_callback is None:
            return

        progress_callback(payload)

    @staticmethod
    def _apply_ai_triage_overlay(
        ai_client: Any,
        triage_records: list[TriageRecord],
        workflow_metadata: dict[str, Any],
    ) -> tuple[list[TriageRecord], dict[str, Any]]:
        """Overlay AI review on top of deterministic triage records."""
        model_name = ScanPipelineService._resolve_ai_model_name(ai_client)
        provider_name = ScanPipelineService._resolve_ai_provider_name(ai_client)
        runner = AITriageRunner(
            response_provider=ai_client._call_api,
            model_name=model_name,
        )
        reviewed_records = [runner.review_record(record) for record in triage_records]
        ai_triage_summary = ScanPipelineService._summarize_ai_overlay(
            triage_records,
            reviewed_records,
            model_name=model_name or "custom-provider",
            provider_name=provider_name,
        )

        updated_metadata = dict(workflow_metadata)
        updated_metadata["deterministic_triage_summary"] = dict(
            updated_metadata.get("triage_summary", {})
        )
        updated_metadata["triage_summary"] = ScanPipelineService._summarize_triage_records(
            reviewed_records
        )
        updated_metadata["ai_triage_applied"] = True
        updated_metadata["ai_provider"] = provider_name
        updated_metadata["ai_model"] = model_name or "custom-provider"
        updated_metadata["ai_triage_summary"] = ai_triage_summary
        return reviewed_records, updated_metadata

    @staticmethod
    def _apply_multi_agent_triage(
        service: Any,
        triage_records: list[TriageRecord],
        workflow_metadata: dict[str, Any],
        *,
        repo_profile: RepoProfile,
    ) -> tuple[list[TriageRecord], dict[str, Any]]:
        """Đưa finding qua AITriageService và áp verdict theo contract an toàn."""
        from aegis_sast.ai.adapter import apply_verdict, build_triage_request

        reviewed_records: list[TriageRecord] = []
        verdicts = []
        profile_payload = repo_profile.to_dict()
        repository_id = repo_profile.target_path

        for record in triage_records:
            request = build_triage_request(
                record,
                repository_id=repository_id,
                repo_profile=profile_payload,
            )
            verdict = service.triage(request)
            verdicts.append(verdict)
            reviewed_records.append(apply_verdict(record, verdict))

        updated_metadata = dict(workflow_metadata)
        updated_metadata["deterministic_triage_summary"] = (
            ScanPipelineService._summarize_triage_records(triage_records)
        )
        updated_metadata["triage_summary"] = (
            ScanPipelineService._summarize_triage_records(reviewed_records)
        )
        mode = verdicts[0].ai_mode if verdicts else "disabled"
        updated_metadata["ai_triage_applied"] = any(
            verdict.applies_to_output for verdict in verdicts
        )
        updated_metadata["ai_provider"] = (
            verdicts[0].provider if verdicts else "openai_compatible"
        )
        updated_metadata["ai_mode"] = mode
        updated_metadata["multi_agent_triage_summary"] = {
            "mode": mode,
            "findings_reviewed": len(verdicts),
            "verdicts_applied": sum(
                1 for verdict in verdicts if verdict.applies_to_output
            ),
            "safe_suppressions": sum(
                1 for verdict in verdicts if verdict.safe_suppression
            ),
            "status_counts": {
                status: sum(1 for verdict in verdicts if verdict.status.value == status)
                for status in sorted({verdict.status.value for verdict in verdicts})
            },
            "base_triage_summary": ScanPipelineService._summarize_triage_records(
                triage_records
            ),
            "final_triage_summary": ScanPipelineService._summarize_triage_records(
                reviewed_records
            ),
        }
        return reviewed_records, updated_metadata

    @staticmethod
    def _resolve_ai_model_name(ai_client: Any) -> Optional[str]:
        """Resolve a stable model name from AI clients with different backends."""
        return (
            getattr(ai_client, "model_name", None)
            or getattr(getattr(ai_client, "config", None), "active_llm_model", None)
            or getattr(getattr(ai_client, "config", None), "gemini_model", None)
        )

    @staticmethod
    def _resolve_ai_provider_name(ai_client: Any) -> str:
        """Resolve the active provider name for reporting and trace metadata."""
        return (
            getattr(ai_client, "provider_name", None)
            or getattr(getattr(ai_client, "config", None), "llm_provider", None)
            or "custom-provider"
        )

    @staticmethod
    def _summarize_triage_records(triage_records: list[TriageRecord]) -> dict[str, int]:
        """Count final triage decisions by status."""
        summary = {
            "confirmed": 0,
            "likely": 0,
            "needs-review": 0,
            "suppressed": 0,
        }
        for record in triage_records:
            status = record.decision.status.value
            summary[status] = summary.get(status, 0) + 1
        return summary

    @staticmethod
    def _summarize_ai_overlay(
        base_records: list[TriageRecord],
        reviewed_records: list[TriageRecord],
        *,
        model_name: str,
        provider_name: str,
    ) -> dict[str, Any]:
        """Summarize how much the AI overlay changed deterministic triage."""
        changed_status_count = 0
        changed_confidence_count = 0
        fallback_count = 0

        for base_record, reviewed_record in zip(base_records, reviewed_records, strict=False):
            if base_record.decision.status != reviewed_record.decision.status:
                changed_status_count += 1
            if abs(base_record.decision.confidence - reviewed_record.decision.confidence) > 1e-9:
                changed_confidence_count += 1
            if reviewed_record.decision.metadata.get("fallback_used"):
                fallback_count += 1

        return {
            "model": model_name,
            "provider": provider_name,
            "findings_reviewed": len(reviewed_records),
            "changed_status_count": changed_status_count,
            "changed_confidence_count": changed_confidence_count,
            "fallback_count": fallback_count,
            "base_triage_summary": ScanPipelineService._summarize_triage_records(
                base_records
            ),
            "final_triage_summary": ScanPipelineService._summarize_triage_records(
                reviewed_records
            ),
        }

    @staticmethod
    def _export_reports(
        output_formats: list[str],
        output_dir: Path,
        scan_result: ScanResult,
        triage_records: list[TriageRecord],
        workflow_metadata: Optional[dict[str, Any]] = None,
    ) -> dict[str, Path]:
        """Export reports in the requested formats and return concrete paths."""
        exported_reports: dict[str, Path] = {}

        if "json" in output_formats:
            exported_reports["json"] = JSONExporter(output_dir).export(
                scan_result,
                triage_records=triage_records,
                workflow_metadata=workflow_metadata,
            )

        if "markdown" in output_formats:
            exported_reports["markdown"] = MarkdownExporter(output_dir).export(
                scan_result,
                triage_records=triage_records,
                workflow_metadata=workflow_metadata,
            )

        if "sarif" in output_formats:
            exported_reports["sarif"] = SARIFFormatter(output_dir).export(
                scan_result,
                triage_records=triage_records,
                workflow_metadata=workflow_metadata,
            )

        return exported_reports
