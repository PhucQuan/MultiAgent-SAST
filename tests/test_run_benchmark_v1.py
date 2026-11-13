"""Tests for the reviewed-bundle mini benchmark runner."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "run_benchmark_v1.py"
MANIFEST_PATH = (
    Path(__file__).resolve().parents[1]
    / "datasets"
    / "benchmark"
    / "reviewed_bundle_v1"
    / "cases.json"
)
SQLI_EXTENSION_MANIFEST_PATH = (
    Path(__file__).resolve().parents[1]
    / "datasets"
    / "benchmark"
    / "reviewed_bundle_v1"
    / "cases_sql_injection_extension.json"
)
SSRF_EXTENSION_MANIFEST_PATH = (
    Path(__file__).resolve().parents[1]
    / "datasets"
    / "benchmark"
    / "reviewed_bundle_v1"
    / "cases_ssrf_extension.json"
)
PYTHON_REVIEWED_SUITE_MANIFEST_PATH = (
    Path(__file__).resolve().parents[1]
    / "datasets"
    / "benchmark"
    / "reviewed_bundle_v1"
    / "cases_python_reviewed_suite.json"
)
OWASP_SCORE_SCRIPT_PATH = (
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "score_owasp_benchmark.py"
)


def _load_module():
    spec = importlib.util.spec_from_file_location("run_benchmark_v1", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_owasp_score_module():
    spec = importlib.util.spec_from_file_location(
        "score_owasp_benchmark",
        OWASP_SCORE_SCRIPT_PATH,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_load_manifest_and_resolve_cases_find_three_python_v1_cases():
    module = _load_module()
    manifest = module.load_manifest(MANIFEST_PATH)
    cases = module.resolve_manifest_cases(manifest)

    assert manifest["schema_version"] == "aegis-reviewed-bundle-benchmark-v1"
    assert len(cases) == 3
    assert all(case["reviewed_rule_profile"] == "semgrep-python-core4" for case in cases)
    assert all(
        all(path.exists() for path in case["resolved_reviewed_rules"])
        for case in cases
    )
    assert [case["family"] for case in cases] == [
        "COMMAND_INJECTION",
        "PATH_TRAVERSAL",
        "INSECURE_DESERIALIZATION",
    ]


def test_load_manifest_and_resolve_cases_find_one_sqli_extension_case():
    module = _load_module()
    manifest = module.load_manifest(SQLI_EXTENSION_MANIFEST_PATH)
    cases = module.resolve_manifest_cases(manifest)

    assert manifest["schema_version"] == "aegis-reviewed-bundle-benchmark-v1"
    assert len(cases) == 1
    assert cases[0]["reviewed_rule_profile"] == "semgrep-python-core4"
    assert all(path.exists() for path in cases[0]["resolved_reviewed_rules"])
    assert cases[0]["case_id"] == "python-sql-injection-extension"
    assert cases[0]["family"] == "SQL_INJECTION"


def test_load_manifest_and_resolve_cases_find_one_ssrf_extension_case():
    module = _load_module()
    manifest = module.load_manifest(SSRF_EXTENSION_MANIFEST_PATH)
    cases = module.resolve_manifest_cases(manifest)

    assert manifest["schema_version"] == "aegis-reviewed-bundle-benchmark-v1"
    assert len(cases) == 1
    assert cases[0]["reviewed_rule_profile"] == "semgrep-python-ssrf"
    assert cases[0]["reviewed_rules"] is None
    assert all(path.exists() for path in cases[0]["resolved_reviewed_rules"])
    assert cases[0]["case_id"] == "python-ssrf-extension"
    assert cases[0]["family"] == "SSRF"


def test_load_manifest_and_resolve_cases_find_five_python_reviewed_suite_cases():
    module = _load_module()
    manifest = module.load_manifest(PYTHON_REVIEWED_SUITE_MANIFEST_PATH)
    cases = module.resolve_manifest_cases(manifest)

    assert manifest["schema_version"] == "aegis-reviewed-bundle-benchmark-v1"
    assert len(cases) == 5
    assert [case["reviewed_rule_profile"] for case in cases] == [
        "semgrep-python-core4",
        "semgrep-python-core4",
        "semgrep-python-core4",
        "semgrep-python-core4",
        "semgrep-python-ssrf",
    ]
    assert all(
        all(path.exists() for path in case["resolved_reviewed_rules"])
        for case in cases
    )
    assert [case["family"] for case in cases] == [
        "COMMAND_INJECTION",
        "PATH_TRAVERSAL",
        "INSECURE_DESERIALIZATION",
        "SQL_INJECTION",
        "SSRF",
    ]


def test_aggregate_case_results_sums_case_deltas_and_families(tmp_path):
    module = _load_module()
    summary = module.aggregate_case_results(
        [
            {
                "case_id": "python-command-injection",
                "family": "COMMAND_INJECTION",
                "default_findings": 7,
                "reviewed_findings": 6,
                "finding_delta": -1,
                "unique_delta": -1,
                "coverage_delta": -1,
                "default_mismatches": 0,
                "reviewed_mismatches": 0,
                "goal": "",
                "target": "examples/vulnerable_rce.py",
                "reviewed_rule_profile": "semgrep-python-core4",
                "reviewed_rules": "reports/rule_review/command.legacy.yaml",
                "resolved_reviewed_rules": ["reports/rule_review/command.legacy.yaml"],
                "comparison_summary_path": "reports/benchmark/command.json",
                "default_by_sink_pattern": {},
                "reviewed_by_sink_pattern": {},
                "added_keys": [],
                "removed_keys": [],
                "added_coverage_keys": [],
                "removed_coverage_keys": [],
            },
            {
                "case_id": "python-path-traversal",
                "family": "PATH_TRAVERSAL",
                "default_findings": 3,
                "reviewed_findings": 4,
                "finding_delta": 1,
                "unique_delta": 1,
                "coverage_delta": 1,
                "default_mismatches": 0,
                "reviewed_mismatches": 0,
                "goal": "",
                "target": "examples/vulnerable_path_traversal.py",
                "reviewed_rule_profile": "semgrep-python-core4",
                "reviewed_rules": "reports/rule_review/path.legacy.yaml",
                "resolved_reviewed_rules": ["reports/rule_review/path.legacy.yaml"],
                "comparison_summary_path": "reports/benchmark/path.json",
                "default_by_sink_pattern": {},
                "reviewed_by_sink_pattern": {},
                "added_keys": [],
                "removed_keys": [],
                "added_coverage_keys": [],
                "removed_coverage_keys": [],
            },
        ],
        manifest_path=tmp_path / "cases.json",
        output_dir=tmp_path / "outputs",
    )

    aggregate = summary["aggregate"]
    assert summary["case_count"] == 2
    assert aggregate["default_findings"] == 10
    assert aggregate["reviewed_findings"] == 10
    assert aggregate["finding_delta"] == 0
    assert aggregate["unique_delta"] == 0
    assert aggregate["coverage_delta"] == 0
    assert aggregate["by_family_default"]["COMMAND_INJECTION"] == 7
    assert aggregate["by_family_reviewed"]["PATH_TRAVERSAL"] == 4


def test_render_markdown_contains_aggregate_and_case_rows(tmp_path):
    module = _load_module()
    summary = {
        "manifest_path": str(tmp_path / "cases.json"),
        "output_dir": str(tmp_path / "outputs"),
        "generated_at": "2026-07-28T22:30:00",
        "case_count": 1,
        "cases": [
            {
                "case_id": "python-insecure-deserialization",
                "family": "INSECURE_DESERIALIZATION",
                "goal": "Keep sink coverage stable.",
                "target": "examples/vulnerable_deserialization.py",
                "reviewed_rule_profile": "semgrep-python-core4",
                "reviewed_rules": "reports/rule_review/insecure_deserialization_seed/demo.legacy.yaml",
                "resolved_reviewed_rules": [
                    "reports/rule_review/insecure_deserialization_seed/demo.legacy.yaml"
                ],
                "comparison_summary_path": "reports/benchmark/deserialization.json",
                "default_findings": 3,
                "reviewed_findings": 3,
                "finding_delta": 0,
                "unique_delta": 0,
                "coverage_delta": 0,
                "default_mismatches": 0,
                "reviewed_mismatches": 0,
                "default_by_sink_pattern": {},
                "reviewed_by_sink_pattern": {},
                "added_keys": [],
                "removed_keys": [],
                "added_coverage_keys": [],
                "removed_coverage_keys": [],
            }
        ],
        "aggregate": {
            "default_findings": 3,
            "reviewed_findings": 3,
            "finding_delta": 0,
            "unique_delta": 0,
            "coverage_delta": 0,
            "mismatch_delta": 0,
            "by_family_default": {"INSECURE_DESERIALIZATION": 3},
            "by_family_reviewed": {"INSECURE_DESERIALIZATION": 3},
            "by_case_delta": {"python-insecure-deserialization": 0},
            "by_case_unique_delta": {"python-insecure-deserialization": 0},
            "by_case_coverage_delta": {"python-insecure-deserialization": 0},
        },
    }

    content = module.render_markdown(summary)

    assert "# Reviewed Bundle Benchmark V1" in content
    assert "| Metric | Default | Reviewed | Delta |" in content
    assert "`python-insecure-deserialization`" in content
    assert "Keep sink coverage stable." in content
    assert "Coverage-equivalent keys" in content
    assert "Reviewed profile" in content


def test_run_benchmark_case_overlays_reviewed_rules_on_top_of_default_core(tmp_path, monkeypatch):
    module = _load_module()
    target = tmp_path / "demo.py"
    reviewed_rules = tmp_path / "reviewed.yaml"
    target.write_text("print('hello')\n", encoding="utf-8")
    reviewed_rules.write_text("sources: []\nsinks: {}\nsanitisers: []\n", encoding="utf-8")

    calls = []

    def fake_run_manual_scan(**kwargs):
        calls.append(kwargs)
        output_dir = kwargs["output_dir"]
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "scan.json"
        report_path.write_text(
            json.dumps(
                {
                    "scan_metadata": {
                        "target": str(kwargs["target"]),
                        "files_scanned": 1,
                    },
                    "findings": [],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return {"written_reports": [report_path]}

    monkeypatch.setattr(module, "run_manual_scan", fake_run_manual_scan)

    result = module.run_benchmark_case(
        case={
            "case_id": "python-command-injection",
            "family": "COMMAND_INJECTION",
            "target": target,
            "reviewed_rule_profile": None,
            "reviewed_rules": reviewed_rules,
            "resolved_reviewed_rules": [reviewed_rules],
            "goal": "Overlay reviewed command sinks on top of the default core.",
        },
        output_root=tmp_path / "outputs",
        formats=["json"],
        max_depth=5,
        mismatch_limit=5,
    )

    assert result["case_id"] == "python-command-injection"
    assert len(calls) == 2
    assert calls[0]["custom_rules_path"] is None
    assert calls[0].get("append_rules_paths") is None
    assert calls[1]["custom_rules_path"] is None
    assert calls[1]["append_rules_paths"] == [reviewed_rules]


def test_run_benchmark_case_uses_reviewed_rule_profile_when_present(tmp_path, monkeypatch):
    module = _load_module()
    target = tmp_path / "demo.py"
    reviewed_rules = tmp_path / "reviewed.yaml"
    target.write_text("print('hello')\n", encoding="utf-8")
    reviewed_rules.write_text("sources: []\nsinks: {}\nsanitisers: []\n", encoding="utf-8")

    calls = []

    def fake_run_manual_scan(**kwargs):
        calls.append(kwargs)
        output_dir = kwargs["output_dir"]
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "scan.json"
        report_path.write_text(
            json.dumps(
                {
                    "scan_metadata": {
                        "target": str(kwargs["target"]),
                        "files_scanned": 1,
                    },
                    "findings": [],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return {"written_reports": [report_path]}

    monkeypatch.setattr(module, "run_manual_scan", fake_run_manual_scan)

    result = module.run_benchmark_case(
        case={
            "case_id": "python-command-injection-profile",
            "family": "COMMAND_INJECTION",
            "target": target,
            "reviewed_rule_profile": "semgrep-python-core4",
            "reviewed_rules": None,
            "resolved_reviewed_rules": [reviewed_rules],
            "goal": "Drive the reviewed overlay through the checked-in profile entrypoint.",
        },
        output_root=tmp_path / "outputs",
        formats=["json"],
        max_depth=5,
        mismatch_limit=5,
    )

    assert result["case_id"] == "python-command-injection-profile"
    assert result["reviewed_rule_profile"] == "semgrep-python-core4"
    assert len(calls) == 2
    assert calls[0].get("reviewed_rule_profile") is None
    assert calls[1]["reviewed_rule_profile"] == "semgrep-python-core4"
    assert calls[1].get("append_rules_paths") is None


def test_owasp_score_report_computes_case_level_metrics_across_modes(tmp_path):
    module = _load_owasp_score_module()
    expected_path = tmp_path / "expectedresults-0.1.csv"
    expected_path.write_text(
        "\n".join(
            [
                "# test name, category, real vulnerability, cwe",
                "BenchmarkTest00001,pathtraver,true,22",
                "BenchmarkTest00002,pathtraver,false,22",
                "BenchmarkTest00003,cmdi,true,78",
                "BenchmarkTest00004,sqli,false,89",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = {
        "scan_metadata": {"target": str(tmp_path / "testcode"), "files_scanned": 4},
        "findings": [
            {
                "file": str(tmp_path / "BenchmarkTest00001.py"),
                "type": "PATH_TRAVERSAL",
                "triage_status": "likely",
            },
            {
                "file": str(tmp_path / "BenchmarkTest00002.py"),
                "type": "PATH_TRAVERSAL",
                "triage_status": "needs-review",
            },
            {
                "file": str(tmp_path / "BenchmarkTest00003.py"),
                "type": "COMMAND_INJECTION",
                "triage_status": "suppressed",
            },
            {
                "file": str(tmp_path / "BenchmarkTest00004.py"),
                "type": "PATH_TRAVERSAL",
                "triage_status": "likely",
            },
        ],
    }

    summary = module.score_report(
        report,
        module.load_expected_cases(expected_path),
        families=["PATH_TRAVERSAL", "COMMAND_INJECTION"],
    )

    all_mode = summary["modes"]["all"]
    visible_mode = summary["modes"]["visible"]
    high_conf_mode = summary["modes"]["high-confidence"]

    path_all = next(item for item in all_mode["families"] if item["family"] == "PATH_TRAVERSAL")
    cmd_all = next(item for item in all_mode["families"] if item["family"] == "COMMAND_INJECTION")
    cmd_visible = next(item for item in visible_mode["families"] if item["family"] == "COMMAND_INJECTION")

    assert path_all["tp"] == 1
    assert path_all["fp"] == 2
    assert path_all["fn"] == 0
    assert path_all["detected_case_count"] == 3
    assert cmd_all["tp"] == 1
    assert cmd_all["fp"] == 0
    assert cmd_all["fn"] == 0
    assert cmd_visible["tp"] == 0
    assert cmd_visible["fn"] == 1
    assert high_conf_mode["aggregate"]["detected_case_count"] == 2


def test_owasp_score_report_auto_selects_mapped_families(tmp_path):
    module = _load_owasp_score_module()
    expected_path = tmp_path / "expectedresults-1.2.csv"
    expected_path.write_text(
        "\n".join(
            [
                "# test name, category, real vulnerability, cwe",
                "BenchmarkTest01000,pathtraver,true,22",
                "BenchmarkTest01001,cmdi,false,78",
                "BenchmarkTest01002,weakrand,true,330",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = {
        "scan_metadata": {"target": str(tmp_path / "src"), "files_scanned": 3},
        "findings": [
            {
                "file": str(tmp_path / "BenchmarkTest01000.java"),
                "type": "PATH_TRAVERSAL",
                "triage_status": "confirmed",
            }
        ],
    }

    summary = module.score_report(report, module.load_expected_cases(expected_path))

    assert summary["families"] == ["COMMAND_INJECTION", "PATH_TRAVERSAL", "WEAK_RANDOMNESS"]
    assert summary["expected_case_count"] == 3
    assert summary["modes"]["all"]["aggregate"]["tp"] == 1
    assert summary["modes"]["all"]["aggregate"]["fn"] == 1


def test_ai_finding_infers_language_from_path_for_old_semgrep_metadata():
    from scripts.run_ai_multiagent_benchmark import to_ai_finding
    finding = to_ai_finding({"id": "x", "file_path": "app.py", "line_number": 1,
                             "language": "['python', 'flask']", "type": "SQL_INJECTION"})
    assert finding.language.value == "python"
