# Scripts

This directory is for operational scripts that support the thesis workflow.

## Good candidates

- benchmark runners
- SARIF export helpers
- result aggregation scripts
- chart generation helpers
- dataset preparation utilities

## Current examples

- `manual_smoke.py`: quick CLI/workflow smoke checks
- `manual_graph_smoke.py`: graph-core smoke checks without Tree-sitter
- `benchmark_python_graph_ablation.py`: synthetic ablation runner for Python graph v1.2
- `scan_target.py`: manual wrapper for scanning any local file or repository target
  - supports `--exclude-dir`, `--exclude-glob`, `--exclude-profile`, and `--progress-every` for large repo scans
  - auto-applies a conservative `baseline` exclusion profile for directory scans
  - supports `--artifact-profile`, `--keep-last`, `--view`, and `--no-save` for lighter terminal-first demo scans
  - supports checked-in reviewed overlays such as `--reviewed-rule-profile semgrep-python-core4` and `--reviewed-rule-profile semgrep-python-ssrf`
- `analyze_scan_report.py`: summarize one JSON report or compare two reports after manual scans
  - highlights top finding families, source/sink patterns, duplicate groups, and optional source-pattern mismatches
- `import_semgrep_subset.py`: normalize a reviewable Semgrep taint-rule subset into the Aegis review schema
  - accepts either one Semgrep YAML/JSON file or a whole directory tree such as `refs/rule_sources/semgrep-rules/python/flask`
  - keeps provenance metadata per source document and is meant for human-reviewed seed imports
  - useful local reference roots after cloning external corpora:
    - `refs/rule_sources/semgrep-rules/python`
    - `refs/rule_sources/semgrep-rules/java`
    - `refs/rule_sources/pmd/pmd-java/src/main/resources/category/java/security.xml`
    - `refs/rule_sources/find-sec-bugs/findsecbugs-plugin/src/main/resources/injection-sinks`
    - `refs/rule_sources/find-sec-bugs/findsecbugs-plugin/src/main/resources/taint-config`
  - PMD and FindSecBugs are best treated here as Java reference corpora and baseline sources, not direct runtime detector inputs
  - example:
    ```powershell
    python scripts/import_semgrep_subset.py `
      refs/rule_sources/semgrep-rules/python/flask `
      --output reports/rule_review/semgrep_flask.normalized.json `
      --language python `
      --snapshot-version semgrep-python-flask-v1
    ```
- `build_rule_draft_bundle.py`: build an AI-ready prompt pack plus a starter normalized draft from a natural-language description and a local seed snapshot
  - meant for the Rule Workbench flow `description -> draft -> validate -> review`, not for direct detector ingestion
- `compare_reviewed_bundle_scan.py`: run default rules and one reviewed legacy bundle side by side on a small target
  - accepts either `--reviewed-rules <path>` or `--reviewed-rule-profile semgrep-python-core4`
  - writes `comparison_summary.json` so the team can record Phase 1 smoke results for the thesis
- `run_benchmark_v1.py`: run the reviewed-bundle mini benchmark across the 3 Python V1 families
  - aggregates per-case `comparison_summary.json` files into one `benchmark_summary.json` and Markdown report
  - benchmark manifests can now point to a checked-in `reviewed_rule_profile` or an explicit `reviewed_rules` path
  - also supports custom manifests such as `datasets/benchmark/reviewed_bundle_v1/cases_sql_injection_extension.json` and `cases_ssrf_extension.json`
- `run_ai_triage_overlay.py`: review an existing JSON report with the AI triage layer after deterministic scanning
  - reads `triage_input` from exported findings, prints a compact terminal summary, and only writes one overlay JSON when `--output` is provided
- `report_console.py`: terminal-first viewer and cleanup helper for `manual_targets`, `rule_review_smoke`, and benchmark artifacts
  - supports `runs`, `show`, and `clean` subcommands so demo/review flows do not have to dig through timestamped directories

## Guidelines

- keep scripts small and task-specific
- prefer calling package code instead of duplicating logic
- document inputs and outputs at the top of each script

## Chấm OWASP Benchmark Python bằng Aegis v3

Lệnh bên dưới chấm **luồng sản phẩm mặc định**: Aegis và Semgrep cùng quét mã, hệ thống hợp nhất cảnh báo trùng, sau đó đối chiếu 1.230 ca với nhãn OWASP. Đây không phải kết quả riêng của bộ lọc S1. Hai lớp khám phá LLM và phân loại đa tác tử là tùy chọn, không nằm trong điểm số mặc định; vì vậy máy chấm không cần khóa API hay tệp `.env.local`.

### Chạy trên Windows

Máy cần Git, Python 3.12 và kết nối Internet để tải bộ dữ liệu, thư viện và cấu hình quét Semgrep. Mở PowerShell:

```powershell
git clone https://github.com/PhucQuan/MultiAgent-SAST.git C:\Aegis-SAST
Set-Location C:\Aegis-SAST
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install semgrep
git clone https://github.com/OWASP-Benchmark/BenchmarkPython.git datasets\BenchmarkPython
python scripts/benchmark_full_product.py
```

Lệnh cuối quét toàn bộ `testcode` rồi in bảng theo 14 nhóm lỗi. Báo cáo chi tiết được lưu trong thư mục có thời điểm chạy dưới `reports\benchmark\full_product\`, gồm báo cáo quét hợp nhất, bảng CSV, Markdown và JSON. Nếu bộ dữ liệu đã nằm ở nơi khác, truyền đường dẫn thư mục làm đối số:

```powershell
python scripts/benchmark_full_product.py D:\BenchmarkPython
```

Bảng có TP, FP, FN, TN, Precision, Recall, F1 và điểm OWASP. Điểm theo từng nhóm dùng công thức 100 × (Recall − FPR), rồi lấy trung bình 14 nhóm. Bộ chấm so khớp CWE trong phát hiện gốc của hai engine với CWE chuẩn của từng ca, sau đó gộp trùng theo mã ca và CWE. Vì vậy điểm này được tính theo CWE, không dựa riêng vào họ lỗ hổng đã hợp nhất. Có thể dùng tùy chọn `--score-existing-dir` để chấm lại báo cáo đã có mà không quét lại. Hãy khóa mã và cấu hình trước khi chạy tập thi; không dùng kết quả tập thi để tiếp tục điều chỉnh bộ quét.

### Phép chấm làn nghiên cứu S1

`scripts/run_trace_e2e.py` là thí nghiệm riêng cho đề cử tuyến và bộ lọc LLM S1. Lệnh này cần cấu hình mô hình và không đại diện cho luồng sản phẩm mặc định ở phần trên. Dùng nó khi cần tái lập riêng thí nghiệm nghiên cứu, không dùng thay cho lệnh chấm toàn bộ luồng mặc định.

### Chấm trên tập phát triển khi còn điều chỉnh

Chỉ dùng lệnh dưới đây trong giai đoạn hoàn thiện quy trình:

```powershell
$env:AEGIS_WORK = "D:\aegis_work"
python scripts/run_trace_e2e.py dev `
  --benchmark-root D:\BenchmarkPython `
  --output-dir D:\aegis_work\results\aegis_owasp_dev *> D:\aegis_work\logs\aegis_owasp_dev.log
```

Thư mục kết quả chứa bảng tổng hợp cùng hồ sơ lọc cơ bản và hồ sơ cổng đường đi. Chỉ diễn giải số đo cổng khi bộ đếm lỗi gọi API bằng không. Tập thi là phép đánh giá cuối, không dùng để sửa mã, lời nhắc hay luật.
