# Bảng so sánh Aegis với các baseline (sinh tự động)

## Bảng A — OWASP Benchmark, cùng 20 tệp (seed 42)

So trên đúng các ca mà baseline chạy xong (ca baseline bị timeout hoặc lỗi được loại khỏi cả hai phía).

| Đối chứng | Hệ thống | Mô hình | Số ca | TP | FP | TN | FN | Precision | Recall | F1 | Token / ca | Chi phí báo cáo |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| vs ReAct cùng mô hình (20/20 ca) | `aegis_grounded` | Qwen/Qwen3.8-27B-FP8 | 20 | 9 | 2 | 8 | 1 | 0.818 | 0.900 | **0.857** | 1,846 | — |
| vs ReAct cùng mô hình (20/20 ca) | `generic_react_agent` | Qwen/Qwen3.8-27B-FP8 | 20 | 10 | 1 | 9 | 0 | 0.909 | 1.000 | **0.952** | 2,512 | — |
| vs `codex_cli` (16/20 ca) | `aegis_grounded` | Qwen/Qwen3.8-27B-FP8 | 16 | 7 | 2 | 6 | 1 | 0.778 | 0.875 | **0.824** | 1,862 | — |
| vs `codex_cli` (16/20 ca) | `codex_cli` | gpt-6.2-sol | 16 | 8 | 1 | 7 | 0 | 0.889 | 1.000 | **0.941** | 72,246 | — |
| vs `claude_code` | _chưa chạy_ | | | | | | | | | | | |

Nguồn: `artifacts/aegis_v3/owasp_rerun_20261217/seed42/summary.json`, `artifacts/aegis_v3/owasp_vs_codex/summary.json`

## Bảng B — 10 kho mã CVE thật, cùng mã nguồn, kiểm toán mù

| Hệ thống | Chạm đúng tệp vá | Trúng dòng ±30 (mọi CWE) | Trúng dòng ±30 (đúng CWE) | Bản `fixed` vẫn báo ±30 (↓) | Finding TB / repo | Tổng token | Token / lần chạm đúng tệp | Thời gian (s) | Chi phí báo cáo | Lỗi |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `semgrep` | 5/10 | 5/10 | 1/10 | 5/10 | 16.7 | 0 | 0 | 439 | — | 0 |
| `aegis_autonomous` (*) | 8/10 | 7/10 | 3/10 | 6/10 | 25.9 | 947,653 | 61,293 | 3,534 | — | 0 |
| `generic_react_agent` | 2/10 | 1/10 | 0/10 | 0/10 | 0.2 | 616,193 | 156,348 | 644 | — | 0 |
| `codex_cli` | _chưa chạy_ | | | | | | | | | |
| `claude_code` | _chưa chạy_ | | | | | | | | | |
| `aegis_variant_patch_informed` (có git diff) | 7/10 | 7/10 | 7/10 | 5/10 | 30.1 | 0 | 0 | 14 | — | 0 |

Mô hình của Aegis và agent ReAct: Qwen/Qwen3.8-27B-FP8.
(*) Token của `aegis_autonomous` là cận dưới: khi chạy lượt này, một lỗi đo đã làm mất phần token của các lần triage (lỗi đã sửa ngày 17/12/2026). Vì vậy token / lần chạm đúng tệp của Aegis thực tế có thể cao hơn số trong bảng.

Nguồn: `artifacts/aegis_v3/real_cve_vs_harness/summary.json`
