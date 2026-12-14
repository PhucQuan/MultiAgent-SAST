# Apples-to-Apples Multi-Language Variant Benchmark (Python / Java / PHP)

- **Families:** 12 (4 Java, 4 PHP, 4 Python) | **Total cases:** 48 (36 vulnerable, 12 patched)
- **LLM Model (for agent baselines):** `Qwen/Qwen3.8-27B-FP8`

| Method | TP | FP | TN | FN | Precision | Recall | F1 | Time (s) | Total Tokens | LLM Calls | Tool Calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `semgrep_traditional` | 24 | 4 | 8 | 12 | 0.857 | 0.667 | 0.750 | 32.99 | 0 | 0 | 0 |
| `sink_only` | 33 | 12 | 0 | 3 | 0.733 | 0.917 | 0.815 | 0.02 | 0 | 0 | 0 |
| `any_guard` | 28 | 0 | 12 | 8 | 1.000 | 0.778 | 0.875 | 0.04 | 0 | 0 | 0 |
| `aegis_patch_delta` | 36 | 0 | 12 | 0 | 1.000 | 1.000 | 1.000 | 0.08 | 0 | 0 | 0 |
| `generic_react_harness` | 36 | 1 | 11 | 0 | 0.973 | 1.000 | 0.986 | 174.98 | 74448 | 166 | 118 |
| `aegis_patch_delta_verify` | 36 | 0 | 12 | 0 | 1.000 | 1.000 | 1.000 | 105.47 | 37086 | 36 | 0 |

## Aegis Patch-Delta Breakdown

- **Before-Patch Recall:** 12/12
- **After-Patch Specificity (Patched -> Guarded):** 12/12
- **Incomplete-Guard Recall:** 12/12
- **Cross-File Sibling Variant Recall:** 12/12
- **Cross-File Sibling Entry-Reachable:** 12/12
