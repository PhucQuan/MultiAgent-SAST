# OWASP Benchmark Head-to-Head (20 Balanced Cases: Python + Java, Model=Qwen/Qwen3.8-27B-FP8, Zero Label Leakage)

| System | TP | FP | TN | FN | Precision | Recall | F1 | Time (s) | Total Tokens | LLM Calls | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `semgrep` | 5 | 5 | 5 | 5 | 0.500 | 0.500 | 0.500 | 104.04 | 0 | 0 | 0 |
| `aegis_grounded` | 9 | 1 | 9 | 1 | 0.900 | 0.900 | 0.900 | 15.45 | 34022 | 20 | 0 |
| `generic_react_agent` | 9 | 1 | 9 | 1 | 0.900 | 0.900 | 0.900 | 9.05 | 53913 | 65 | 0 |
