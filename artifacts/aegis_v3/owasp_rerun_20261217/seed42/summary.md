# OWASP Benchmark Head-to-Head (20 Balanced Cases: Python + Java, Model=Qwen/Qwen3.8-27B-FP8, Zero Label Leakage)

| System | TP | FP | TN | FN | Precision | Recall | F1 | Time (s) | Total Tokens | LLM Calls | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `semgrep` | 5 | 5 | 5 | 5 | 0.500 | 0.500 | 0.500 | 72.13 | 0 | 0 | 0 |
| `aegis_grounded` | 9 | 2 | 8 | 1 | 0.818 | 0.900 | 0.857 | 36.31 | 36920 | 21 | 0 |
| `generic_react_agent` | 10 | 1 | 9 | 0 | 0.909 | 1.000 | 0.952 | 5.24 | 50255 | 65 | 0 |
