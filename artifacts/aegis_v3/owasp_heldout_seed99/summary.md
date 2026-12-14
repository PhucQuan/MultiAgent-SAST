# OWASP Benchmark Head-to-Head (20 Balanced Cases: Python + Java, Model=Qwen/Qwen3.8-27B-FP8, Zero Label Leakage)

| System | TP | FP | TN | FN | Precision | Recall | F1 | Time (s) | Total Tokens | LLM Calls | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `semgrep` | 5 | 5 | 5 | 5 | 0.500 | 0.500 | 0.500 | 28.49 | 0 | 0 | 0 |
| `aegis_grounded` | 9 | 2 | 8 | 1 | 0.818 | 0.900 | 0.857 | 164.25 | 0 | 0 | 0 |
| `generic_react_agent` | 9 | 1 | 9 | 1 | 0.900 | 0.900 | 0.900 | 173.40 | 55714 | 65 | 0 |
