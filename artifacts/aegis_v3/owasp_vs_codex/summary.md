# OWASP Benchmark Head-to-Head (20 Balanced Cases: Python + Java, Model=Qwen/Qwen3.8-27B-FP8, Zero Label Leakage)

| System | TP | FP | TN | FN | Precision | Recall | F1 | Time (s) | Total Tokens | LLM Calls | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `semgrep` | 5 | 5 | 5 | 5 | 0.500 | 0.500 | 0.500 | 30.75 | 0 | 0 | 0 |
| `aegis_grounded` | 9 | 3 | 7 | 1 | 0.750 | 0.900 | 0.818 | 23.11 | 0 | 0 | 0 |
| `codex_cli` | 8 | 1 | 9 | 2 | 0.889 | 0.800 | 0.842 | 996.16 | 1155938 | 0 | 4 |
