---
name: aegis-v3-eval
description: Chạy benchmark công bằng S0-S4 trên OWASP Benchmark Python và báo P/R/F1, FP-reduction, recall-loss, abstain, token. Use khi cần số liệu cho khóa luận.
---

# Aegis v3 Evaluation

Code: `aegis/eval/`. Chạy: `aegis bench owasp-python --root D:/BenchmarkPython --sarif <semgrep.sarif> --strategies S0 S1 S3 S4 --split test`.
- Split dev/test theo hash tên test (xác định). Tinh chỉnh (tau, prompt) CHỈ trên `dev`; báo cáo cuối CHỈ trên `test`.
- Finding chỉ tính khi CWE khớp test case; recall có mẫu số là mọi lỗ hổng thật (kể cả detector bỏ sót).
- Luôn báo cả recall-loss và chi phí token cạnh FP-reduction.
- `--limit N` là mẫu phân tầng để chạy thử; số liệu chính phải chạy toàn split.
