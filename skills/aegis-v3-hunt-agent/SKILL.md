---
name: aegis-v3-hunt-agent
description: Agent sinh giả thuyết lỗ hổng, tự viết query CodeQL, sửa lỗi biên dịch, chạy và thu candidate mà engine gốc bỏ sót. Use when cần tăng recall ngoài rule có sẵn, hoặc nghiên cứu LLM-written queries.
---

# Aegis Hunt Agent (hướng QRS)

Code: `aegis/hunt/agent.py`, backend `aegis/detect/codeql.py` (QueryBackend).

## Quy trình
hypothesis, query `.ql`, `compile`, nếu lỗi thì sửa (tối đa `max_fix`), `run`, ra candidate (`origin=hunt`).

## Rào chắn
- Query rỗng hoặc trả quá `max_results` kết quả bị loại (quá rộng gần như là nhiễu).
- Mọi candidate vẫn phải đi qua Court như finding thường.
- Báo cáo: compile success rate, fix rounds, TP/FP của candidate hunt.
- Giấy phép CodeQL: nghiên cứu/OSS; thương mại cần phương án Semgrep. Chạy: `aegis scan <path> --hunt`.
