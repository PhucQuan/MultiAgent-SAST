---
name: aegis-v3-witness
description: Lane xác nhận động: đọc báo cáo Shannon (pentester AI, AGPL) và nâng finding tĩnh đã có exploit thật lên TRUE_POSITIVE. Use khi có app đang chạy và cần bằng chứng PoC.
---

# Aegis Witness (Shannon)

Code: `aegis/witness/shannon.py`. Shannon là AGPL-3.0 nên chỉ chạy như tiến trình riêng (`npx @keygraph/shannon start --url <url> --repo <path>`, cần Docker + Node 22) rồi đọc báo cáo Markdown.
- `parse_report` lấy exploit đã xác nhận; `match_findings` ghép theo họ CWE + token đường dẫn.
- Dùng: `aegis scan <path> --shannon-report report.md`.
- Không dùng trong benchmark tĩnh. Không chép prompt/code Shannon vào repo.
