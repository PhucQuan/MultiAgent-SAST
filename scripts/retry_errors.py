"""Xóa kết quả CVE bị lỗi dịch vụ (status=error) để chạy lại; chỉ xóa lỗi gọi mô hình, không động vào kết quả hợp lệ."""
import json
from pathlib import Path

n = 0
for p in Path(r"D:\aegis_work\cve_eval").glob("*.json"):
    if p.name.startswith("summary"):
        continue
    d = json.loads(p.read_text(encoding="utf-8"))
    if d.get("status") == "error":
        p.unlink(); n += 1
print("đã xóa", n, "kết quả lỗi để chạy lại")
