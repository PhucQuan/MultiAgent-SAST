"""Xuất nhật ký prompt gốc từ bản ghi tự động của Claude Code.

Cách chạy (Windows):
    python -I -X utf8 xuat-nhat-ky-ai.py <thư mục bản ghi .jsonl> <thư mục đích>

Đọc mọi tệp .jsonl trong thư mục bản ghi, lấy các tin nhắn do người dùng gõ
(bỏ kết quả công cụ, nội dung hệ thống tự chèn, tin nhắn tóm tắt khi nối phiên),
che các chuỗi trông giống khóa bí mật, rồi ghi:
  - prompts-goc.json: toàn văn từng prompt kèm thời gian và mô hình trả lời;
  - nhat-ky-ai-bang.md: bảng rút gọn (mỗi prompt tối đa 300 ký tự).
Nhãn "Dùng cho phần" của bản trước (nếu có trong prompts-goc.json cũ) được giữ nguyên.
"""
from __future__ import annotations

import glob
import json
import os
import re
import sys

SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"(?i)((?:api|secret|access)[_-]?key\s*[=:]\s*)[^\s\"']{8,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]
INJECTED_PREFIXES = ("Base directory for this skill", "<", "Caveat:", "[Request interrupted")


def redact(text: str) -> str:
    for pat in SECRET_PATTERNS:
        if pat.groups:
            text = pat.sub(lambda m: m.group(1) + "[ĐÃ CHE]", text)
        else:
            text = pat.sub("[ĐÃ CHE]", text)
    return text


def user_text(msg: dict) -> str:
    content = msg.get("content")
    if isinstance(content, list):
        return " ".join(x.get("text", "") for x in content if isinstance(x, dict) and x.get("type") == "text").strip()
    return (content or "").strip()


def collect(src: str) -> list[dict]:
    rows: list[dict] = []
    for path in sorted(glob.glob(os.path.join(src, "*.jsonl"))):
        events = []
        with open(path, encoding="utf8", errors="replace") as fh:
            for line in fh:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        for i, ev in enumerate(events):
            if ev.get("type") != "user" or ev.get("isMeta") or ev.get("isSidechain"):
                continue
            text = user_text(ev.get("message", {}))
            if not text or text.startswith(INJECTED_PREFIXES) or "This session is being continued" in text:
                continue
            model = None
            for nxt in events[i + 1 : i + 40]:
                if nxt.get("type") == "assistant":
                    model = nxt.get("message", {}).get("model")
                    break
            rows.append({"ts": ev.get("timestamp", ""), "model": model, "prompt": redact(text)})
    rows.sort(key=lambda r: r["ts"])
    return rows


def main() -> None:
    src, dst = sys.argv[1], sys.argv[2]
    old_path = os.path.join(dst, "prompts-goc.json")
    labels: dict[str, str] = {}
    if os.path.exists(old_path):
        with open(old_path, encoding="utf8") as fh:
            for r in json.load(fh):
                if r.get("purpose"):
                    labels[r["ts"]] = r["purpose"]
    rows = collect(src)
    for n, r in enumerate(rows, 1):
        r["stt"] = n
        if r["ts"] in labels:
            r["purpose"] = labels[r["ts"]]
    ordered = [{k: r.get(k) for k in ("stt", "ts", "model", "purpose", "prompt")} for r in rows]
    with open(old_path, "w", encoding="utf8") as fh:
        json.dump(ordered, fh, ensure_ascii=False, indent=1)
    lines = ["| STT | Ngày giờ (UTC) | Mô hình | Prompt gốc (rút gọn) |", "|---|---|---|---|"]
    for r in ordered:
        p = r["prompt"].replace("|", "\\|").replace("\r", "").replace("\n", " ")
        if len(p) > 300:
            p = p[:300] + " … [đầy đủ trong prompts-goc.json]"
        lines.append(f"| {r['stt']} | {r['ts'][:16].replace('T', ' ')} | {r['model'] or '(không rõ)'} | {p} |")
    with open(os.path.join(dst, "nhat-ky-ai-bang.md"), "w", encoding="utf8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"{len(ordered)} prompt, từ {ordered[0]['ts'][:10]} đến {ordered[-1]['ts'][:10]}")


if __name__ == "__main__":
    main()
