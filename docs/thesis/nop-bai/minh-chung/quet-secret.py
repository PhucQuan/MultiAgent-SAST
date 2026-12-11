"""Quét mẫu khóa bí mật trên mọi tệp văn bản được Git theo dõi (phiên bản hiện tại). Chỉ ghi tên mẫu, tệp và dòng.

    python -I -X utf8 docs/thesis/nop-bai/minh-chung/quet-secret.py
"""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
OUT = Path(__file__).resolve().parent / "do-lai-2026-12-10" / "quet-secret-HEAD.txt"
PATTERNS = {
    "openai-sk": r"sk-[A-Za-z0-9]{20,}",
    "aws-akia": r"AKIA[0-9A-Z]{16}",
    "github-pat": r"gh[pousr]_[A-Za-z0-9]{30,}",
    "private-key": r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "env-api-key": r"API_KEY\s*=\s*['\"]?[A-Za-z0-9_\-]{16,}",
}
SKIP = {".png", ".jpg", ".docx", ".pdf", ".zip", ".woff", ".woff2", ".ico", ".xlsx", ".pptx", ".lock"}

files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8").stdout.splitlines()
hits = []
for name in files:
    path = ROOT / name
    if path.suffix.lower() in SKIP or "node_modules" in name:
        continue
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        continue
    for label, pattern in PATTERNS.items():
        for m in re.finditer(pattern, text):
            hits.append((label, name, text.count("\n", 0, m.start()) + 1))
lines = ["Quét mẫu khóa bí mật trên mọi tệp văn bản được Git theo dõi (HEAD). Chỉ ghi tên mẫu, tệp, dòng; không ghi nội dung.",
         f"Số tệp quét: {len(files)}", f"Số khớp: {len(hits)}"] + [f"{a}\t{b}:{c}" for a, b, c in hits]
OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(lines[1], lines[2])
