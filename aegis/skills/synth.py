"""Tự sinh kỹ năng theo dự án (project skills), có kiểm chứng bằng mã.

Ý tưởng theo hướng IRIS / LLMDFA: thay vì viết tay tri thức cho từng dự án, cho mô hình đọc MÃ THẬT của các hàm tiện ích
dùng chung (lớp bọc yêu cầu, hàm làm sạch, hàm đọc cấu hình...) rồi ghi lại vai trò bảo mật của chúng. Không đọc nhãn
benchmark nào. Mỗi mục sinh ra phải khớp một hàm có thật (định danh do chương trình cấp) và qua kiểm tra nhẹ bằng mã;
mục không qua bị hạ xuống "trung tính" thay vì tin thẳng.

Kỹ năng được dùng làm bằng chứng bổ sung cho bộ lọc: khi cảnh báo nằm trong tệp có gọi tới hàm tiện ích, mô tả của hàm
(kèm vị trí định nghĩa để trích dẫn được) được đưa vào gói bằng chứng.
"""
from __future__ import annotations

import ast
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from ..ir.models import Evidence, Finding
from ..llm.client import LLM, extract_json

ROLES = {"source", "sanitizer", "propagator", "sink", "neutral"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", "target"}
SOURCE_HINT = re.compile(r"\b\w*(request|req)\w*\s*\.\s*\w+|getParameter|getHeader|getCookie|getQueryString|"
                         r"\.(args|form|headers|cookies|values|json|data)\b|environ|\binput\(", re.I)  # phải ĐỌC từ yêu cầu

SYSTEM = (
    "Bạn là chuyên gia phân tích bảo mật mã nguồn. Bạn được xem mã của các hàm tiện ích dùng chung trong một dự án. "
    "Với từng hàm, xác định vai trò của nó đối với dữ liệu do người dùng kiểm soát, CHỈ dựa vào mã được cho: "
    "source (trả về dữ liệu người dùng), sanitizer (làm dữ liệu an toàn cho một số loại lỗi; ghi rõ CWE), "
    "propagator (chuyển dữ liệu đi tiếp, không làm sạch), sink (thực hiện thao tác nguy hiểm; ghi rõ CWE), "
    "neutral (không liên quan, hoặc trả về giá trị không phụ thuộc đầu vào). "
    "Viết summary một câu mô tả hành vi bảo mật quan trọng, ví dụ 'trả về hằng số, bỏ qua đầu vào' hoặc "
    "'thoát ký tự HTML nhưng không thoát dấu nháy'. Nếu hàm dùng hoặc trả về một tệp của dự án được đính kèm (kịch bản, cấu hình), "
    "mô tả cả hành vi bảo mật của tệp đó, ví dụ 'trả về kịch bản chạy eval trên biến môi trường FOO, nên dữ liệu đưa vào "
    "biến môi trường có thể thành lệnh'. "
    'Trả JSON {"skills":[{"id":"...","role":"...","cwes":["CWE-79"],"summary":"..."}]} với đúng các id được cho.'
)


@dataclass
class Helper:
    id: str
    name: str
    file: str
    line: int
    end: int
    code: str


@dataclass
class Skill:
    helper: Helper
    role: str
    cwes: list[str]
    summary: str
    verified: bool

    def as_evidence(self) -> Evidence:
        cw = f" ({', '.join(self.cwes)})" if self.cwes else ""
        note = "" if self.verified else " [chưa kiểm chứng được bằng mã]"
        return Evidence(kind="project_skill", ref=f"{self.helper.file}:{self.helper.line}-{self.helper.end}",
                        content=f"Hàm tiện ích {self.helper.name}: vai trò {self.role}{cw}. {self.summary}{note}")


@dataclass
class ProjectSkills:
    skills: list[Skill] = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def for_file(self, text: str, limit: int = 4) -> list[Evidence]:
        """Kỹ năng của các hàm tiện ích được gọi trong đoạn mã này. Giữ cả hàm trung tính: biết một hàm trả về hằng số
        cũng là bằng chứng quan trọng để loại báo nhầm."""
        out = []
        for s in self.skills:
            if re.search(rf"\b{re.escape(s.helper.name)}\s*\(", text):
                out.append(s.as_evidence())
        return out[:limit]

    def enrich(self, finding: Finding, file_text: str, pack_items: list) -> None:
        pack_items.extend(self.for_file(file_text))


# ---- thu thập hàm tiện ích ----------------------------------------------------------------------
def _files(root: Path, ext: str):
    for p in sorted(root.rglob(f"*{ext}")):
        if not (SKIP_DIRS & set(p.parts)):
            yield p


def _python_helpers(root: Path) -> list[Helper]:
    out = []
    for p in _files(root, ".py"):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        lines = text.splitlines()
        rel = p.relative_to(root).as_posix()
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.name.startswith("__"):
                end = getattr(n, "end_lineno", n.lineno)
                out.append(Helper(f"{rel}:{n.lineno}", n.name, rel, n.lineno, end, "\n".join(lines[n.lineno - 1:end])))
    return out


def _java_helpers(root: Path) -> list[Helper]:
    from ..trace.java_routes import _PARSER, _text, _walk

    out = []
    for p in _files(root, ".java"):
        src = p.read_bytes()
        rel = p.relative_to(root).as_posix()
        for n in _walk(_PARSER.parse(src).root_node):
            if n.type == "method_declaration":
                name = _text(n.child_by_field_name("name"))
                a, b = n.start_point[0] + 1, n.end_point[0] + 1
                out.append(Helper(f"{rel}:{a}", name, rel, a, b, _text(n)))
    return out


def shared_helpers(root: Path, language: str = "python", min_callers: int = 2, max_helpers: int = 60,
                   max_lines: int = 60) -> list[Helper]:
    """Hàm được gọi từ ít nhất `min_callers` tệp khác tệp định nghĩa: đó là tri thức dùng chung của dự án."""
    root = Path(root)
    ext = ".java" if language == "java" else ".py"
    helpers = _java_helpers(root) if language == "java" else _python_helpers(root)
    texts = {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8", errors="replace") for p in _files(root, ext)}
    callers = defaultdict(set)
    names = {h.name for h in helpers}
    pat = re.compile(r"\b(" + "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True)) + r")\s*\(") if names else None
    if pat:
        for rel, t in texts.items():
            for m in set(pat.findall(t)):
                callers[m].add(rel)
    defined_in = defaultdict(set)
    for h in helpers:
        defined_in[h.name].add(h.file)
    # tên định nghĩa ở nhiều tệp (init, doGet, doPost...) là điểm vào của khung ứng dụng, không phải tiện ích dùng chung
    picked = [h for h in helpers if len(defined_in[h.name]) <= 2 and len(callers[h.name] - {h.file}) >= min_callers
              and h.end - h.line < max_lines]
    picked.sort(key=lambda h: -len(callers[h.name]))
    picked = picked[:max_helpers]
    _attach_referenced_files(root, picked)
    return picked


REF_FILE = re.compile(r'"([\w.-]+\.(?:sh|bat|cmd|ps1|py|xml|properties|sql|txt|conf|ini|ya?ml))"')


def _attach_referenced_files(root: Path, helpers: list[Helper], max_lines: int = 30) -> None:
    """Hàm tiện ích nhắc tới một tệp của dự án (kịch bản, cấu hình...) thì đính kèm nội dung tệp đó cho mô hình đọc."""
    index: dict[str, Path] = {}
    for p in root.rglob("*"):
        if p.is_file() and not (SKIP_DIRS & set(p.parts)):
            index.setdefault(p.name, p)
    for h in helpers:
        for name in dict.fromkeys(REF_FILE.findall(h.code)):
            p = index.get(name)
            if p is not None:
                body = "\n".join(p.read_text(encoding="utf-8", errors="replace").splitlines()[:max_lines])
                h.code += f"\n// Nội dung tệp {p.relative_to(root).as_posix()} mà hàm này dùng:\n{body}"


# ---- sinh và kiểm chứng ---------------------------------------------------------------------------
def _verify(h: Helper, role: str) -> bool:
    """Kiểm tra nhẹ bằng mã: nguồn phải chạm tới đối tượng yêu cầu; hàm làm sạch phải trả về giá trị."""
    if role == "source":
        return bool(SOURCE_HINT.search(h.code))
    if role == "sanitizer":
        return "return" in h.code
    return True


def synthesize(llm: LLM, root: str | Path, language: str = "python", batch: int = 4) -> ProjectSkills:
    helpers = shared_helpers(Path(root), language)
    for i, h in enumerate(helpers, 1):   # định danh ngắn để mô hình chép lại không sai; vị trí thật giữ trong Helper
        h.id = f"h{i}"
    by_id = {h.id: h for h in helpers}
    res = ProjectSkills(stats={"helpers": len(helpers), "accepted": 0, "unverified": 0, "rejected_ids": 0, "missing": 0})
    done: set[str] = set()

    def ask(chunk: list[Helper], attempt: int) -> None:
        user = "\n\n".join(f"### id={h.id} ({h.name})\n{h.code}" for h in chunk)
        hint = "" if attempt == 0 else "\n\nLần trước câu trả lời không đọc được; chỉ trả đúng một đối tượng JSON."
        data = extract_json(llm.chat(SYSTEM, f"Ngôn ngữ: {language}\n\n{user}{hint}")) or {}
        items = data.get("skills", []) if isinstance(data, dict) else []
        for it in items if isinstance(items, list) else []:
            if not isinstance(it, dict):
                continue
            h = by_id.get(str(it.get("id", "")))
            if h is None or h.id in done:
                res.stats["rejected_ids"] += int(h is None)      # mô hình bịa định danh: bỏ
                continue
            role = str(it.get("role", "neutral")).lower()
            role = role if role in ROLES else "neutral"
            cwes = [c for c in (str(x).upper() for x in it.get("cwes", []) or []) if re.fullmatch(r"CWE-\d+", c)]
            ok = _verify(h, role)
            res.skills.append(Skill(h, role if ok else "neutral", cwes, str(it.get("summary", ""))[:300], ok))
            done.add(h.id)
            res.stats["accepted"] += 1
            res.stats["unverified"] += int(not ok)

    for i in range(0, len(helpers), batch):
        chunk = helpers[i:i + batch]
        ask(chunk, 0)
        missing = [h for h in chunk if h.id not in done]
        if missing:            # hỏi lại một lần, từng hàm một
            for h in missing:
                ask([h], 1)
    res.stats["missing"] = len(helpers) - len(done)
    return res
