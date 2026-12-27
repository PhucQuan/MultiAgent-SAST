"""S2: single-agent có tool (ReAct giới hạn bước). Evidence mới thu được được thêm vào pack."""
from __future__ import annotations

import re
from pathlib import Path

from ...ir.models import Evidence, EvidencePack, Finding, Verdict
from ...llm.client import LLM
from ..base import Tracked, ask_json, finding_header, parse_label

SYSTEM = (
    'Bạn là reviewer SAST có công cụ. Mỗi lượt trả MỘT JSON:\n'
    '  {"action":"read_file","file":"...","start":N,"end":M}\n'
    '  {"action":"grep","pattern":"regex"}\n'
    '  {"action":"slice","file":"...","line":N}   (các dòng ảnh hưởng tới giá trị tại dòng N)\n'
    '  {"action":"callers","name":"ten_ham"}   (nơi hàm được gọi)\n'
    '  {"action":"function","file":"...","name":"ten_ham"}   (toàn bộ thân hàm)\n'
    '  {"action":"sast","file":"..."}   (chạy một engine SAST khác (Bandit) trên tệp để đối chiếu)\n'
    '  {"action":"final","label":"true_positive|false_positive","confidence":0-1,"reasoning":"...","cited_refs":["file:a-b"]}\n'
    'false_positive phải trích ref có trong bằng chứng (kể cả bằng chứng từ tool).'
)


class ToolBox:
    def __init__(self, root: Path, max_chars: int = 3000):
        self.root, self.max_chars = Path(root), max_chars

    def _safe(self, rel: str) -> Path | None:
        p = (self.root / rel).resolve()
        return p if self.root.resolve() in p.parents and p.is_file() else None  # chặn path traversal

    def read_file(self, rel: str, start: int, end: int) -> Evidence | None:
        p = self._safe(rel)
        if not p:
            return None
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        start, end = max(1, int(start)), min(len(lines), int(end))
        # Cắt theo dòng trọn vẹn và ghi đúng dòng cuối đã đọc. Trước đây cắt ngầm theo ký tự nên ref nói "1-230"
        # trong khi nội dung dừng ở dòng 64, và tác tử tưởng đã đọc hết.
        out: list[str] = []
        size, last = 0, start - 1
        for i in range(start, end + 1):
            row = f"{i:>4}| {lines[i - 1]}"
            if out and size + len(row) + 1 > self.max_chars:
                break
            out.append(row[: self.max_chars])
            size, last = size + len(row) + 1, i
        body = "\n".join(out)
        if last < end:
            body += f"\n(đã cắt vì giới hạn độ dài: đọc tiếp từ dòng {last + 1})"
        return Evidence(kind="code_slice", ref=f"{rel}:{start}-{max(last, start)}", content=body)

    def slice(self, rel: str, line: int) -> Evidence | None:
        from ...evidence.slice import slice_evidence
        p = self._safe(rel)
        return slice_evidence(rel, p.read_text(encoding="utf-8", errors="replace"), int(line)) if p else None

    def callers(self, name: str) -> Evidence | None:
        from ...evidence.builder import find_callers
        hits = find_callers(self.root, str(name))
        if not hits:
            return None
        return Evidence(kind="call_path", ref=f"{hits[0][0]}:{hits[0][1]}-{hits[0][1]}", content="\n".join(f"{f}:{text}" for f, text in hits))

    def function(self, rel: str, name: str) -> Evidence | None:
        import ast
        p = self._safe(rel)
        if not p:
            return None
        src = p.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return None
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name:
                return self.read_file(rel, n.lineno, n.end_lineno or n.lineno)
        return None

    def sast(self, rel: str) -> Evidence | None:
        """Second opinion from another SAST engine (Bandit) on one file. Lets the agent cross-check a finding against
        an independent rule set instead of only reading code. Returns the engine's hits on that file, or None."""
        import json
        import shutil
        import subprocess
        import sys

        p = self._safe(rel)
        if not p:
            return None
        from ...detect.bandit import parse_bandit
        args = ["-f", "json", "-q", "--confidence-level", "low", str(p)]
        exe = shutil.which("bandit")
        cmd = [exe, *args] if exe else [sys.executable, "-m", "bandit", *args]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=120, encoding="utf-8",
                                 errors="replace")
            report = json.loads(out.stdout) if out.stdout.strip() else {"results": []}
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
            return None
        hits = parse_bandit(report, str(self.root))
        if not hits:
            return Evidence(kind="tool_result", ref=f"{rel}:1-1",
                            content=f"bandit reported no findings in {rel}")
        lines = [f"{h.rule_id} {h.cwe or '?'} at {rel}:{h.line} — {h.message[:120]}" for h in hits[: 20]]
        return Evidence(kind="tool_result", ref=f"{rel}:{hits[0].line}-{hits[0].line}",
                        content="bandit (second SAST engine) findings:\n" + "\n".join(lines))

    def grep(self, pattern: str, limit: int = 15) -> Evidence | None:
        try:
            rx = re.compile(pattern)
        except re.error:
            return None
        hits = []
        for p in self.root.rglob("*"):
            if not p.is_file() or {".git", "node_modules", ".venv", "__pycache__"} & set(p.parts):
                continue
            if p.suffix not in {".py", ".java", ".js", ".ts", ".php"}:
                continue
            try:
                for i, text in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    if rx.search(text):
                        hits.append(f"{p.relative_to(self.root)}:{i}: {text.strip()[:160]}")
                        if len(hits) >= limit:
                            break
            except OSError:
                continue
            if len(hits) >= limit:
                break
        if not hits:
            return None
        first = hits[0].split(":")
        return Evidence(kind="call_path", ref=f"{first[0]}:{first[1]}-{first[1]}", content="\n".join(hits))


class AgentWithTools:
    name = "S2_agent_tools"
    system = SYSTEM

    def __init__(self, llm: LLM, toolbox: ToolBox, max_steps: int = 4):
        self.llm, self.tools, self.max_steps = llm, toolbox, max_steps

    def triage(self, finding: Finding, pack: EvidencePack) -> Verdict:
        return self._review(finding, pack.model_copy(deep=True))

    def _review(self, finding: Finding, pack: EvidencePack) -> Verdict:
        t = Tracked(self.llm)
        trace: list[dict] = []
        for step in range(self.max_steps + 1):
            force = step == self.max_steps
            user = f"{finding_header(finding)}\n\n{pack.render()}"
            if force:
                user += "\n\nTool budget exhausted: you must return action=final now."
            data = ask_json(self.llm, self.system, user) or {}
            trace.append(data)
            act = data.get("action")
            if act == "final" or force or act not in {"read_file", "grep", "slice", "callers", "function", "sast"}:
                label, conf, why, refs = parse_label(data)
                v = Verdict(finding_id=finding.id, label=label, confidence=conf, reasoning=why,
                            cited_refs=refs, strategy=self.name, transcript=trace)
                v.policy_events.append(f"tool_steps={step}")
                v.extra_refs = sorted(pack.refs())
                return t.fill(v)
            try:
                if act == "read_file":
                    ev = self.tools.read_file(data.get("file", ""), data.get("start", 1), data.get("end", 1))
                elif act == "slice":
                    ev = self.tools.slice(data.get("file", ""), data.get("line", 1))
                elif act == "callers":
                    ev = self.tools.callers(data.get("name", ""))
                elif act == "function":
                    ev = self.tools.function(data.get("file", ""), str(data.get("name", "")))
                elif act == "sast":
                    ev = self.tools.sast(data.get("file", ""))
                else:
                    ev = self.tools.grep(str(data.get("pattern", "")))
            except (ValueError, TypeError):
                ev = None
            if ev and ev.ref not in pack.refs():
                pack.items.append(ev)
            else:
                trace.append({"note": "tool không trả bằng chứng mới"})
        raise AssertionError("unreachable")


VERIFIER_SYSTEM = (
    "You are an independent security verifier. A scout reported the finding below with a traced route from an entry "
    "point to a dangerous sink. Do not trust the scout. Your job is to try to prove the finding is NOT exploitable.\n"
    "Read the whole call chain: the entry point, every function on the route, and the functions the sink line calls "
    "(guards often live one call deeper). Look for authentication or permission checks, validation, allow-lists, "
    "path containment (resolve + relative_to), parameter binding, escaping, and values that are constants.\n"
    "Each turn, return ONE JSON object:\n"
    '  {"action":"read_file","file":"...","start":N,"end":M}\n'
    '  {"action":"function","file":"...","name":"func_name"}   (full body of a function)\n'
    '  {"action":"callers","name":"func_name"}\n'
    '  {"action":"slice","file":"...","line":N}   (lines that influence the value at line N)\n'
    '  {"action":"grep","pattern":"regex"}\n'
    '  {"action":"sast","file":"..."}   (run a second SAST engine (Bandit) on the file for an independent opinion)\n'
    '  {"action":"final","label":"true_positive|false_positive|abstain","confidence":0-1,"reasoning":"...",'
    '"cited_refs":["file:a-b"]}\n'
    "true_positive only if you can name the source line, the sink line and show that no guard on the path stops the "
    "attacker value; cite those lines. false_positive must cite the guard or the constant you found. If you could not "
    "read enough code to decide, answer abstain. Every cited ref must come from the evidence shown to you."
)


class RouteVerifier(AgentWithTools):
    """Critic for traced routes: same tools as S2, adversarial instructions, a larger read budget."""
    name = "S2_route_verifier"
    system = VERIFIER_SYSTEM

    def __init__(self, llm: LLM, toolbox: ToolBox, max_steps: int = 6):
        super().__init__(llm, toolbox, max_steps)

    def triage(self, finding: Finding, pack: EvidencePack) -> Verdict:
        """Code the tools read during the review is evidence collected by the system, so it joins the finding's pack.

        Without this the policy only knew the initial pack and rejected every citation of code the verifier had opened."""
        own = pack.model_copy(deep=True)
        v = self._review(finding, own)
        have = pack.refs()
        pack.items += [e for e in own.items if e.ref not in have]
        return v
