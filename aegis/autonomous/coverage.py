"""Sổ độ phủ: ghi lại những gì đã được xem xét và từng mục khép lại ra sao, kể cả khi không tìm thấy lỗi.

Danh sách cảnh báo chỉ trả lời "tìm thấy gì". Sổ độ phủ trả lời thêm "đã xem những chỗ nào, kết luận ra sao, chỗ nào còn dở",
để người đọc báo cáo biết phần không có cảnh báo là đã kiểm tra hay chỉ là chưa ai xem. Ý tưởng lấy từ sổ coverage của Strix;
cài đặt viết riêng. Mỗi dòng ghi rõ nguồn: máy quan sát (static_trace) hay tác tử điều tra (investigator).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

OUTCOMES = ("reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up")
NEEDS_EVIDENCE = frozenset({"ruled_out", "not_applicable", "needs_follow_up", "no_issue_found"})
# thứ hạng để một kết luận mạnh hơn ghi đè kết luận yếu hơn trên cùng (bề mặt, rủi ro)
_RANK = {"needs_follow_up": 0, "no_issue_found": 1, "not_applicable": 1, "ruled_out": 2, "reported": 3}


@dataclass
class CoverageEntry:
    surface: str
    risk_area: str
    outcome: str
    evidence: str
    source: str  # static_trace | investigator
    updated: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))

    def to_dict(self) -> dict[str, str]:
        return {
            "surface": self.surface, "risk_area": self.risk_area, "outcome": self.outcome,
            "evidence": self.evidence, "source": self.source, "updated": self.updated,
        }


class CoverageLedger:
    def __init__(self) -> None:
        self._rows: dict[tuple[str, str], CoverageEntry] = {}

    @staticmethod
    def _key(surface: str, risk_area: str) -> tuple[str, str]:
        return surface.strip().lower(), risk_area.strip().upper()

    def record(self, surface: str, risk_area: str, outcome: str, evidence: str, source: str) -> CoverageEntry:
        outcome = outcome.strip().lower().replace("-", "_").replace(" ", "_")
        if not surface.strip() or not risk_area.strip():
            raise ValueError("surface và risk_area không được để trống")
        if outcome not in OUTCOMES:
            raise ValueError(f"outcome không hợp lệ: {outcome!r}; chọn một trong {OUTCOMES}")
        if outcome in NEEDS_EVIDENCE and not evidence.strip():
            raise ValueError(f"outcome '{outcome}' bắt buộc có evidence (nêu căn cứ hoặc phần còn thiếu)")
        key = self._key(surface, risk_area)
        old = self._rows.get(key)
        if old is not None and _RANK[old.outcome] > _RANK[outcome]:
            return old  # không hạ kết luận mạnh xuống yếu
        entry = CoverageEntry(surface.strip(), risk_area.strip().upper(), outcome, evidence.strip(), source)
        self._rows[key] = entry
        return entry

    def rows(self) -> list[CoverageEntry]:
        return sorted(self._rows.values(), key=lambda e: (-_RANK[e.outcome] if e.outcome == "needs_follow_up" else 0, e.surface, e.risk_area))

    def counts(self) -> dict[str, int]:
        out = {o: 0 for o in OUTCOMES}
        for e in self._rows.values():
            out[e.outcome] += 1
        out["total"] = len(self._rows)
        return out

    def open_items(self) -> list[CoverageEntry]:
        return [e for e in self._rows.values() if e.outcome == "needs_follow_up"]

    def load(self, rows: list[dict]) -> None:
        """Nạp lại các dòng đã lưu (không kiểm tra lại quy tắc hạ cấp vì dữ liệu vốn đã hợp lệ)."""
        for r in rows:
            entry = CoverageEntry(**{k: r[k] for k in CoverageEntry.__dataclass_fields__ if k in r})
            self._rows[self._key(entry.surface, entry.risk_area)] = entry

    def to_dict(self, limit: int = 200) -> dict:
        return {"counts": self.counts(), "rows": [e.to_dict() for e in self.rows()[:limit]]}
