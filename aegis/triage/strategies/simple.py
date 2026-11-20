"""S0 (không triage) và S1 (single-LLM một lượt)."""
from __future__ import annotations

from ...ir.models import EvidencePack, Finding, Label, Verdict
from ...llm.client import LLM
from ..base import Tracked, ask_json, finding_header, parse_label


class NoTriage:
    name = "S0_none"

    def triage(self, finding: Finding, pack: EvidencePack) -> Verdict:
        return Verdict(finding_id=finding.id, label=Label.TP, confidence=1.0, strategy=self.name,
                       reasoning="raw SAST, không lọc")


SINGLE_SYSTEM = ('Bạn là reviewer SAST. Quyết định finding là true_positive hay false_positive dựa DUY NHẤT vào bằng chứng. '
                 'Nếu kết luận false_positive phải trích ref (vd "app.py:10-20") có trong bằng chứng. '
                 'Trả JSON {"label":"true_positive|false_positive","confidence":0-1,"reasoning":"...","cited_refs":[]}.')


class SingleLLM:
    name = "S1_single"

    def __init__(self, llm: LLM):
        self.llm = llm

    def triage(self, finding: Finding, pack: EvidencePack) -> Verdict:
        t = Tracked(self.llm)
        data = ask_json(self.llm, SINGLE_SYSTEM, f"{finding_header(finding)}\n\n{pack.render()}")
        label, conf, why, refs = parse_label(data)
        return t.fill(Verdict(finding_id=finding.id, label=label, confidence=conf, reasoning=why,
                              cited_refs=refs, strategy=self.name))
