"""S3: tòa án (Prosecutor / Defense / Judge) có rebuttal; S4: bọc thêm abstain.

Chống sycophancy: Judge chỉ thấy lập luận + evidence, không thấy "ai tin ai"; Defense bị buộc
trích ref thật, và policy bằng code sẽ hạ FP không có căn cứ về ABSTAIN.
"""
from __future__ import annotations

from ...ir.models import EvidencePack, Finding, Label, Verdict
from ...llm.client import LLM
from ..base import Strategy, Tracked, ask_json, finding_header, parse_label
from ..policy import ref_grounded

PROSECUTOR = ('Bạn là Công tố viên bảo mật: chứng minh finding là lỗ hổng KHAI THÁC ĐƯỢC. Chỉ dùng bằng chứng đã cho, '
              'nêu đường đi từ nguồn không tin cậy tới sink, trích ref. Trả JSON {"argument":"...","cited_refs":[]}.')
DEFENSE = ('Bạn là Luật sư bào chữa: chỉ ra vì sao finding KHÔNG khai thác được (sanitizer, guard, hằng số, mã chết). '
           'Chỉ được viện dẫn bằng chứng có thật, trích ref. Nếu không tìm được căn cứ, nói rõ. '
           'Trả JSON {"argument":"...","cited_refs":[],"found_mitigation":true|false}.')
REBUT = 'Phản biện lập luận đối phương, dựa vào bằng chứng. Trả JSON {"argument":"...","cited_refs":[]}.'
JUDGE = ('Bạn là Thẩm phán độc lập. Cân nhắc cả hai phía; ưu tiên bằng chứng kiểm chứng được hơn tu từ. '
         'Chỉ kết luận false_positive khi Defense nêu cơ chế giảm thiểu cụ thể có ref. '
         'Nếu chưa phân xử được, chọn abstain. Trả JSON {"label":"true_positive|false_positive|abstain","confidence":0-1,"reasoning":"...","cited_refs":[]}.')


class Court:
    name = "S3_court"

    def __init__(self, llm: LLM, rounds: int = 1):
        self.llm, self.rounds = llm, rounds  # rounds = số vòng rebuttal

    def triage(self, finding: Finding, pack: EvidencePack) -> Verdict:
        t = Tracked(self.llm)
        base = f"{finding_header(finding)}\n\n{pack.render()}"
        log: list[dict] = []
        pros = ask_json(self.llm, PROSECUTOR, base) or {}
        log.append({**pros, "role": "prosecutor"})
        defn = ask_json(self.llm, DEFENSE, base) or {}
        log.append({**defn, "role": "defense"})
        cited = defn.get("cited_refs")
        valid = pack.refs()
        mitigation = (defn.get("found_mitigation") is True and isinstance(defn.get("argument"), str)
                      and bool(defn["argument"].strip()) and isinstance(cited, list) and bool(cited)
                      and all(isinstance(r, str) and ref_grounded(r, valid) for r in cited))
        for _ in range(self.rounds):
            pros = ask_json(self.llm, REBUT, f"{base}\n\nĐối phương (Defense):\n{defn.get('argument', '')}") or {}
            log.append({**pros, "role": "prosecutor_rebuttal"})
            defn = ask_json(self.llm, REBUT, f"{base}\n\nĐối phương (Prosecutor):\n{pros.get('argument', '')}") or {}
            log.append({**defn, "role": "defense_rebuttal"})
        transcript = "\n".join(f"[{e['role']}] {e.get('argument', '')} refs={e.get('cited_refs', [])}" for e in log)
        data = ask_json(self.llm, JUDGE, f"{base}\n\nBiên bản tranh tụng:\n{transcript}")
        label, conf, why, refs = parse_label(data)
        events = []
        if label is Label.FP and not (mitigation and refs and all(ref_grounded(r, valid) for r in refs)):
            label = Label.ABSTAIN
            events.append("court:insufficient_evidence")
        return t.fill(Verdict(finding_id=finding.id, label=label, confidence=conf, reasoning=why,
                              cited_refs=refs, strategy=self.name, transcript=log, policy_events=events))


class WithAbstain:
    """S4: Label.FP chỉ giữ nếu confidence >= tau, ngược lại ABSTAIN (giữ lại cho người review)."""

    def __init__(self, inner: Strategy, tau: float = 0.8, name: str | None = None):
        self.inner, self.tau = inner, tau
        self.name = name or f"S4_abstain({inner.name},tau={tau})"

    def triage(self, finding: Finding, pack: EvidencePack) -> Verdict:
        v = self.inner.triage(finding, pack)
        v.strategy = self.name
        if v.label is Label.FP and v.confidence < self.tau:
            v.label = Label.ABSTAIN
            v.policy_events.append(f"abstain_conf<{self.tau}")
        return v
