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


SINGLE_SYSTEM = (
    'Bạn là chuyên gia rà soát cảnh báo SAST. Chỉ dựa vào mã và bằng chứng được cung cấp. Chọn true_positive khi có căn cứ '
    'cho lỗ hổng, false_positive khi có căn cứ rõ ràng để bác bỏ, hoặc abstain khi chưa đủ bằng chứng. Nếu chọn false_positive, '
    'cited_refs phải trỏ tới bằng chứng có thật. Chỉ trả một đối tượng JSON theo đúng cấu trúc đã yêu cầu.'
)

PATH_GUIDANCE = (
    '\nQuy tắc cho CWE-22/CWE-23 (duyệt đường dẫn): lần giá trị thực tế tới thao tác mở tệp theo nhánh chạy; xét việc ghi đè, '
    'giá trị cố định, chỉ số danh sách, cấu hình và điều kiện nhánh. Chuẩn hóa chỉ an toàn khi đường dẫn đã chuẩn hóa được so '
    'với thư mục gốc đúng cách trước khi truy cập; phép so tiền tố chuỗi đơn thuần không đủ. Chỉ lấy tên tệp chỉ có giá trị '
    'nếu đã loại dấu phân cách của hệ điều hành liên quan và không còn đường nào đưa đường dẫn ngoài vào.'
)

XPATH_GUIDANCE = (
    '\nQuy tắc cho CWE-643 (chèn XPath): chỉ kết luận có lỗi nếu dữ liệu không tin cậy làm thay đổi cấu trúc biểu thức XPath. '
    'Truy vấn cố định dùng biến liên kết riêng thường an toàn. Khi xét lọc dấu nháy, đối chiếu ký tự bị chặn với dấu nháy '
    'bao quanh giá trị; không mặc định mã hóa HTML/XML là thoát XPath. Nếu chưa xác định được ngữ cảnh hoặc hiệu lực làm sạch, '
    'chọn abstain.'
)


def _single_system(finding: Finding, retry: bool = False) -> str:
    system = SINGLE_SYSTEM
    if finding.cwe in {"CWE-22", "CWE-23"}:
        system += PATH_GUIDANCE
    elif finding.cwe == "CWE-643":
        system += XPATH_GUIDANCE
    system += (
        '\nChỉ xuất JSON hợp lệ, không Markdown hay văn bản ngoài JSON, theo mẫu '
        '{"label":"true_positive|false_positive|abstain","confidence":0-1,"reasoning":"...","cited_refs":[]}. '
        'Không thêm trường khác.'
    )
    if retry:
        system += ' Đây là lượt hỏi lại duy nhất; đánh giá lại theo cùng quy tắc và chỉ xuất một đối tượng JSON hoàn chỉnh.'
    return system


class SingleLLM:
    name = "S1_single"

    def __init__(self, llm: LLM):
        self.llm = llm

    def triage(self, finding: Finding, pack: EvidencePack) -> Verdict:
        t = Tracked(self.llm)
        user = f"{finding_header(finding)}\n\n{pack.render()}"
        system = _single_system(finding)
        data = ask_json(self.llm, system, user)
        label, conf, why, refs = parse_label(data)
        readable = isinstance(data, dict) and str(data.get("label", "")).lower() in {
            "tp", "true_positive", "fp", "false_positive", "abstain"
        }
        if not readable:
            data = ask_json(
                self.llm,
                _single_system(finding, retry=True),
                user + '\n\nCâu trả lời lần trước không có nhãn hợp lệ. Hãy đánh giá lại và chỉ trả JSON theo đúng mẫu.',
            )
            label, conf, why, refs = parse_label(data)
        return t.fill(Verdict(finding_id=finding.id, label=label, confidence=conf, reasoning=why,
                              cited_refs=refs, strategy=self.name))
