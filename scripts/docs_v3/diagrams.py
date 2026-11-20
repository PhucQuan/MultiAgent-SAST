"""Vẽ sơ đồ cho tài liệu Aegis v3, dùng từ ngữ đơn giản, không dùng tên hàm hay tên tệp."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

OUT = Path(__file__).resolve().parents[2] / "docs/thesis/figs"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams["font.family"] = ["Arial", "DejaVu Sans"]

PAL = {
    "blue": ("#DBEAFE", "#2563EB", "#1E3A8A"),
    "green": ("#D1FAE5", "#059669", "#064E3B"),
    "amber": ("#FEF3C7", "#D97706", "#78350F"),
    "purple": ("#EDE9FE", "#7C3AED", "#4C1D95"),
    "gray": ("#F1F5F9", "#64748B", "#1E293B"),
    "red": ("#FEE2E2", "#DC2626", "#7F1D1D"),
    "white": ("#FFFFFF", "#94A3B8", "#1E293B"),
}
INK = "#334155"
RED = "#DC2626"


def new(w=8.0, h=4.6):
    fig = plt.figure(figsize=(w, h))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 84)
    ax.set_ylim(0, h * 10)
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text, c="blue", fs=8.5, bold=False, lw=1.3):
    bg, ec, tx = PAL[c]
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.4", fc=bg, ec=ec, lw=lw))
    if text:
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=tx,
                fontweight="bold" if bold else "normal", linespacing=1.28)


def arr(ax, p1, p2, c=INK, ls="-", rad=0.0, lw=1.4):
    ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle="-|>", mutation_scale=11, lw=lw, color=c, ls=ls,
                                 connectionstyle=f"arc3,rad={rad}", shrinkA=0, shrinkB=0))


def txt(ax, x, y, t, fs=8, c=INK, ha="center", bold=False, italic=False):
    ax.text(x, y, t, ha=ha, va="center", fontsize=fs, color=c, fontweight="bold" if bold else "normal",
            style="italic" if italic else "normal", linespacing=1.28)


def save(fig, name):
    fig.savefig(OUT / f"{name}.png", dpi=220, facecolor="white")
    plt.close(fig)


def fig_idea():
    fig, ax = new(8, 4.4)
    box(ax, 2, 37, 80, 5, "Nguyên tắc: AI chỉ được gợi ý. Kết quả chỉ đáng tin khi có công cụ chạy thật kiểm tra lại", "gray", 8.4, True)
    items = [(4, "AI ĐỀ XUẤT", "(gợi ý)", "purple", "luật quét · câu truy vấn\nnghi ngờ có lỗ hổng"),
             (31, "KIỂM TRA LẠI", "(công cụ chạy thật)", "blue", "chạy thử · biên dịch\nca thử đúng và ca thử sai"),
             (58, "PHÁN QUYẾT", "(phiên tòa giữa các AI)", "green", "kết luận có dẫn bằng chứng\nchỗ chưa chắc thì giao người xem")]
    for x, t1, t2, c, art in items:
        box(ax, x, 20, 22, 12, f"{t1}\n{t2}", c, 9, True)
        txt(ax, x + 11, 14.5, art, 7.2, INK)
    arr(ax, (26, 26), (31, 26))
    arr(ax, (53, 26), (58, 26))
    arr(ax, (42, 20), (15, 20), c=RED, ls="--", rad=-0.35)
    txt(ax, 28, 4.5, "bị lỗi hoặc chạy thử không đạt  →  bắt AI sửa lại, tối đa k lần", 7.5, RED)
    save(fig, "01_y_tuong")


def fig_before_after():
    fig, ax = new(8, 4.3)
    txt(ax, 21, 40, "HIỆN TẠI", 10, RED, bold=True)
    txt(ax, 62, 40, "KIẾN TRÚC MỚI", 10, "#059669", bold=True)
    for i, t in enumerate(["Quy trình 1: luật viết cứng\n(kiểm toán – hoài nghi – phán quyết)",
                           "Quy trình 2: nhiều bước\ndo AI thực hiện",
                           "Quy trình 3: ghép nhiều\ncông cụ lại với nhau"]):
        box(ax, 4, 28 - i * 10.5, 34, 8, t, "red", 8)
    txt(ax, 21, 2.5, "3 quy trình · 2 kiểu dữ liệu · luật viết riêng cho bộ OWASP", 7.5, "#7F1D1D")
    arr(ax, (40, 22), (47, 22), lw=2.2)
    box(ax, 49, 8, 31, 26, "", "green")
    for i, t in enumerate(["Một kiểu dữ liệu chung", "Một quy trình duy nhất", "5 cách lọc cảnh báo, so sánh được",
                           "Quy tắc chốt kết quả rõ ràng", "Chia sẵn tập luyện và tập thi"]):
        box(ax, 51.5, 28 - i * 4.8, 26, 3.8, t, "white", 7.6)
    txt(ax, 64.5, 2.5, "so sánh công bằng: mỗi lần chỉ đổi một thứ", 7.5, "#064E3B")
    save(fig, "02_truoc_sau")


def fig_architecture():
    fig, ax = new(8.4, 5.4)
    box(ax, 2, 46, 80, 6, "Thông tin hỗ trợ:  danh sách thư viện (SBOM) · lỗ hổng đã công bố (CVE) · kiến thức về loại lỗi (CWE) · sổ tay AgentGG", "gray", 7.3)
    box(ax, 2, 37, 26, 7, "AI tạo luật quét\nhọc cách nhận ra dữ liệu nguy hiểm", "purple", 7.2)
    cols = [("ĐẦU VÀO", "Mã nguồn\nhoặc commit", "gray"),
            ("QUÉT LỖI", "Semgrep\nCodeQL\nLuật regex\nAgentGG\nAI săn lỗi\nLỗ hổng thư viện", "blue"),
            ("GOM VỀ\nMỘT DẠNG", "cùng một\nkiểu dữ liệu\nbỏ trùng lặp\ntệp · dòng\nloại lỗi", "gray"),
            ("HỒ SƠ\nBẰNG CHỨNG", "đoạn mã\nnơi hàm\nđược gọi\ncách làm sạch\nsổ tay\nchuyên gia", "amber"),
            ("LỌC\nCẢNH BÁO", "S0 không lọc\nS1 một AI\nS2 AI có\ncông cụ\nS3 phiên tòa\nS4 tòa +\nngười xem", "green"),
            ("CHỐT\nKẾT QUẢ", "bằng chứng\nđúng thật?\nđủ tin cậy?\ncảnh báo\nnặng được\ngiữ lại", "red"),
            ("BÁO CÁO", "JSON\nSARIF\nMarkdown", "gray")]
    wcol, gap = 10.2, 1.5
    xs = [2.0 + i * (wcol + gap) for i in range(7)]
    for (name, body, c), x in zip(cols, xs):
        box(ax, x, 12, wcol, 20, "", c)
        txt(ax, x + wcol / 2, 28.4, name, 7, PAL[c][2], bold=True)
        txt(ax, x + wcol / 2, 19.2, body, 6.4, PAL[c][2])
    for i in range(6):
        arr(ax, (xs[i] + wcol, 22), (xs[i + 1], 22))
    arr(ax, (xs[1] + 2.5, 37), (xs[1] + 2.5, 32))
    arr(ax, (32, 46), (xs[1] + 8.5, 32), ls="--")
    arr(ax, (xs[3] + 5, 46), (xs[3] + 5, 32), ls="--")
    box(ax, 2, 2.5, 30, 6, "Máy chủ AI:  nhớ lại kết quả cũ · đếm chi phí", "purple", 7.3)
    box(ax, 34, 2.5, 30, 6, "Thử tấn công thật:  công cụ Shannon", "amber", 7.3)
    box(ax, 66, 2.5, 16, 6, "Chấm điểm", "green", 7.3, True)
    arr(ax, (xs[5] + 5, 12), (74, 8.5), ls="--")
    arr(ax, (49, 8.5), (xs[3] + 5, 12), ls="--")
    save(fig, "03_kien_truc")


def fig_functions():
    fig, ax = new(8.4, 5.4)
    cards = [
        ("QUÉT LỖI", "blue", ["Quét bằng Semgrep, CodeQL", "Gom kết quả về một dạng", "Dễ thay công cụ khác"]),
        ("AI TẠO LUẬT QUÉT", "purple", ["Hiểu lời gọi hàm khó đoán", "Xác định chỗ dữ liệu nguy hiểm", "Chạy thử để kiểm tra luật", "Xuất luật cho Semgrep, CodeQL"]),
        ("AI SĂN LỖI", "purple", ["Nghĩ ra chỗ có thể có lỗi", "Tự viết, tự sửa câu truy vấn", "Bỏ truy vấn vô ích"]),
        ("THƯ VIỆN BÊN NGOÀI", "gray", ["Liệt kê thư viện (SBOM)", "Chỉ báo lỗ hổng đang bị gọi", "Tra cứu kiến thức loại lỗi"]),
        ("KIẾN THỨC", "amber", ["266 sổ tay chuyên gia AgentGG", "162 luật regex bổ sung", "Chọn sổ tay hợp với từng lỗi"]),
        ("HỒ SƠ BẰNG CHỨNG", "amber", ["Đoạn mã quanh chỗ nghi ngờ", "Nơi hàm được gọi", "Chỗ làm sạch dữ liệu"]),
        ("LỌC CẢNH BÁO", "green", ["Không lọc · một AI", "AI có công cụ", "Phiên tòa · tòa + người xem"]),
        ("CHỐT KẾT QUẢ", "red", ["Bằng chứng phải có thật", "Chỉ loại khi đủ tin cậy", "Giữ lại cảnh báo nặng"]),
        ("THỬ TẤN CÔNG THẬT", "amber", ["Đọc báo cáo của Shannon", "Ghép với cảnh báo đã có", "Xác nhận là lỗ hổng thật"]),
        ("CHẤM ĐIỂM", "green", ["Bộ OWASP Python 1230 ca", "Đúng bao nhiêu, sót bao nhiêu", "Tốn bao nhiêu chi phí"]),
        ("BÁO CÁO", "gray", ["JSON · SARIF · Markdown", "Chạy bằng dòng lệnh", "Cảnh báo bị loại có ghi lý do"]),
        ("AI NGÔN NGỮ", "purple", ["Dùng chuẩn giống OpenAI", "Nhớ kết quả để chạy lại y hệt", "Đếm chi phí từng cảnh báo"]),
    ]
    w, h, gx, gy = 19.0, 15.0, 1.5, 2.0
    for i, (t, c, lines) in enumerate(cards):
        r, k = divmod(i, 4)
        x, y = 2 + k * (w + gx), 52 - (r + 1) * h - r * gy
        box(ax, x, y, w, h, "", c)
        txt(ax, x + w / 2, y + h - 2.6, t, 7.6, PAL[c][2], bold=True)
        txt(ax, x + w / 2, y + 6.4, "\n".join(lines), 6.5, PAL[c][2])
    save(fig, "04_chuc_nang")


def fig_court():
    fig, ax = new(8, 5.0)
    lanes = [("Bên buộc tội", 6, "red"), ("Bên bào chữa", 24, "blue"), ("Thẩm phán", 42, "green"), ("Quy tắc\nchốt kết quả", 60, "gray")]
    for name, x, c in lanes:
        box(ax, x, 43, 17, 5, name, c, 8, True)
        ax.plot([x + 8.5, x + 8.5], [4, 43], color=PAL[c][1], lw=1, ls=":")
    steps = [(38.5, 6, 24, "1. Nêu lý do đây là lỗi thật", "red"),
             (32.5, 24, 6, "2. Chỉ ra chỗ code đã tự bảo vệ", "blue"),
             (26.5, 6, 24, "3. Phản bác", "red"),
             (20.5, 24, 6, "4. Phản bác", "blue"),
             (14.5, 24, 42, "5. Chuyển toàn bộ tranh luận cho thẩm phán", "green"),
             (8.5, 42, 60, "6. Chỉ loại cảnh báo khi có bằng chứng\nvà đủ tin cậy", "gray")]
    for y, a, b, t, c in steps:
        arr(ax, (a + 8.5, y), (b + 8.5, y), c=PAL[c][1])
        txt(ax, (a + b) / 2 + 8.5, y + (2.6 if "\n" in t else 2.0), t, 7, PAL[c][2])
    box(ax, 57, 1.2, 22, 4.5, "Lỗi thật · Cảnh báo sai · Người xem", "white", 7.3, True)
    arr(ax, (68.5, 8.5), (68.5, 5.7))
    txt(ax, 2, 3.2, "Thẩm phán chỉ tin bằng chứng kiểm tra được,\nkhông tin bên nào nói thuyết phục hơn", 7.2, "#0F172A", ha="left", italic=True)
    save(fig, "05_court")


def fig_spec():
    fig, ax = new(8.4, 4.0)
    nodes = [(2, "Dự án\nPython", "gray"), (14.5, "Chỗ gọi hàm\nkhó đoán\n(tự phân tích)", "blue"),
             (27, "AI đoán hàm\nđược gọi\n(chỉ nhận hàm\ncó thật)", "purple"), (39.5, "Danh sách hàm\ntheo từng\nloại lỗi", "blue"),
             (52, "AI chia ra:\nchỗ dữ liệu vào,\nchỗ nguy hiểm,\ncách làm sạch", "purple"),
             (64.5, "Ca thử đúng\nvà ca thử sai\nchạy bằng Semgrep", "blue")]
    for x, t, c in nodes:
        box(ax, x, 20, 11.5, 12, t, c, 6.6)
    for i in range(5):
        arr(ax, (nodes[i][0] + 11.5, 26), (nodes[i + 1][0], 26))
    box(ax, 64.5, 4, 11.5, 9, "Nhận luật\nquét mới", "green", 7.3, True)
    arr(ax, (70, 20), (70, 13))
    txt(ax, 71.5, 16.5, "bắt được ca đúng,\nbỏ qua ca sai", 6.6, "#059669", ha="left")
    box(ax, 44, 4, 14, 9, "Bỏ luật này", "red", 7.3)
    arr(ax, (66, 20), (58, 13), c=RED, ls="--")
    txt(ax, 56, 18.5, "không đạt", 6.8, RED)
    txt(ax, 42, 38, "Tự phân tích trước, hỏi AI sau: chỉ hỏi phần tự phân tích không giải được → đỡ tốn chi phí", 7.2, italic=True)
    save(fig, "06_spec_agent")


def fig_hunt():
    fig, ax = new(8.4, 4.2)
    box(ax, 2, 24, 13, 11, "Đọc tóm tắt mã\n→ nghĩ ra chỗ\ncó thể có lỗi", "purple", 7.1)
    box(ax, 19, 24, 13, 11, "AI viết câu\ntruy vấn\nCodeQL", "purple", 7.3)
    box(ax, 36, 24, 13, 11, "Kiểm tra câu\ntruy vấn\ncó chạy được", "blue", 7.2, True)
    box(ax, 53, 24, 13, 11, "Chạy trên\ntoàn bộ mã", "blue", 7.3)
    box(ax, 70, 24, 13, 11, "Bỏ kết quả\nrỗng hoặc\nquá nhiều (>200)", "red", 7.1)
    for a, b in [(15, 19), (32, 36), (49, 53), (66, 70)]:
        arr(ax, (a, 29.5), (b, 29.5))
    arr(ax, (42.5, 24), (25.5, 24), c=RED, ls="--", rad=-0.5)
    txt(ax, 34, 15.5, "không chạy được → AI sửa lại (tối đa k lần)", 7.2, RED)
    box(ax, 56, 5, 27, 10, "Chỗ nghi ngờ mới\n→ đưa qua phiên tòa như cảnh báo thường", "green", 7.2, True)
    arr(ax, (76.5, 24), (76.5, 15))
    txt(ax, 2, 6.5, "Đo: bao nhiêu câu truy vấn chạy được · phải sửa mấy lần · tìm đúng bao nhiêu", 7.2, ha="left", italic=True)
    save(fig, "07_hunt_agent")


def fig_papers():
    fig, ax = new(8.4, 5.2)
    left = [("QASecClaw", "Semgrep quét trước, AI đọc code để giữ hoặc bỏ\ngiảm 88,6% cảnh báo sai, chỉ sót thêm 3,1% lỗi"),
            ("Sifting the Noise", "Lọc bớt cảnh báo sai của công cụ SAST"),
            ("VulTrial / TitanCA", "Phiên tòa giả lập có 4 AI\nchạy theo từng lần commit"),
            ("SemTaint", "Tự phân tích hàm gọi hàm, AI giải phần khó\nxác định chỗ dữ liệu nguy hiểm theo loại lỗi"),
            ("QRS", "3 AI, tự viết truy vấn CodeQL\ntự tạo đòn tấn công để thử"),
            ("Argus", "Để AI làm trung tâm, có kiểm tra thư viện\ntra cứu tài liệu; mở: fuzzing, học tăng cường")]
    right = [("Phiên tòa giữa các AI + chốt kết quả", "green"), ("Thước đo: giảm cảnh báo sai vs sót lỗi", "blue"),
             ("AI tạo luật quét", "purple"), ("AI săn lỗi", "purple"),
             ("Thử tấn công thật", "amber"), ("Kiểm tra lỗ hổng thư viện", "gray")]
    ys = [46 - i * 8.4 for i in range(6)]
    for (t, d), y in zip(left, ys):
        box(ax, 2, y - 3.5, 36, 7.0, "", "white")
        txt(ax, 3.6, y + 1.7, t, 7.8, bold=True, ha="left", c="#0F172A")
        txt(ax, 3.6, y - 1.5, d, 6.2, ha="left")
    for (t, c), y in zip(right, ys):
        box(ax, 56, y - 3.2, 26, 6.4, t, c, 7.2, True)
    for a, b in [(0, 0), (0, 1), (1, 0), (2, 0), (3, 2), (4, 3), (4, 4), (5, 5), (5, 4)]:
        arr(ax, (38, ys[a]), (56, ys[b]), c="#94A3B8", lw=1.1)
    ax.set_ylim(0, 52)
    save(fig, "08_bai_bao")


def fig_integration():
    fig, ax = new(8.4, 4.6)
    box(ax, 29, 13, 26, 24, "", "blue", lw=2)
    txt(ax, 42, 33, "LÕI AEGIS", 9, PAL["blue"][2], bold=True)
    txt(ax, 42, 24, "Quy trình · Bằng chứng\nPhiên tòa · Chốt kết quả\nChấm điểm · Báo cáo", 7.3, PAL["blue"][2])
    box(ax, 1, 33, 24, 9, "AgentGG (Apache-2.0)\n266 sổ tay: dùng như dữ liệu", "amber", 7, True)
    box(ax, 1, 20, 24, 9, "Semgrep (mã nguồn mở)\n1066 luật", "gray", 7, True)
    box(ax, 1, 7, 24, 9, "CodeQL (nghiên cứu / OSS)\ndễ thay bằng công cụ khác", "gray", 7, True)
    box(ax, 59, 33, 24, 9, "Shannon (AGPL-3.0)\nthử tấn công thật", "red", 7, True)
    box(ax, 59, 20, 24, 9, "AI ngôn ngữ\nchuẩn OpenAI (Qwen 27B)", "purple", 7, True)
    box(ax, 59, 7, 24, 9, "Bộ chấm điểm OWASP\nPython 1230 ca", "green", 7, True)
    arr(ax, (25, 37.5), (29, 33), c="#D97706")
    txt(ax, 13, 31, "đọc khi chạy: sổ tay + luật regex", 6.2, "#78350F")
    arr(ax, (25, 24.5), (29, 25))
    arr(ax, (25, 11.5), (29, 18))
    arr(ax, (59, 37.5), (55, 33), c=RED, ls="--")
    txt(ax, 71, 31, "chạy riêng → chỉ đọc báo cáo", 6.2, "#7F1D1D")
    arr(ax, (59, 24.5), (55, 25))
    arr(ax, (59, 11.5), (55, 18))
    txt(ax, 42, 6, "Giấy phép AGPL: không chép mã hay lời nhắc (prompt) của Shannon vào dự án", 7.2, "#7F1D1D", italic=True)
    save(fig, "09_tich_hop")


def fig_eval():
    fig, ax = new(8.4, 4.4)
    box(ax, 2, 28, 19, 12, "Dữ liệu\nOWASP Python (xong)\nOWASP Java · CWE-Bench\nVul4J (sẽ làm)", "blue", 6.6)
    box(ax, 25, 28, 14, 12, "Chia sẵn tập\nluyện và tập thi", "gray", 7.2)
    box(ax, 43, 28, 17, 12, "Công cụ quét\nSemgrep\nra các cảnh báo", "blue", 7.2)
    box(ax, 64, 28, 18, 12, "5 cách lọc cảnh báo\nS0 · S1 · S2 · S3 · S4", "green", 7.2, True)
    for a, b in [(21, 25), (39, 43), (60, 64)]:
        arr(ax, (a, 34), (b, 34))
    metrics = ["Tỉ lệ cảnh\nbáo đúng", "Tỉ lệ tìm\nra lỗi thật", "F1\n(điểm gộp)", "Giảm cảnh\nbáo sai", "Lỗi thật\nbị bỏ sót", "Tỉ lệ giao\nngười xem", "Chi phí\n(token)"]
    for i, m in enumerate(metrics):
        box(ax, 2 + i * 11.5, 9, 10.5, 9, m, "amber", 6.6)
    arr(ax, (73, 28), (42, 18.4), c="#64748B")
    txt(ax, 24, 23, "so sánh công bằng:\ncùng một hồ sơ bằng chứng", 7, italic=True)
    txt(ax, 42, 3.8, "Chỉnh tham số trên tập luyện · báo cáo cuối trên tập thi · chạy 3 lần để xem độ dao động", 7, "#7F1D1D")
    save(fig, "10_thuc_nghiem")


def fig_roadmap():
    fig, ax = new(8.4, 5.0)
    rows = [("Kiểu dữ liệu chung, quét lỗi, hồ sơ bằng chứng", 1, 2, "green"), ("Phiên tòa giữa các AI + chốt kết quả", 2, 4, "green"),
            ("Bộ chấm điểm + OWASP Python", 3, 5, "green"), ("Ghép AgentGG / Shannon", 4, 5, "green"),
            ("Chấm OWASP Python (tập thi)", 5, 6, "amber"), ("Thử bỏ từng phần để xem đóng góp", 6, 7, "blue"),
            ("AI tạo luật quét: chạy thật, đo hiệu quả", 6, 8, "blue"), ("AI săn lỗi + CodeQL thật", 7, 9, "blue"),
            ("Thêm dữ liệu: OWASP Java, CWE-Bench-Java", 7, 9, "blue"), ("Kiểm tra lỗ hổng thư viện với CVE thật", 8, 10, "blue"),
            ("Viết khóa luận / bài báo", 8, 11, "gray")]
    x0, wk = 38, 4.2
    for w in range(1, 11):
        ax.plot([x0 + (w - 1) * wk] * 2, [3, 44], color="#E2E8F0", lw=0.8)
        txt(ax, x0 + (w - 0.5) * wk, 46, f"T{w}", 6.8, c="#64748B")
    for i, (name, a, b, c) in enumerate(rows):
        y = 40 - i * 3.5
        txt(ax, 2, y + 1, name, 6.8, ha="left")
        box(ax, x0 + (a - 1) * wk, y - 0.4, (b - a) * wk, 2.8, "", c, lw=1)
    lx = 4
    for c, t in [("green", "đã xong"), ("amber", "đang chạy"), ("blue", "sẽ làm"), ("gray", "làm suốt")]:
        box(ax, lx, 0.8, 3, 2, "", c, lw=1)
        txt(ax, lx + 4, 1.8, t, 7, ha="left")
        lx += 17
    save(fig, "11_lo_trinh")


def main():
    for f in (fig_idea, fig_before_after, fig_architecture, fig_functions, fig_court, fig_spec, fig_hunt,
              fig_papers, fig_integration, fig_eval, fig_roadmap):
        f()
    print("ok")


if __name__ == "__main__":
    main()
