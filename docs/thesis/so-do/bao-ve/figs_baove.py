"""Sơ đồ cho buổi bảo vệ, vẽ kiểu phác tay (python figs_baove.py [tên ...]); ảnh PNG ghi cạnh tệp này.

Số liệu lấy từ các lần chạy thật: OWASP BenchmarkPython (tập test giữ kín) và hai lần quét langflow-core.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sketch import Sketch, render  # noqa: E402

OUT = Path(__file__).parent

# Lần quét langflow-core: 21/12 (trước), 23/12 (siết mô hình sink), 25/12 (thêm lọc luật không phải bảo mật).
FUNNEL = {
    "d21": {"cand": 3431, "llm": 80, "untriaged": 2906, "dismissed": 473, "open": 2958},
    "d23": {"cand": 1938, "llm": 1763, "untriaged": 0, "dismissed": 1697, "open": 241},
    "d25": {"cand": 1030, "llm": 855, "untriaged": 0, "dismissed": 832, "open": 198, "dropped_rules": 908},
    "d25b": {"cand": 898, "llm": 724, "untriaged": 0, "dismissed": 813, "open": 85},  # thêm ý kiến thứ hai
}

NOTE = "#5a3a10"


def legend(f, x, y, w, h, items, title="Chú giải"):
    f.panel(x, y, w, h, title, fs=24)
    for i, (t, dash) in enumerate(items):
        yy = y + 90 + i * 50
        f.arrow([(x + 24, yy), (x + 90, yy)], dash=dash)
        f.text(x + 102, yy + 7, t, 18, anchor="start")


def note(f, x, y, t, fs=19, anchor="start"):
    f.text(x, y, t, fs, anchor=anchor, italic=True, color=NOTE)


# ---------------- 1. Nghiệp vụ: tác nhân và chức năng ----------------
def nghiep_vu():
    f = Sketch(1600, 1320)
    f.panel(330, 40, 940, 1100, "Aegis-SAST", fs=34)
    groups = [
        (110, "Quét và xem kết quả", "o", "bug",
         ["Quét dự án: ZIP · Git · thư mục · đoạn mã", "Theo dõi tiến trình từng bước", "Xem cảnh báo, luồng dữ liệu, bằng chứng"]),
        (370, "Rà soát và đánh giá", "y", "scale",
         ["Đánh dấu TP · FP · chấp nhận rủi ro", "Evaluate: hai người gán nhãn mẫu", "Precision, kappa, lỗi bị loại nhầm"]),
        (630, "Sửa lỗi và tích hợp", "g", "wrench",
         ["Auto-Fix: sinh và kiểm tra bản vá", "Mở pull request, webhook CI", "Xuất SARIF · Markdown · JSON"]),
        (890, "Tác tử và quản trị", "b", "brain",
         ["Autonomous Agent điều tra kho mã", "Quản lý người dùng, token", "Cấu hình LLM và tham số quét"]),
    ]
    for y, title, c, ic, lines in groups:
        f.card(370, y, 860, 230, c, "", "")
        f.el.append(__import__("sketch").ICONS[ic](440, y + 115, 76))
        f.text(510, y + 58, title, 28, anchor="start", bold=True)
        for i, t in enumerate(lines):
            f.text(520, y + 108 + i * 40, "• " + t, 21, anchor="start", color="#333")
    f.card(30, 130, 250, 190, "s", "Lập trình viên", "gửi mã, xem lỗi,\nduyệt bản vá", icon="user", icon_size=64)
    f.card(30, 440, 250, 200, "s", "Chuyên viên\nbảo mật", "rà soát, gán nhãn,\nchạy agent", icon="detective", icon_size=60)
    f.card(30, 900, 250, 190, "s", "Quản trị viên", "người dùng, token,\ncấu hình", icon="gear", icon_size=60)
    f.card(1320, 120, 250, 250, "w", "Dịch vụ LLM", "Qwen 27B, API\ntương thích OpenAI\ntriage · agent · bản vá", icon="brain",
           icon_size=60, sub_fs=16)
    f.card(1320, 410, 250, 190, "w", "Docker", "chạy PoC cô lập\nkhông mạng", icon="box", icon_size=60)
    f.card(1320, 650, 250, 190, "w", "GitHub / CI", "webhook · clone · PR", icon="branch", icon_size=64)
    # tác nhân → chức năng
    f.arrow([(280, 200), (366, 200)])
    f.arrow([(280, 260), (320, 260), (320, 700), (366, 700)])
    f.arrow([(280, 520), (366, 520)])
    f.arrow([(280, 600), (310, 600), (310, 1060), (366, 1060)])
    f.arrow([(280, 980), (366, 980)])
    # hệ thống ngoài ↔ chức năng
    f.arrow([(1316, 245), (1234, 245)], both=True, dash=True)
    f.arrow([(1290, 245), (1290, 1000), (1238, 1000)], dash=True)
    f.arrow([(1316, 505), (1260, 505), (1260, 300), (1238, 300)], both=True, dash=True)
    f.arrow([(1316, 745), (1234, 745)], both=True, dash=True)
    f.panel(330, 1170, 940, 110, "", fs=20)
    f.arrow([(370, 1225), (450, 1225)])
    f.text(465, 1232, "tác nhân dùng chức năng", 20, anchor="start")
    f.arrow([(800, 1225), (880, 1225)], dash=True)
    f.text(895, 1232, "hệ thống ngoài phục vụ", 20, anchor="start")
    return f


# ---------------- 2. Flow tổng thể của một lần quét ----------------
def flow_tong_the():
    f = Sketch(1600, 1400)
    W, H = 280, 200
    top = [(40, "1. Tiếp nhận mã", "ZIP · Git · thư mục\nwebhook CI", "s", "folder"),
           (350, "2. Lập hồ sơ", "nhận ngôn ngữ\nchọn gói luật bảo mật", "s", "search"),
           (660, "3. Phát hiện\nđa engine", "Semgrep · Bandit\nluồng dữ liệu Python", "o", "bug"),
           (970, "4. Gộp trùng", "cùng tệp, dòng, CWE\nfingerprint ổn định", "s", "graph"),
           (1280, "5. Lọc tất định", "tham số hằng\nđối số mang payload", "b", "shield")]
    for x, t, s, c, ic in top:
        f.card(x, 60, W, H, c, t, s, icon=ic, icon_size=56)
    for a, b in zip(top, top[1:]):
        f.arrow([(a[0] + W + 2, 160), (b[0] - 6, 160)])
    bot = [(1280, "6. LLM triage", "80 đọc riêng, còn lại theo lô\nphần còn mở: tác tử thứ hai", "y", "scale"),
           (970, "7. Kiểm chứng\nbằng thực thi", "PoC witness ≤ 15\ndismissal audit ≤ 30", "r", "box"),
           (660, "8. Gán trạng thái", "theo nguồn kết luận", "w", "check"),
           (350, "9. Dashboard\nvà báo cáo", "SARIF · Markdown\nJSON · PR", "g", "report"),
           (40, "10. Người rà soát", "nhãn TP · FP\nEvaluate", "s", "user")]
    for x, t, s, c, ic in bot:
        f.card(x, 380, W, H, c, t, s, icon=ic, icon_size=56)
    f.arrow([(1420, 260), (1420, 374)])
    for a, b in zip(bot, bot[1:]):
        f.arrow([(a[0] - 2, 480), (b[0] + W + 6, 480)])
    f.arrow([(180, 380), (180, 320), (1110, 320), (1110, 266)], dash=True, width=3.5,
            label="nhãn reviewer gắn với fingerprint, tự áp dụng cho lần quét sau", lpos=(640, 310), lfs=19)

    # trạng thái
    f.panel(40, 700, 900, 400, "Trạng thái hiển thị cho người dùng", fs=26)
    states = [("Confirmed", "payload chạm sink\ntrong sandbox", "r"), ("Likely", "LLM kết luận TP\nkèm trích dẫn", "o"),
              ("Needs review", "LLM chưa chắc\n(ABSTAIN)", "y"), ("Not triaged", "chưa được LLM đọc\nkhông có confidence", "s"),
              ("Dismissed", "FP có trích dẫn\nhoặc tham số hằng", "g")]
    for i, (t, s, c) in enumerate(states):
        x = 60 + i * 176
        f.card(x, 770, 166, 170, c, t, s, fs=20, sub_fs=15)
    note(f, 70, 990, "Chỉ thực thi mới được gắn Confirmed. Kết luận chắc chắn của LLM dừng ở Likely.", 19)
    note(f, 70, 1025, "Thực thi chỉ nâng cảnh báo lên, không bao giờ dùng để loại thêm cảnh báo.", 19)
    note(f, 70, 1060, "Lỗi gọi LLM không được tính là kết luận an toàn: cảnh báo được giữ lại.", 19)
    f.arrow([(800, 580), (800, 695)])

    # phễu langflow
    f.panel(980, 700, 580, 400, "Phễu cảnh báo trên langflow-core", fs=24)
    rows = [("21/12", FUNNEL["d21"]), ("23/12", FUNNEL["d23"]), ("25/12a", FUNNEL["d25"]), ("25/12b", FUNNEL["d25b"])]
    mx = max(r[1]["cand"] for r in rows)
    for i, (lab, r) in enumerate(rows):
        y = 772 + i * 74
        f.text(1000, y + 4, lab, 19, anchor="start", bold=True)
        wc = 300 * r["cand"] / mx
        wo = 300 * r["open"] / mx
        f.el.append(f"<rect x='1080' y='{y - 22}' width='{wc}' height='30' rx='6' fill='#fde2c8' stroke='#d9822b' stroke-width='2'/>")
        f.el.append(f"<rect x='1080' y='{y + 12}' width='{max(wo, 4)}' height='30' rx='6' fill='#f6c9c7' stroke='#c0504d' stroke-width='2'/>")
        f.text(1088 + wc, y, f"{r['cand']:,}".replace(",", "."), 17, anchor="start")
        f.text(1088 + max(wo, 4), y + 34, f"{r['open']:,} mở".replace(",", "."), 17, anchor="start")
    f.el.append("<rect x='1000' y='1062' width='26' height='16' rx='4' fill='#fde2c8' stroke='#d9822b'/>")
    f.text(1034, 1076, "cảnh báo sau gộp", 16, anchor="start")
    f.el.append("<rect x='1220' y='1062' width='26' height='16' rx='4' fill='#f6c9c7' stroke='#c0504d'/>")
    f.text(1254, 1076, "còn mở sau triage", 16, anchor="start")
    legend(f, 40, 1150, 560, 200, items=(("Luồng xử lý", False), ("Phản hồi của reviewer", True)))
    note(f, 640, 1200, "21/12: trước khi sửa. 23/12: siết mô hình sink, triage phủ toàn bộ.", 19)
    note(f, 640, 1235, "25/12a: bỏ luật chất lượng mã khỏi gói Semgrep. 25/12b: thêm ý kiến thứ hai.", 19)
    note(f, 640, 1270, "Lần 23/12 chạy PoC trong Docker; lần 25/12 máy không bật Docker nên bước 7", 19)
    note(f, 640, 1305, "được bỏ qua và ghi rõ trong báo cáo của lần quét.", 19)
    return f


# ---------------- 3. Các hướng giải quyết ----------------
def cac_huong():
    f = Sketch(1600, 1400)
    f.card(380, 30, 840, 150, "r", "Vấn đề: SAST báo quá nhiều false positive",
           "người dùng mất niềm tin, bỏ qua cả lỗi thật", icon="bug", icon_size=64, layout="icon-left", fs=27, sub_fs=20)
    cols = [
        ("H1. Giảm nhiễu\nở bộ phát hiện", "b", "shield",
         ["Mô hình đối số mang payload", "SQL có tham số ràng buộc", "argv dạng list không qua shell",
          "Bỏ luật chất lượng mã", "Chứng minh tham số hằng"],
         ["langflow: 3.431 → 1.938", "→ 1.030 → 898 cảnh báo", "OWASP không mất TP:", "CWE-22 65/65 · CWE-78 13/13", "CWE-89 5/5"]),
        ("H2. LLM triage\ndựa trên bằng chứng", "y", "scale",
         ["Evidence pack có số dòng", "Bắt buộc trích dẫn mã thật", "Được phép ABSTAIN",
          "Không trích dẫn → giữ lại", "Lỗi LLM → giữ cảnh báo"],
         ["OWASP test: P 0,506 → 0,599", "F1 +0,042 [+0,031; +0,054]", "Ý kiến thứ hai (theo lô):", "P 0,600 → 0,757, F1 +0,055"]),
        ("H3. Kiểm chứng\nbằng thực thi", "r", "box",
         ["Harness gọi hàm với payload", "Docker không mạng, chỉ đọc", "PoC witness cho cảnh báo giữ",
          "Dismissal audit cho cảnh báo loại", "Chỉ nâng, không bao giờ loại"],
         ["63 ca: 36/36 lỗi xác nhận", "0/27 ca an toàn bị lật", "Cứu 2/36 lỗi LLM loại nhầm", "Xác nhận CVE glances"]),
        ("H4. Đo lường\ntrung thực", "g", "check",
         ["Tách tập dev và test", "Test chỉ chạy một lần", "Bootstrap ghép cặp 95%",
          "Evaluate: 2 người gán nhãn", "Trạng thái không gây hiểu sai"],
         ["Bỏ số cũ bị rò rỉ nhãn", "Có khoảng tin cậy mọi chỉ số", "Cohen's kappa trên dự án thật",
          "Not triaged thay 50% giả"]),
    ]
    for i, (t, c, ic, how, res) in enumerate(cols):
        x = 40 + i * 385
        f.card(x, 250, 360, 190, c, t, "", icon=ic, icon_size=62, fs=25)
        f.arrow([(800, 180), (800, 210), (x + 180, 210), (x + 180, 244)], width=3.5)
        f.panel(x, 470, 360, 360, "Cách làm", fs=22)
        for k, s in enumerate(how):
            f.text(x + 20, 545 + k * 54, "• " + s, 19, anchor="start", color="#222")
        f.panel(x, 860, 360, 300, "Kết quả đo", fs=22, fill="#fffdf4")
        for k, s in enumerate(res):
            f.text(x + 20, 930 + k * 46, s, 19, anchor="start", color="#7a3a06" if k == 0 else "#222", bold=(k == 0))
    f.panel(40, 1190, 1520, 180, "Hướng đã thử nhưng không giữ trong cấu hình chính", fs=23, dash=True, fill="#f4f1ea")
    f.text(70, 1268, "• Hội đồng tác tử tranh luận (S3): F1 thấp hơn LLM đơn 0,024 [0,015; 0,034], tốn khoảng 11 lần token.", 20, anchor="start")
    f.text(70, 1310, "• Cổng kiểm tra đường đi tĩnh: precision 0,804 nhưng recall chỉ 0,346 nên không dùng để loại cảnh báo.", 20,
           anchor="start")
    f.text(70, 1352, "• Điểm triage cũ trên 887 ca: rút lại vì bước chọn luồng dữ liệu dùng nhãn CWE của bộ benchmark.", 20,
           anchor="start")
    return f


# ---------------- 4. Phân tích luồng dữ liệu Python ----------------
def phan_tich_luong():
    f = Sketch(1600, 1180)
    f.panel(40, 40, 440, 700, "Source", fs=27)
    srcs = [("Tham số route", "Flask · FastAPI\nDjango view", "o", "api"),
            ("Thuộc tính request", "args · form · json\nheaders · cookies", "o", "doc"),
            ("Đầu vào khác", "input() · sys.argv\nstdin", "s", "user")]
    for i, (t, s, c, ic) in enumerate(srcs):
        f.card(70, 110 + i * 205, 380, 180, c, t, s, icon=ic, icon_size=52, layout="icon-left")
    f.panel(560, 40, 480, 700, "Lan truyền taint", fs=27)
    f.card(590, 110, 420, 160, "b", "AST + call graph", "dựng cho toàn kho mã\nliên tệp, liên thủ tục", icon="tree",
           icon_size=56, layout="icon-left")
    f.card(590, 300, 420, 170, "w", "Theo dõi biến", "gán · nối chuỗi · f-string\ntruyền qua tham số hàm", icon="flow",
           icon_size=56, layout="icon-left")
    f.card(590, 500, 420, 200, "y", "Giới hạn độ sâu", "tối đa 4 bước gọi\n(chỉnh 1–20)\nghi lại từng chặng", icon="graph",
           icon_size=56, layout="icon-left")
    f.panel(1120, 40, 440, 700, "Sink và mô hình đối số", fs=27)
    f.card(1150, 110, 380, 150, "r", "Sink theo CWE", "SQL · lệnh hệ thống\nđường dẫn · eval · SSRF", fs=21)
    f.card(1150, 290, 380, 200, "w", "Đối số mang payload", "SQL: câu lệnh, không phải\ntham số ràng buộc\nlệnh: chương trình + mã inline", fs=21,
           sub_fs=17)
    f.card(1150, 520, 380, 190, "g", "Trường hợp an toàn", "toàn hằng số · sys.executable\nSQLAlchemy select/text bind\nargv list, shell=False", fs=21,
           sub_fs=17)
    f.arrow([(480, 390), (555, 390)])
    f.arrow([(1040, 390), (1115, 390)])
    f.diamond(520, 800, 560, 200, ["Đối số mang payload có", "dữ liệu không phải hằng?"], fs=22)
    f.arrow([(1340, 740), (1340, 900), (1085, 900)])
    f.card(40, 820, 400, 160, "r", "Luồng dữ liệu (vulnerability)", "source → … → sink\nkèm từng chặng làm bằng chứng", fs=21,
           sub_fs=17)
    f.card(1160, 1000, 400, 150, "s", "Bỏ qua", "đối số hằng hoặc an toàn:\nkhông sinh cảnh báo", fs=21, sub_fs=17)
    f.card(40, 1010, 400, 150, "o", "Hotspot", "sink có dữ liệu không hằng\nnhưng chưa truy được source", fs=21, sub_fs=17)
    f.arrow([(520, 900), (446, 900)], label="có, truy được source", lpos=(470, 885), lfs=17)
    f.arrow([(800, 1000), (800, 1080), (446, 1080)], label="có, chưa truy được source", lpos=(620, 1068), lfs=17)
    f.arrow([(1080, 960), (1155, 1060)], label="không (hằng hoặc an toàn)", lpos=(1250, 985), lfs=17)
    return f


# ---------------- 5. Vòng đời một cảnh báo ----------------
def vong_doi():
    f = Sketch(1600, 1100)
    f.card(40, 440, 220, 150, "s", "Candidate", "sau khi gộp trùng", fs=24)
    f.card(380, 90, 280, 150, "g", "Dismissed", "bằng chứng hằng", fs=24)
    f.card(380, 440, 280, 150, "y", "Triaged", "LLM đã đọc", fs=24)
    f.card(380, 800, 280, 150, "s", "Not triaged", "vượt ngân sách / AI tắt\nkhông có confidence", fs=24, sub_fs=17)
    f.card(780, 60, 300, 150, "g", "Dismissed", "FP kèm trích dẫn", fs=24)
    f.card(780, 300, 300, 150, "o", "Likely", "TP kèm trích dẫn", fs=24)
    f.card(780, 560, 300, 150, "y", "Needs review", "ABSTAIN", fs=24)
    f.card(1180, 60, 360, 150, "r", "Overturned", "thực thi đưa payload\ntới sink", fs=24)
    f.card(1180, 300, 360, 150, "r", "Confirmed", "PoC witness xác nhận", fs=24)
    f.card(1180, 700, 360, 280, "b", "Reviewer", "TP · FP · chấp nhận rủi ro\n\ngắn với fingerprint,\náp dụng cho lần quét sau", icon="user",
           icon_size=60, fs=26)
    f.arrow([(260, 480), (330, 480), (330, 165), (374, 165)], label="tham số hằng", lpos=(240, 300), lfs=17)
    f.arrow([(260, 515), (374, 515)], label="LLM đọc", lpos=(318, 500), lfs=17)
    f.arrow([(260, 550), (330, 550), (330, 875), (374, 875)], label="hết ngân sách", lpos=(250, 720), lfs=17)
    f.arrow([(660, 480), (720, 480), (720, 135), (774, 135)])
    f.arrow([(660, 500), (720, 500), (720, 375), (774, 375)])
    f.arrow([(660, 540), (720, 540), (720, 635), (774, 635)])
    f.arrow([(1080, 135), (1174, 135)], label="dismissal audit", lpos=(1128, 120), lfs=17)
    f.arrow([(1080, 375), (1174, 375)], label="PoC witness", lpos=(1128, 360), lfs=17)
    f.arrow([(1360, 210), (1360, 294)], dash=True, label="mở lại", lpos=(1410, 255), lfs=17)
    f.arrow([(660, 900), (1174, 900)], dash=True, label="chạy lại triage hoặc người xem", lpos=(920, 888), lfs=17)
    f.arrow([(1080, 650), (1174, 760)], dash=True)
    f.arrow([(1360, 450), (1360, 694)], dash=True)
    note(f, 40, 1050, "Màu đỏ: kết luận dựa trên thực thi. Thực thi chỉ chuyển cảnh báo theo hướng giữ lại, không theo hướng loại.", 19)
    return f


# ---------------- 6. Phương pháp đánh giá ----------------
def danh_gia():
    f = Sketch(1600, 1060)
    f.panel(40, 40, 740, 700, "OWASP BenchmarkPython", fs=27)
    f.card(70, 110, 680, 120, "s", "1.230 test case có nhãn", "14 nhóm lỗi · ca thật và ca giả xen kẽ", icon="doc", icon_size=50,
           layout="icon-left")
    f.card(70, 270, 320, 150, "y", "Tập dev", "dò lỗi, tinh chỉnh\nchạy nhiều lần", fs=24)
    f.card(430, 270, 320, 150, "r", "Tập test", "khóa mã, lời nhắc,\nngưỡng → chạy 1 lần", fs=24)
    f.card(70, 460, 680, 130, "w", "So sánh ghép cặp trên cùng finding", "S0 detector · S1 LLM đơn · S3 hội đồng", fs=23)
    f.card(70, 620, 330, 100, "g", "Bootstrap 10.000 lần", "khoảng tin cậy 95%", fs=21)
    f.card(420, 620, 330, 100, "g", "McNemar chính xác", "khác biệt có ý nghĩa?", fs=21)
    f.arrow([(410, 230), (230, 264)])
    f.arrow([(410, 230), (590, 264)])
    f.arrow([(590, 420), (410, 454)])
    f.arrow([(235, 590), (235, 614)])
    f.arrow([(585, 590), (585, 614)])
    f.panel(820, 40, 740, 700, "Dự án thật (Evaluate)", fs=27)
    f.card(850, 110, 680, 120, "s", "Một lần quét đã hoàn tất", "ví dụ langflow-core", icon="folder", icon_size=50,
           layout="icon-left")
    f.card(850, 270, 320, 150, "o", "Tầng mở", "toàn bộ cảnh báo\ncòn mở", fs=24)
    f.card(1210, 270, 320, 150, "g", "Tầng bị loại", "mẫu ngẫu nhiên cố định\ntheo seed", fs=24)
    f.card(850, 460, 680, 130, "w", "Người A và người B gán nhãn độc lập", "ẩn kết luận của công cụ · ẩn nhãn người kia", fs=23)
    f.card(850, 620, 220, 100, "g", "Precision", "Wilson 95%", fs=21)
    f.card(1080, 620, 220, 100, "g", "Lỗi bị loại nhầm", "ước lượng số lượng", fs=20)
    f.card(1310, 620, 220, 100, "g", "Cohen's kappa", "độ đồng thuận", fs=21)
    f.arrow([(1190, 230), (1010, 264)])
    f.arrow([(1190, 230), (1370, 264)])
    f.arrow([(1010, 420), (1100, 454)])
    f.arrow([(1370, 420), (1280, 454)])
    for x in (960, 1190, 1420):
        f.arrow([(x, 590), (x, 614)])
    f.panel(40, 780, 1520, 240, "Nguyên tắc chung", fs=24, fill="#fffdf4")
    f.text(70, 860, "• Mọi con số đi kèm commit, phiên bản Semgrep và model; lần quét web ghi commit lúc nạp engine.", 20, anchor="start")
    f.text(70, 905, "• Lỗi gọi dịch vụ không được tính là kết luận an toàn; số đầu ra hỏng và số lần hỏi lại được ghi lại.", 20,
           anchor="start")
    f.text(70, 950, "• Kết quả trên benchmark tổng hợp báo cáo theo mức cải thiện tương đối; dự án thật báo cáo riêng, không gộp.", 20,
           anchor="start")
    f.text(70, 995, "• Mỗi thay đổi mô hình sink chạy lại benchmark và không được làm mất true positive nào.", 20, anchor="start")
    return f


# ---------------- 7. Ý kiến thứ hai ----------------
def y_kien_thu_hai():
    f = Sketch(1600, 1240)
    f.card(40, 60, 340, 200, "y", "Tác tử 1: triage", "đọc cảnh báo trong\nngữ cảnh gần dòng bị báo", icon="scale", icon_size=56)
    f.card(480, 60, 300, 200, "g", "Đóng", "false positive có trích dẫn\n(không áp dụng một mình\ncho High, Critical)", fs=24, sub_fs=17)
    f.card(480, 340, 300, 180, "o", "Còn mở", "chưa quyết được, hoặc\nchính sách không cho loại", fs=24, sub_fs=17)
    f.card(900, 320, 660, 220, "b", "Tác tử 2: người kiểm thử tấn công độc lập",
           "không thấy câu trả lời của tác tử 1\nđược xem thêm nơi gọi hàm, hai cấp trong call graph\nphải thử dựng cuộc tấn công trước khi kết luận an toàn",
           icon="detective", icon_size=64, layout="icon-left", fs=22, sub_fs=17)
    f.diamond(900, 610, 660, 210, ["Mã chương trình gộp phiếu", "(không phải LLM quyết định)"], fs=22)
    f.card(40, 890, 460, 190, "g", "Đóng", "tác tử 2 trích dẫn được mã chứng minh an toàn;\nHigh, Critical cần cả hai phiếu false positive", fs=23, sub_fs=17)
    f.card(570, 890, 460, 190, "p", "Hai phiếu trái ngược", "tác tử 3 có công cụ đọc mã phân xử,\nchỉ đóng khi trích dẫn được", fs=23, sub_fs=18)
    f.card(1100, 890, 460, 190, "r", "Giữ mở", "mọi trường hợp còn lại,\nkể cả khi lời gọi LLM bị lỗi", fs=23, sub_fs=18)
    f.arrow([(380, 160), (474, 160)])
    f.arrow([(210, 260), (210, 430), (474, 430)])
    f.arrow([(780, 430), (894, 430)])
    f.arrow([(1230, 540), (1230, 606)])
    f.arrow([(900, 715), (270, 715), (270, 884)])
    f.arrow([(1060, 768), (800, 830), (800, 884)])
    f.arrow([(1400, 768), (1400, 884)])
    note(f, 40, 1140, "OWASP BenchmarkPython, tập test: precision 0,506 → 0,600 (tác tử 1) → 0,757 (thêm tác tử 2); recall 0,497 → 0,484 → 0,484.", 20)
    note(f, 40, 1180, "Khác hội đồng tranh luận (S3): chỉ chạy trên phần còn mở, hai tác tử không thấy ý kiến nhau và người gộp phiếu là mã.", 20)
    return f


FIGS = {"01_nghiep_vu": nghiep_vu, "02_flow_tong_the": flow_tong_the, "03_cac_huong": cac_huong,
        "04_phan_tich_luong": phan_tich_luong, "05_vong_doi": vong_doi, "06_danh_gia": danh_gia,
        "07_y_kien_thu_hai": y_kien_thu_hai}

if __name__ == "__main__":
    names = sys.argv[1:] or list(FIGS)
    render({n: FIGS[n] for n in names}, OUT)
