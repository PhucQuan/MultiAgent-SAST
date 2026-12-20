"""Vẽ lại các hình kiến trúc: SVG thủ công, ít chữ, có mũi tên -> PNG."""
import html
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).parent
COL = {
    "k": ("#e8f0fb", "#4a78c0"), "g": ("#e7f5ea", "#3f8f55"), "o": ("#fdf0e1", "#c98232"),
    "r": ("#fbe7e7", "#c05050"), "p": ("#efe9fa", "#7a5cc0"), "n": ("#f5f7f9", "#7d8894"),
    "y": ("#fff8dc", "#b99a1e"), "w": ("#ffffff", "#7d8894"),
}


class Fig:
    def __init__(self, w, h):
        self.w, self.h, self.el, self.box = w, h, [], {}

    def node(self, key, x, y, w, h, title, sub="", c="n", dash=False, shape="rect", fs=17):
        fill, stroke = COL[c]
        self.box[key] = (x, y, w, h)
        d = " stroke-dasharray='6 4'" if dash else ""
        if shape == "dia":
            cx, cy = x + w / 2, y + h / 2
            self.el.append(f"<polygon points='{cx},{y} {x+w},{cy} {cx},{y+h} {x},{cy}' fill='{fill}' stroke='{stroke}' stroke-width='1.8'/>")
        else:
            self.el.append(f"<rect x='{x}' y='{y}' width='{w}' height='{h}' rx='9' fill='{fill}' stroke='{stroke}' stroke-width='1.8'{d}/>")
        lines = [(title, True)] + [(s, False) for s in sub.split("\n") if s] if sub else [(title, True)]
        lh = fs + 5
        top = y + h / 2 - (len(lines) * lh) / 2 + fs - 2
        for i, (t, bold) in enumerate(lines):
            size = fs if bold else fs - 2.5
            wt = "700" if bold else "400"
            col = "#14202e" if bold else "#3a4653"
            self.el.append(f"<text x='{x+w/2}' y='{top+i*lh}' text-anchor='middle' font-size='{size}' font-weight='{wt}' fill='{col}'>{html.escape(t)}</text>")

    def group(self, x, y, w, h, title, c="#5d6875"):
        self.el.append(f"<rect x='{x}' y='{y}' width='{w}' height='{h}' rx='12' fill='none' stroke='{c}' stroke-width='1.6' stroke-dasharray='7 5'/>")
        self.el.append(f"<text x='{x+14}' y='{y+24}' font-size='16' font-weight='700' fill='#0b3d75'>{html.escape(title)}</text>")

    def _pt(self, key, side):
        x, y, w, h = self.box[key]
        return {"t": (x + w / 2, y), "b": (x + w / 2, y + h), "l": (x, y + h / 2), "r": (x + w, y + h / 2)}[side]

    def arrow(self, a, sa, b, sb, label="", via=None, lpos=None, both=False, dash=False):
        p1, p2 = self._pt(a, sa), self._pt(b, sb)
        pts = [p1] + (via or []) + [p2]
        path = " ".join(f"{'M' if i == 0 else 'L'}{x},{y}" for i, (x, y) in enumerate(pts))
        d = " stroke-dasharray='6 4'" if dash else ""
        ms = " marker-start='url(#ah)'" if both else ""
        self.el.append(f"<path d='{path}' fill='none' stroke='#3f4a56' stroke-width='1.8' marker-end='url(#ah)'{ms}{d}/>")
        if label:
            if lpos:
                lx, ly = lpos
            else:
                (x1, y1), (x2, y2) = pts[0], pts[1]
                lx, ly = (x1 + x2) / 2 + 8, (y1 + y2) / 2 + 5
            self.el.append(f"<text x='{lx}' y='{ly}' font-size='14.5' font-style='italic' fill='#2c3640'>{html.escape(label)}</text>")

    def text(self, x, y, t, size=14, anchor="start", italic=True, color="#3a4653"):
        st = " font-style='italic'" if italic else ""
        self.el.append(f"<text x='{x}' y='{y}' font-size='{size}' text-anchor='{anchor}' fill='{color}'{st}>{html.escape(t)}</text>")

    def svg(self):
        return (f"<svg xmlns='http://www.w3.org/2000/svg' width='{self.w}' height='{self.h}' font-family='Arial, Helvetica, sans-serif'>"
                "<defs><marker id='ah' viewBox='0 0 10 10' refX='9' refY='5' markerWidth='8' markerHeight='8' orient='auto-start-reverse'>"
                "<path d='M0,0 L10,5 L0,10 z' fill='#3f4a56'/></marker></defs>" + "".join(self.el) + "</svg>")


# ---------- Hình 4.2: kiến trúc 6 tầng ----------
def arch():
    f = Fig(980, 800)
    X, W = 40, 690
    f.node("user", X + 195, 10, 300, 48, "Người dùng (trình duyệt)", c="w", dash=True)
    f.node("ui", X, 95, W, 70, "1. Giao diện web (Next.js)", "Dashboard · Quét mã · Finding · Agent · Báo cáo", "k")
    f.node("api", X, 215, W, 70, "2. API (FastAPI)", "Nhận mã · Quản lý phiên · Lưu quyết định · Bản vá", "n")
    f.node("pipe", X, 340, 335, 70, "3a. Pipeline quét", "các bước cố định (Hình 4.3)", "g")
    f.node("agent", X + 355, 340, 335, 70, "3b. Agent tự trị", "LLM chọn bước tiếp (Hình 4.4)", "p")
    f.node("ana", X, 470, 335, 92, "4. Phân tích tĩnh", "Semgrep 447 luật\nTaint Python liên tệp · Java", "o")
    f.node("tri", X + 355, 470, 335, 92, "5. Thẩm định và sửa lỗi", "Evidence pack · LLM · chính sách\nSinh bản vá + cổng kiểm tra", "r")
    f.node("db", X, 625, W, 70, "6. Dữ liệu", "CSDL (SQLite/PostgreSQL) · JSON kết quả · SARIF, Markdown", "n")
    f.node("gh", 780, 215, 180, 70, "GitHub / CI", "clone, PR, webhook", "w", dash=True)
    f.node("llm", 780, 470, 180, 92, "Dịch vụ LLM", "chỉ nhận\nevidence pack", "w", dash=True)
    f.arrow("user", "b", "ui", "t")
    f.arrow("ui", "b", "api", "t", "REST + SSE", both=True)
    f.arrow("api", "b", "pipe", "t", via=[(X + 345, 312), (X + 167, 312)])
    f.arrow("api", "b", "agent", "t", via=[(X + 345, 312), (X + 522, 312)])
    f.arrow("pipe", "b", "ana", "t")
    f.arrow("agent", "b", "tri", "t")
    f.arrow("ana", "r", "tri", "l")
    f.arrow("tri", "r", "llm", "l", both=True)
    f.arrow("api", "r", "gh", "l", both=True)
    f.arrow("ana", "b", "db", "t")
    f.arrow("tri", "b", "db", "t")
    f.text(X, 760, "Hai đường chạy (3a, 3b) dùng chung bộ phân tích, bộ thẩm định và nơi lưu dữ liệu.", 15)
    return f


# ---------- Hình 4.3: pipeline + chính sách ----------
def pipeline():
    f = Fig(1000, 800)
    X, W, H, G = 20, 330, 74, 108
    steps = [
        ("1. Tiếp nhận mã", "ZIP, URL Git, thư mục", "n"),
        ("2. Lập hồ sơ", "nhận ngôn ngữ, chọn bộ luật", "n"),
        ("3. Tạo ứng viên", "Semgrep + truy vết taint", "o"),
        ("4. Gộp trùng", "cùng vị trí + cùng CWE", "n"),
        ("5. Dựng evidence pack", "đoạn mã có số dòng", "r"),
        ("6. LLM thẩm định", "kết luận TP / FP / ABSTAIN", "r"),
        ("7. Lưu và xuất", "CSDL, SARIF, Markdown", "g"),
    ]
    for i, (t, s, c) in enumerate(steps):
        f.node(f"s{i}", X, 20 + i * G, W, H, t, s, c)
        if i:
            f.arrow(f"s{i-1}", "b", f"s{i}", "t")
    f.group(390, 8, 600, 780, "Chính sách quyết định (sau bước 6)")
    f.node("v", 530, 50, 300, 54, "Kết luận của LLM", c="r")
    f.node("q1", 560, 150, 240, 120, "Trích dẫn nằm", "trong evidence pack?", "y", shape="dia", fs=15)
    f.node("q2", 560, 315, 240, 120, "Độ tin cậy", "≥ ngưỡng?", "y", shape="dia", fs=15)
    f.node("q3", 560, 480, 240, 120, "Mức High", "hoặc Critical?", "y", shape="dia", fs=15)
    f.node("abA", 850, 183, 125, 54, "ABSTAIN", c="n", fs=16)
    f.node("abB", 850, 348, 125, 54, "ABSTAIN", c="n", fs=16)
    f.node("abC", 850, 505, 125, 70, "ABSTAIN", "chờ người xem", c="n", fs=16)
    f.node("fp", 580, 650, 200, 60, "Loại (FP)", "vẫn xem lại được", "g", fs=16)
    f.arrow("v", "b", "q1", "t", "FP", lpos=(700, 135))
    f.arrow("q1", "r", "abA", "l", "Không", lpos=(800, 200))
    f.arrow("q1", "b", "q2", "t", "Có", lpos=(688, 298))
    f.arrow("q2", "r", "abB", "l", "Không", lpos=(800, 365))
    f.arrow("q2", "b", "q3", "t", "Có", lpos=(688, 463))
    f.arrow("q3", "r", "abC", "l", "Có", lpos=(812, 530))
    f.arrow("q3", "b", "fp", "t", "Không", lpos=(688, 635))
    f.arrow("s5", "r", "v", "l", via=[(370, 20 + 5 * G + H / 2), (370, 77)])
    f.text(410, 745, "Kết luận TP hoặc ABSTAIN của LLM được giữ nguyên.", 15)
    f.text(410, 770, "Lỗi khi gọi LLM: ứng viên được giữ lại (fail-open).", 15)
    return f


# ---------- Hình 4.4: vòng lặp agent ----------
def agent():
    f = Fig(1000, 760)
    f.node("goal", 30, 20, 300, 74, "Mục tiêu", "G1…G4, hoặc chỉ dẫn từ RunChat", "w", dash=True)
    f.node("plan", 30, 160, 300, 90, "Planner (LLM)", "đọc đồ thị, chọn 1 trong\n9 hành động tiếp theo", "p")
    f.node("work", 30, 330, 300, 90, "Worker", "thực hiện hành động", "o")
    f.node("kg", 450, 330, 300, 90, "Knowledge Graph", "file, hàm, sink, finding\n+ Coverage Ledger", "k")
    f.node("stop", 470, 140, 260, 130, "Dừng?", "", "y", shape="dia", fs=17)
    f.node("rep", 790, 170, 190, 70, "Báo cáo", "finding, bản vá", "g")
    f.arrow("goal", "b", "plan", "t")
    f.arrow("plan", "b", "work", "t", "giao intent", lpos=(190, 298))
    f.arrow("work", "r", "kg", "l", "ghi kết quả", lpos=(345, 365))
    f.arrow("kg", "t", "stop", "b", "")
    f.arrow("stop", "l", "plan", "r", "Chưa", lpos=(380, 197))
    f.arrow("stop", "r", "rep", "l", "Rồi", lpos=(742, 197))
    f.text(760, 285, "Dừng khi: đạt mục tiêu,", 14.5)
    f.text(760, 305, "hết 14 bước, hoặc", 14.5)
    f.text(760, 325, "người dùng bấm dừng", 14.5)
    # bảng 9 hành động
    f.group(30, 460, 940, 285, "9 hành động Worker có thể làm")
    acts = [("recon", "lập hồ sơ kho", "n"), ("build_graph", "dựng đồ thị lời gọi", "n"), ("static_scan", "Semgrep + taint", "o"),
            ("pattern_hunt", "săn mẫu ngoài luật", "o"), ("explore", "tìm lỗi mới", "n"), ("sca_scan", "thư viện phụ thuộc", "n"),
            ("investigate", "điều tra từng ứng viên", "r"), ("remediate", "sinh bản vá", "g"), ("finish", "kết thúc, viết báo cáo", "g")]
    for i, (t, s, c) in enumerate(acts):
        r, k = divmod(i, 3)
        f.node(f"a{i}", 50 + k * 305, 500 + r * 80, 290, 64, t, s, c, fs=16)
    return f


# ---------- Hình 4.7: triển khai ----------
def deploy():
    f = Fig(1000, 380)
    f.node("br", 20, 150, 150, 64, "Trình duyệt", c="w", dash=True)
    f.group(215, 40, 560, 300, "Docker Compose (3 container)")
    f.node("fe", 240, 150, 150, 64, "frontend", "Next.js :3000", "k", fs=16)
    f.node("be", 425, 150, 150, 64, "backend", "FastAPI :8000", "o", fs=16)
    f.node("db", 610, 150, 150, 64, "db", "PostgreSQL :5432", "g", fs=16)
    f.node("llm", 825, 90, 160, 64, "Dịch vụ LLM", "tùy chọn", "w", dash=True, fs=16)
    f.node("gh", 825, 215, 160, 64, "GitHub", "clone, PR", "w", dash=True, fs=16)
    f.arrow("br", "r", "fe", "l")
    f.arrow("fe", "r", "be", "l")
    f.arrow("be", "r", "db", "l")
    f.arrow("be", "t", "llm", "l", via=[(500, 122)], dash=True)
    f.arrow("be", "b", "gh", "l", via=[(500, 247)], dash=True)
    f.text(240, 270, "Thứ tự khởi động: db → backend → frontend", 14.5)
    f.text(240, 292, "(mỗi container chờ container trước báo healthy)", 14.5)
    f.text(20, 370, "Khi chạy để phát triển: không cần Docker, backend dùng SQLite.", 14.5)
    return f


# ---------- Hình 3.1: quy trình người dùng ----------
def process():
    f = Fig(1000, 420)
    top = [("1. Chọn mã nguồn", "ZIP, Git, thư mục", "k"), ("2. Quét tĩnh", "Semgrep + taint", "o"),
           ("3. LLM thẩm định", "TP / FP / ABSTAIN", "r"), ("4. Người rà soát", "xác nhận hoặc loại", "n")]
    bot = [("7. Báo cáo", "SARIF, Markdown", "g"), ("6. Duyệt bản vá", "commit hoặc mở PR", "g"), ("5. Sinh bản vá", "qua cổng kiểm tra", "g")]
    for i, (t, s, c) in enumerate(top):
        f.node(f"t{i}", 20 + i * 245, 30, 210, 72, t, s, c, fs=16)
        if i:
            f.arrow(f"t{i-1}", "r", f"t{i}", "l")
    for i, (t, s, c) in enumerate(bot):
        f.node(f"b{i}", 265 + i * 245, 190, 210, 72, t, s, c, fs=16)
        if i:
            f.arrow(f"b{i}", "l", f"b{i-1}", "r")
    f.arrow("t3", "b", "b2", "t")
    f.text(20, 315, "Vòng phản hồi A: ABSTAIN hoặc High/Critical bị đề nghị loại → quay lại hàng đợi của người rà soát.", 15)
    f.text(20, 345, "Vòng phản hồi B: bản vá không qua cổng kiểm tra → không được tạo nhánh, phải sinh lại hoặc sửa tay.", 15)
    f.text(20, 375, "Vòng phản hồi C: quyết định của người rà soát được lưu theo fingerprint → lần quét sau không hỏi lại.", 15)
    return f


FIGS = {"fig_arch": arch, "fig_pipeline": pipeline, "fig_agent": agent, "fig_deploy": deploy, "fig_process": process}

with sync_playwright() as p:
    b = p.chromium.launch()
    for name, fn in FIGS.items():
        fig = fn()
        pg = b.new_page(viewport={"width": fig.w, "height": fig.h}, device_scale_factor=2.5)
        pg.set_content(f"<html><body style='margin:0;background:#fff'>{fig.svg()}</body></html>")
        pg.locator("svg").screenshot(path=str(OUT / f"{name}.png"))
        pg.close()
        print("ok", name)
    b.close()
