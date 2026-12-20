"""Vẽ các hình kiến trúc cho tiểu luận: HTML -> PNG bằng Playwright."""
import html
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).parent
CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Arial,Helvetica,sans-serif;color:#1b1f24;background:#fff;padding:18px}
.row{display:flex;gap:14px;align-items:stretch}
.col{display:flex;flex-direction:column;gap:12px}
.layer{border:1.5px solid #6b7785;border-radius:8px;padding:10px 12px;position:relative}
.lt{font-weight:700;font-size:15px;margin-bottom:8px;color:#0b3d75}
.box{border:1.3px solid #8a96a3;border-radius:6px;padding:7px 9px;background:#f6f8fa;font-size:13px;line-height:1.35;flex:1}
.box b{display:block;font-size:13.5px;margin-bottom:2px}
.k{background:#e8f0fb;border-color:#5b84c4}
.g{background:#e9f6ec;border-color:#4f9a62}
.o{background:#fdf1e4;border-color:#d08a3a}
.r{background:#fbe9e9;border-color:#c65b5b}
.p{background:#f1ecfa;border-color:#8466c2}
.small{font-size:12px;color:#3c4550}
.arrow{text-align:center;font-size:20px;color:#4b5561;line-height:1}
.harrow{display:flex;align-items:center;font-size:22px;color:#4b5561;padding:0 2px}
.note{font-size:12px;color:#3c4550;font-style:italic}
.ext{border:1.5px dashed #6b7785;border-radius:8px;padding:8px 10px;background:#fff;font-size:13px}
.lbl{font-size:11.5px;color:#4b5561;text-align:center}
"""


def page(body: str, width: int) -> str:
    return f"<html><head><meta charset='utf-8'><style>{CSS}</style></head><body style='width:{width}px'>{body}</body></html>"


ARCH = """
<div class='row' style='gap:10px'>
 <div class='col' style='width:150px'>
  <div class='ext'><b>Người dùng</b><br><span class='small'>Lập trình viên, chuyên viên AppSec</span></div>
  <div class='ext'><b>Kho Git / GitHub</b><br><span class='small'>Nguồn mã, nhánh sửa lỗi, Pull Request, webhook</span></div>
  <div class='ext'><b>Hệ thống CI</b><br><span class='small'>GitHub Actions, tệp SARIF</span></div>
 </div>
 <div class='harrow'>⇄</div>
 <div class='col' style='flex:1'>
  <div class='layer'><div class='lt'>1. Tầng giao diện — Next.js + TypeScript</div>
   <div class='row'>
    <div class='box k'><b>Dashboard</b>Tổng quan rủi ro nhiều kho</div>
    <div class='box k'><b>Scans / Issues</b>Tạo phiên quét, lọc finding</div>
    <div class='box k'><b>Finding Detail</b>Luồng taint, mã nguồn, root cause</div>
    <div class='box k'><b>Autonomous Agent</b>Luồng sự kiện, knowledge graph, RunChat</div>
    <div class='box k'><b>CI/CD & Auto-PR, Reports</b>Duyệt bản vá, tải báo cáo</div>
   </div></div>
  <div class='arrow'>⇅ REST API + Server-Sent Events</div>
  <div class='layer'><div class='lt'>2. Tầng API — FastAPI (57 endpoint)</div>
   <div class='row'>
    <div class='box'><b>Tiếp nhận mã</b>ZIP, URL Git, đoạn mã, thư mục; chặn zip-slip, giới hạn dung lượng</div>
    <div class='box'><b>Quản lý phiên</b>Tạo phiên, chạy luồng nền, đẩy tiến độ</div>
    <div class='box'><b>Finding & quyết định</b>Lọc, ghi Confirmed / False positive</div>
    <div class='box'><b>Bản vá & Git</b>Sinh, duyệt, commit, mở PR</div>
    <div class='box'><b>Webhook & token</b>Xác thực HMAC, API token</div>
   </div></div>
  <div class='arrow'>⇅</div>
  <div class='layer'><div class='lt'>3. Tầng điều phối</div>
   <div class='row'>
    <div class='box g' style='flex:1'><b>Pipeline quét chuẩn (Hình 4.3)</b>Các bước cố định: lập hồ sơ → tạo ứng viên → gộp → bằng chứng → thẩm định → xuất kết quả</div>
    <div class='box p' style='flex:1'><b>Agent tự trị (Hình 4.4)</b>Planner chọn bước tiếp theo trên knowledge graph; Worker thực hiện; dừng khi đạt mục tiêu hoặc hết 14 bước</div>
   </div></div>
  <div class='arrow'>⇅</div>
  <div class='row'>
   <div class='layer' style='flex:1.25'><div class='lt'>4. Tầng phân tích</div>
    <div class='row' style='flex-wrap:wrap'>
     <div class='box o' style='min-width:45%'><b>Semgrep</b>447 luật: 404 OSS + 43 đa ngôn ngữ</div>
     <div class='box o' style='min-width:45%'><b>Truy vết Python</b>ast, đồ thị lời gọi liên tệp, ≤ 4 chặng</div>
    </div>
    <div class='row' style='margin-top:8px'>
     <div class='box o'><b>Truy vết Java</b>Tree-sitter, trong phương thức</div>
     <div class='box o'><b>IaC & secret</b>Bộ dò bổ sung</div>
     <div class='box o'><b>Variant & SCA</b>Theo diff bản vá; thư viện phụ thuộc</div>
    </div></div>
   <div class='layer' style='flex:1'><div class='lt'>5. Tầng thẩm định và sửa lỗi</div>
    <div class='row' style='flex-wrap:wrap'>
     <div class='box r' style='min-width:45%'><b>Evidence pack</b>Đoạn mã có số dòng, hàm, nơi gọi</div>
     <div class='box r' style='min-width:45%'><b>Thẩm định S1</b>LLM trả TP / FP / ABSTAIN + trích dẫn</div>
    </div>
    <div class='row' style='margin-top:8px'>
     <div class='box r'><b>Chính sách</b>Trích dẫn bắt buộc, bảo vệ High/Critical</div>
     <div class='box r'><b>Bản vá + cổng</b>Cú pháp + mẫu nguy hiểm</div>
    </div></div>
  </div>
  <div class='arrow'>⇅</div>
  <div class='layer'><div class='lt'>6. Tầng dữ liệu</div>
   <div class='row'>
    <div class='box'><b>Cơ sở dữ liệu 8 bảng</b>SQLite (cục bộ) hoặc PostgreSQL 15 (Docker)</div>
    <div class='box'><b>Kết quả phiên</b>Tệp JSON theo mã phiên, trạng thái, log sự kiện</div>
    <div class='box'><b>Xuất báo cáo</b>SARIF, Markdown, JSON, .patch</div>
   </div></div>
 </div>
 <div class='harrow'>⇄</div>
 <div class='col' style='width:150px;justify-content:center'>
  <div class='ext'><b>Dịch vụ LLM</b><br><span class='small'>API tương thích OpenAI; model mở (Qwen3.8-27B) hoặc thương mại</span><br><span class='small'>Chỉ nhận evidence pack, không nhận toàn bộ kho mã</span></div>
 </div>
</div>
"""

PIPE_STEPS = [
    ("1. Tiếp nhận", "Giải nén / sao chép vào thư mục riêng của phiên; chặn đường dẫn thoát ra ngoài", ""),
    ("2. Lập hồ sơ", "Xếp tệp vào 12 nhóm; chọn bộ luật; chọn ngôn ngữ chính (Python / Java)", ""),
    ("3. Tạo ứng viên", "Semgrep 447 luật · truy vết Python liên tệp · truy vết Java · IaC & secret", "o"),
    ("4. Gộp", "Chuẩn hóa đường dẫn; gộp theo vị trí + CWE; giữ danh sách nguồn", ""),
    ("5. Evidence pack", "Đoạn mã đánh số dòng, thân hàm, nơi gọi, kỹ năng CWE, đặc tả dự án", "r"),
    ("6. Thẩm định", "S0: giữ tất cả · S1: LLM (80 ứng viên, 6 luồng) → TP / FP / ABSTAIN + trích dẫn", "r"),
    ("7. Xuất kết quả", "Ghi CSDL, JSON; xuất SARIF, Markdown; hiển thị qua SSE", "g"),
]

PIPE = "<div class='row' style='gap:6px'>" + "<div class='harrow'>→</div>".join(
    f"<div class='box {c}' style='flex:1'><b>{html.escape(t)}</b>{html.escape(d)}</div>" for t, d, c in PIPE_STEPS
) + "</div>" + """
<div style='margin-top:16px' class='row'>
 <div class='layer' style='flex:1.4'><div class='lt'>Chính sách quyết định sau bước 6</div>
  <div class='row' style='gap:6px'>
   <div class='box'><b>Kiểm tra 1</b>Mọi trích dẫn phải nằm trong vùng mã của evidence pack</div>
   <div class='harrow'>→</div>
   <div class='box'><b>Kiểm tra 2</b>FP thiếu trích dẫn hợp lệ → ABSTAIN</div>
   <div class='harrow'>→</div>
   <div class='box'><b>Kiểm tra 3</b>Độ tin cậy dưới ngưỡng → ABSTAIN</div>
   <div class='harrow'>→</div>
   <div class='box'><b>Kiểm tra 4</b>High / Critical không bị loại tự động (chế độ sản phẩm)</div>
  </div></div>
 <div class='layer' style='flex:0.8'><div class='lt'>Kết quả</div>
  <div class='row' style='gap:6px'>
   <div class='box r'><b>Giữ (TP)</b>Vào đầu hàng đợi</div>
   <div class='box'><b>ABSTAIN / chưa thẩm định</b>Chờ người xem</div>
   <div class='box g'><b>Loại (FP)</b>Có trích dẫn, vẫn xem lại được</div>
  </div></div>
</div>
<div class='note' style='margin-top:10px'>Lỗi khi gọi LLM ở một ứng viên → ứng viên được giữ (fail-open). Lỗi ở bước 1–5 → cả phiên chuyển trạng thái thất bại.</div>
"""

AGENT = """
<div class='row'>
 <div class='col' style='flex:1'>
  <div class='layer'><div class='lt'>Mục tiêu (goal) và chỉ dẫn</div>
   <div class='row'><div class='box'><b>G1, G2, …</b>Hiểu bề mặt tấn công; thu thập đủ ứng viên; điều tra; báo cáo</div>
   <div class='box p'><b>RunChat</b>Người dùng ra chỉ dẫn mới → goal D<sub>k</sub>, chạy tiếp trên đồ thị cũ</div></div></div>
  <div class='arrow'>↓</div>
  <div class='layer' style='border-color:#8466c2'><div class='lt'>Planner (LLM, dự phòng theo thứ tự luật)</div>
   <div class='box p'>Đọc tóm tắt knowledge graph → chọn 1 trong 9 hành động, ghi thành <b style='display:inline'>intent</b> có lý do.<br>
   <span class='small'>Thứ tự dự phòng: recon → build_graph → static_scan → pattern_hunt → explore → sca_scan → investigate → remediate → finish</span></div></div>
  <div class='arrow'>↓ giao intent</div>
  <div class='layer'><div class='lt'>Worker</div>
   <div class='row' style='flex-wrap:wrap'>
    <div class='box' style='min-width:30%'><b>recon</b>Lập hồ sơ kho, điểm vào web</div>
    <div class='box' style='min-width:30%'><b>build_graph</b>Hàm, lời gọi, sink, tuyến</div>
    <div class='box o' style='min-width:30%'><b>static_scan</b>Semgrep + pipeline taint</div>
   </div>
   <div class='row' style='margin-top:8px;flex-wrap:wrap'>
    <div class='box o' style='min-width:30%'><b>pattern_hunt</b>Săn mẫu RCE, SQLi ngoài luật</div>
    <div class='box' style='min-width:30%'><b>explore</b>Explorer đề xuất lỗi mới có trích dẫn → needs-review</div>
    <div class='box' style='min-width:30%'><b>sca_scan</b>Thư viện phụ thuộc</div>
   </div>
   <div class='row' style='margin-top:8px'>
    <div class='box r' style='flex:2'><b>investigate — Investigator</b>Tối đa 12 ứng viên/phiên, 5 bước/ứng viên, 3 luồng. Công cụ: đọc tệp, đọc hàm, tìm nơi gọi, láng giềng KG, grep, tìm tuyến. Trả lời 5 câu hỏi: source, reachability, sink, mitigation, impact → confirmed / likely / needs-review / dismissed</div>
    <div class='box g' style='flex:1'><b>remediate</b>Sinh bản vá + cổng kiểm tra</div>
   </div></div>
 </div>
 <div class='col' style='width:330px'>
  <div class='layer' style='border-color:#5b84c4'><div class='lt'>Knowledge Graph (dùng chung)</div>
   <div class='box k'><b>Nút</b>file · function · sink · finding · dependency</div>
   <div class='box k' style='margin-top:6px'><b>Cạnh</b>contains · calls · reaches · has_sink · flags</div>
   <div class='box k' style='margin-top:6px'><b>Đồ thị quá trình</b>goal → intent → fact (spawns, yields, derived_from, proves)</div>
   <div class='small' style='margin-top:6px'>Mỗi bước tăng số phiên bản (rev) → Planner đánh giá lại</div></div>
  <div class='layer'><div class='lt'>Coverage Ledger</div>
   <div class='box'>Mỗi cặp (tệp, loại lỗi) có 1 trạng thái: reported · no_issue_found · ruled_out · not_applicable · needs_follow_up<br><span class='small'>4 trạng thái sau bắt buộc kèm bằng chứng</span></div></div>
  <div class='layer'><div class='lt'>Điều kiện dừng</div>
   <div class='box'>• Đạt 14 bước<br>• Planner không còn hành động có giá trị (goals_met)<br>• Người dùng bấm dừng</div></div>
  <div class='layer'><div class='lt'>Đầu ra</div>
   <div class='box g'>Báo cáo, finding có trạng thái, bản vá, coverage; sự kiện đẩy lên giao diện qua SSE; phiên lưu được để chạy tiếp</div></div>
 </div>
</div>
<div class='note' style='margin-top:8px'>Vòng lặp: Planner → Worker → ghi kết quả vào Knowledge Graph và Coverage Ledger → Planner đọc lại đồ thị → … cho tới khi gặp điều kiện dừng.</div>
"""

DEPLOY = """
<div class='row' style='align-items:center'>
 <div class='ext' style='width:170px'><b>Trình duyệt</b><br><span class='small'>Người dùng truy cập giao diện</span></div>
 <div class='harrow'>→<span class='lbl'>&nbsp;HTTP :3000</span></div>
 <div class='layer' style='flex:1;border-width:2px'><div class='lt'>Máy chủ Docker — docker compose (3 dịch vụ)</div>
  <div class='row' style='align-items:center'>
   <div class='box k'><b>frontend</b>Next.js<br>cổng 3000<br><span class='small'>khởi động khi backend healthy</span></div>
   <div class='harrow'>→<span class='lbl'>&nbsp;REST/SSE :8000</span></div>
   <div class='box o'><b>backend</b>FastAPI + Semgrep + bộ phân tích<br>cổng 8000, healthcheck<br><span class='small'>khởi động khi db healthy; tác vụ quét chạy trong luồng nền</span></div>
   <div class='harrow'>→<span class='lbl'>&nbsp;SQL :5432</span></div>
   <div class='box g'><b>db</b>PostgreSQL 15 (alpine)<br>8 bảng<br><span class='small'>volume dữ liệu riêng</span></div>
  </div></div>
 <div class='harrow'>→<span class='lbl'>&nbsp;HTTPS</span></div>
 <div class='col' style='width:180px'>
  <div class='ext'><b>Dịch vụ LLM</b><br><span class='small'>API tương thích OpenAI (tùy chọn; không có thì chạy S0)</span></div>
  <div class='ext'><b>GitHub</b><br><span class='small'>Clone, đẩy nhánh, mở PR, webhook HMAC</span></div>
 </div>
</div>
<div class='note' style='margin-top:10px'>Chạy phát triển: backend và frontend chạy trực tiếp trên máy, dùng SQLite thay PostgreSQL. API key và token chỉ nạp từ biến môi trường phía máy chủ.</div>
"""

PROCESS = """
<div class='row' style='gap:6px'>
 <div class='box k'><b>1. Chọn mã nguồn</b>ZIP, URL Git, đoạn mã hoặc thư mục; chọn chế độ S0/S1 hoặc agent tự trị</div>
 <div class='harrow'>→</div>
 <div class='box o'><b>2. Quét tĩnh</b>Semgrep 447 luật + truy vết taint Python/Java + IaC, secret</div>
 <div class='harrow'>→</div>
 <div class='box r'><b>3. Dựng bằng chứng</b>Evidence pack có số dòng cho từng ứng viên</div>
 <div class='harrow'>→</div>
 <div class='box r'><b>4. Thẩm định</b>LLM kết luận TP / FP / ABSTAIN, bắt buộc trích dẫn</div>
 <div class='harrow'>→</div>
 <div class='box'><b>5. Rà soát</b>Người dùng xem luồng taint, mã, root cause; xác nhận hoặc loại</div>
</div>
<div class='row' style='margin-top:12px;gap:6px'>
 <div style='flex:1'></div>
 <div class='box g' style='flex:1.2'><b>8. Báo cáo</b>SARIF, Markdown, JSON; lịch sử phiên trong CSDL</div>
 <div class='harrow'>←</div>
 <div class='box g' style='flex:1.2'><b>7. Duyệt và tạo nhánh</b>Người dùng bấm duyệt → commit vào nhánh riêng hoặc mở Pull Request</div>
 <div class='harrow'>←</div>
 <div class='box g' style='flex:1.2'><b>6. Sinh bản vá</b>LLM hoặc mẫu sửa; qua cổng kiểm tra cú pháp + mẫu nguy hiểm</div>
 <div class='harrow'>↰</div>
</div>
<div class='row' style='margin-top:12px;gap:10px'>
 <div class='ext' style='flex:1'><b>Vòng phản hồi A</b> — ABSTAIN, chưa thẩm định hoặc High/Critical bị đề nghị loại → quay về hàng đợi của người rà soát</div>
 <div class='ext' style='flex:1'><b>Vòng phản hồi B</b> — Bản vá không qua cổng → sinh lại hoặc sửa tay, không được tạo nhánh</div>
 <div class='ext' style='flex:1'><b>Vòng phản hồi C</b> — Quyết định của người rà soát lưu theo fingerprint → lần quét sau không hỏi lại</div>
</div>
"""


def docker_log() -> str:
    src = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
    keep = []
    started = False
    for ln in src:
        if ln.startswith("== 2026") or ln.startswith("Docker"):
            keep.append(ln)
        if " Container " in ln or ln.startswith(" Container"):
            started = True
        if started:
            keep.append(ln)
    text = "\n".join(keep)
    text = text.replace("Did not find any relations.", "Did not find any relations.   (bảng được tạo ở lần quét đầu tiên)")
    return ("<pre style='font-family:Consolas,monospace;font-size:12.5px;line-height:1.38;background:#111820;color:#d7dde4;"
            "padding:14px 16px;border-radius:8px;white-space:pre-wrap'>" + html.escape(text) + "</pre>")


FIGS = {
    "fig_arch": (ARCH, 1500),
    "fig_pipeline": (PIPE, 1500),
    "fig_agent": (AGENT, 1400),
    "fig_deploy": (DEPLOY, 1450),
    "fig_process": (PROCESS, 1450),
}

with sync_playwright() as p:
    b = p.chromium.launch()
    for name, (body, w) in list(FIGS.items()) + [("fig_docker_log", (docker_log(), 1150))]:
        pg = b.new_page(viewport={"width": w + 40, "height": 50}, device_scale_factor=2)
        pg.set_content(page(body, w))
        pg.locator("body").screenshot(path=str(OUT / f"{name}.png"))
        pg.close()
        print("ok", name)
    b.close()
