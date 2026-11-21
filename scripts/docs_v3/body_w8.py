# Báo cáo tiến độ tuần 8. Chạy trong build_docx.py. Số liệu lấy từ file kết quả để khỏi gõ tay.
import json as _json

ART = ROOT / "artifacts/aegis_v3"


def pc(x, d=1):
    return f"{x * 100:.{d}f}".replace(".", ",") + "%"


def n3(x):
    return f"{x:.3f}".replace(".", ",")


def tok(x):
    return f"{x:,.0f}".replace(",", ".")


def dec(x, d=1):
    return f"{x:.{d}f}".replace(".", ",")


F = _json.loads((ART / "bench_test_full/analysis_full.json").read_text(encoding="utf-8"))
C = _json.loads((ART / "bench_test120/cascade.json").read_text(encoding="utf-8"))
AB = _json.loads((ART / "bench_test120/analysis.json").read_text(encoding="utf-8")).get("ablation_so_tay")
N, NR, NF = F["n"], F["n_real"], F["n_fake"]
SG, S1, S3, S5, PA, LR = F["semgrep"], F["S1"], F["S3"], F["S5"], F["paired"], F["lost_real"]
TH = C["theta_chon_tren_tap_luyen"]
th_txt = str(TH).replace(".", ",")
rule3 = pc(3 / NR)
assert S5["fp_reduction"] >= S1["fp_reduction"] >= S3["fp_reduction"], "thứ tự kết quả đã đổi, cần viết lại phần nhận xét"
assert LR["S5"] == 0 and LR["S1"] == 0, "S1/S5 không còn loại nhầm 0 lỗi thật, cần viết lại phần nhận xét"


def ci_fp(s):
    return f"{pc(s['ci']['fp_reduction'][0], 0)} – {pc(s['ci']['fp_reduction'][1], 0)}"


def ci_loss(s):
    lo, hi = s["ci"]["recall_loss"]
    return f"≤ {rule3}" if hi == 0 else f"{pc(lo, 0)} – {pc(hi, 0)}"


def pdiff(k):
    d = PA[k]
    return f"{'+' if d['diff'] >= 0 else '−'}{dec(abs(d['diff']) * 100)} điểm, KTC {dec(d['ci'][0] * 100)} đến {dec(d['ci'][1] * 100)}"


ratio = S3["tokens"] / S1["tokens"]

# ---------------- Đầu trang ----------------
para("BÁO CÁO TIẾN ĐỘ TUẦN 8", bold=True, size=18, align=WD_ALIGN_PARAGRAPH.CENTER, color=NAVY, after=4)
para("Aegis: quét lỗi bảo mật mã nguồn, dùng LLM thẩm tra lại cảnh báo", bold=True, size=13, align=WD_ALIGN_PARAGRAPH.CENTER, after=8)
para("Nhóm thực hiện: Trần Hoàng Phúc Quân, Phạm Thị Vân Ánh, Nguyễn Lê Đức Tuệ", size=11.5, align=WD_ALIGN_PARAGRAPH.CENTER, after=0)
para("Ngày báo cáo: 18/11/2026", size=11.5, align=WD_ALIGN_PARAGRAPH.CENTER, after=10)

# ---------------- 1 ----------------
doc.add_heading("1. Tình hình chung", 1)
para("Hai tuần qua nhóm làm lại phần lõi của Aegis. Khi đọc lại mã cũ, nhóm thấy bộ kiểm tra của khối Skeptic có nhiều luật "
     "khớp thẳng với tên biến (bar) và tên khóa (keya-, keyb-) của chính OWASP Benchmark. Các con số trong báo cáo tháng 10 (F1 = 0,87 trên 4 họ lỗi) vì thế "
     "được đo trên đúng dữ liệu đã dùng để viết luật, nên nhóm không dùng lại những số đó nữa.")
para("Bản mới gộp ba quy trình chạy song song thành một, bỏ các luật gắn với benchmark, chia sẵn tập luyện và tập thi, rồi đo lại từ đầu. "
     f"Tuần này nhóm đã chạy xong các cách lọc trên toàn bộ tập thi ({N} cảnh báo). Báo cáo nói phần đã làm được, số đo, các chỗ đang vướng và kế hoạch bốn tuần tới.")

# ---------------- 2 ----------------
doc.add_heading("2. Đã làm được đến đâu", 1)
figure("w8_00_tong_quan.png", "Sơ đồ tổng quan của Aegis. Chấm tròn ở góc mỗi khối cho biết mức độ đã làm.", 14.2)
para("Phần thẩm tra cảnh báo (Tầng 2) đã chạy hết quy trình từ quét đến báo cáo, kể cả lệnh quét một thư mục thật (Semgrep, LLM, xuất JSON, SARIF, Markdown) "
     "và lệnh chấm benchmark tự chạy Semgrep. Hai phần tìm thêm lỗi (Thợ săn lỗi, Thợ viết luật) mới có mã và test với LLM giả. Chưa chạy thật vì máy chưa cài "
     "CodeQL. Tuần này nhóm cũng gia cố lõi: đọc được câu trả lời LLM bị cắt cụt, chặn đọc file ngoài thư mục dự án, bộ nhớ đệm không lưu câu trả lời hỏng, "
     "thêm bằng chứng cắt lùi luồng dữ liệu bằng AST. Hiện có 39 test tự động, đều qua.")
table("Ý tưởng từ bài báo và mức độ đã làm",
      ["Ý tưởng (bài báo)", "Phần trong Aegis", "Trạng thái"],
      [["LLM đọc code quanh cảnh báo để giữ hoặc bỏ (QASecClaw, Sifting the Noise)", "S1: một LLM", "Chạy thật, đã đo trên toàn tập thi"],
       ["Nhiều LLM tranh luận theo vai (VulTrial / TitanCA)", "S3: hội đồng 3 vai", "Chạy thật, đã đo trên toàn tập thi"],
       ["Chuyển ca khó lên mức thẩm tra kỹ hơn (gần ý tưởng Hệ 1 / Hệ 2)", "S5: S1 trước, hội đồng cho ca chưa chắc", "Chạy thật, đã đo trên toàn tập thi"],
       ["Sổ tay chuyên gia theo loại lỗi (AgentGG)", "Điều tra viên: đưa sổ tay vào hồ sơ bằng chứng", "Chạy thật, đã thử bỏ ra để so (mẫu 121)"],
       ["Bằng chứng từ phân tích tĩnh, công cụ cho LLM (DeepAudit)", "Cắt lùi luồng dữ liệu bằng AST; S2: LLM có công cụ", "Viết xong và có test, chưa đo"],
       ["LLM giải lời gọi hàm, chỉ ra nguồn và đích dữ liệu (SemTaint)", "Thợ viết luật", "Viết xong, chưa chạy thật"],
       ["LLM tự viết truy vấn CodeQL (QRS)", "Thợ săn lỗi", "Viết xong, chưa có CodeQL"],
       ["Kiểm tra thư viện bên thứ ba, sinh PoC (Argus)", "Kiểm tra thư viện; kiểm chứng khai thác", "Viết xong; PoC mới đọc được báo cáo mẫu"]],
      [6.3, 5.4, 3.8], font=10)

# ---------------- 3 ----------------
doc.add_heading("3. Cách đo", 1)
para(f"Dữ liệu là OWASP Benchmark for Python, 1230 ca. Semgrep (1066 luật) báo 355 cảnh báo đúng loại lỗi của ca. Các ca được chia thành tập luyện và tập thi "
     f"theo băm tên ca. Báo cáo dùng toàn bộ tập thi: {N} cảnh báo, gồm {NR} đúng và {NF} sai. Ngưỡng θ của S5 chọn trên mẫu 60 cảnh báo của tập luyện, "
     "không dùng tập thi để chỉnh.")
para("Mọi cách lọc dùng chung một hồ sơ bằng chứng, cùng mô hình Qwen3.8-27B, nhiệt độ 0, giới hạn 8192 token cho mỗi câu trả lời. Khoảng tin cậy 95% (KTC) "
     f"tính bằng bootstrap 2000 lần. Khi không có ca nào bị loại nhầm, nhóm ghi giới hạn trên theo quy tắc ba (3/n, tức {rule3}). Để so hai cách lọc với nhau, nhóm dùng "
     "bootstrap theo cặp trên cùng một mẫu, cho khoảng tin cậy của hiệu hẹp hơn nhiều so với đặt hai khoảng riêng cạnh nhau. "
     f"Recall đầu-cuối bằng Recall riêng của Semgrep trên tập thi ({SG['found']}/{SG['real_tests']} = {n3(SG['recall'])}) nhân với (1 − tỉ lệ lỗi thật bị loại nhầm).")

# ---------------- 4 ----------------
doc.add_heading("4. Kết quả", 1)
table(f"Kết quả trên toàn bộ tập thi ({N} cảnh báo, {NR} lỗi thật)",
      ["Cách lọc", "Precision", "Giảm cảnh báo sai (KTC 95%)", "Lỗi thật bị loại nhầm (KTC 95%)", "Chuyển người xem", "Token mỗi cảnh báo"],
      [["S0  Semgrep, không lọc", n3(SG["precision"]), "0%", "0%", "0%", "0"],
       ["S1  một LLM", n3(S1["precision"]), f"{pc(S1['fp_reduction'])} ({ci_fp(S1)})", f"{pc(S1['recall_loss'])} ({ci_loss(S1)})", pc(S1["abstain"]), tok(S1["tokens"])],
       ["S3  hội đồng 3 vai", n3(S3["precision"]), f"{pc(S3['fp_reduction'])} ({ci_fp(S3)})", f"{pc(S3['recall_loss'])} ({ci_loss(S3)})", pc(S3["abstain"]), tok(S3["tokens"])],
       [f"S5  S1 rồi hội đồng (θ = {th_txt})", n3(S5["precision"]), f"{pc(S5['fp_reduction'])} ({ci_fp(S5)})", f"{pc(S5['recall_loss'])} ({ci_loss(S5)})", pc(S5["abstain"]), tok(S5["tokens"])]],
      [3.6, 1.8, 3.2, 3.2, 1.9, 1.9], font=9.5, align_center_cols=(1, 2, 3, 4, 5))
figure("w8_05_so_sanh.png", "So sánh S1, S3 và S5 trên toàn tập thi: hiệu quả, lỗi thật bị loại nhầm và chi phí.", 16.5)
para(f"Semgrep thô trên tập thi chỉ có Precision {n3(SG['precision'])} và bắt được {SG['found']} trong {SG['real_tests']} lỗi thật (Recall {n3(SG['recall'])}). "
     "Lọc cảnh báo chỉ sửa được vế Precision, còn Recall bị chặn ở mức này vì lỗi Semgrep không báo thì không có gì để lọc. "
     f"Recall đầu-cuối sau lọc là {n3(S1['recall_end_to_end'])} (S1), {n3(S3['recall_end_to_end'])} (S3) và {n3(S5['recall_end_to_end'])} (S5).")
para(f"Một LLM đơn lẻ (S1) loại được {pc(S1['fp_reduction'])} cảnh báo sai và không loại nhầm lỗi thật nào trong {NR} lỗi thật. "
     f"Hội đồng (S3) loại được {pc(S3['fp_reduction'])}, loại nhầm {LR['S3']} lỗi thật ({pc(S3['recall_loss'])}), và tốn {tok(S3['tokens'])} token mỗi cảnh báo, "
     f"gấp {dec(ratio)} lần S1. So theo cặp, S1 hơn S3 {pdiff('S1_vs_S3_fp_reduction')} về mức giảm cảnh báo sai, nên chênh lệch này chưa chắc chắn. "
     f"Điều chắc chắn là S3 loại nhầm lỗi thật nhiều hơn S1 ({pdiff('S3_vs_S1_recall_loss')}).")
para(f"S5 giảm {pc(S5['fp_reduction'])} cảnh báo sai, không loại nhầm lỗi thật nào, chỉ {pc(S5['escalated'], 0)} số ca phải qua hội đồng, chi phí {tok(S5['tokens'])} token "
     f"mỗi cảnh báo (gấp {dec(S5['tokens'] / S1['tokens'])} lần S1, bằng {pc(S5['tokens'] / S3['tokens'], 0)} chi phí S3). So theo cặp, S5 hơn S1 {pdiff('S5_vs_S1_fp_reduction')} "
     f"và hơn S3 {pdiff('S5_vs_S3_fp_reduction')}; cả hai khoảng đều không chứa 0. Thứ tự S5, S1, S3 cũng giống nhau trên mẫu luyện (60 cảnh báo) lúc chọn ngưỡng.")
rows = [[dec(c["theta"], 2).rstrip("0").rstrip(",") if c["theta"] < 1 else "1,0 (mọi ca)", pc(c["fp_reduction"]), pc(c["recall_loss"]), pc(c["abstain"]), pc(c["escalated"], 0), tok(c["tokens"])]
        for c in F["theta_curve"]]
table("S5 khi thay đổi ngưỡng θ (toàn tập thi)", ["θ", "Giảm cảnh báo sai", "Lỗi thật bị loại nhầm", "Chuyển người xem", "Ca qua hội đồng", "Token mỗi cảnh báo"], rows,
      [2.4, 2.9, 3.0, 2.7, 2.5, 2.3], font=9.5, align_center_cols=(0, 1, 2, 3, 4, 5))
figure("w8_06_danh_doi.png", "Đường đánh đổi: dịch ngưỡng θ để cân giữa chi phí và mức giảm cảnh báo sai.", 15.5)
para("θ = 0,85 cho mức giảm cao hơn một chút so với θ = 0,8 trên tập thi, nhưng nhóm giữ θ = 0,8 vì đã chốt trên tập luyện. Từ θ = 0,95 trở lên chi phí tăng nhanh mà "
     "hiệu quả giảm, vì ngày càng nhiều ca dễ bị đẩy sang hội đồng không cần thiết.")
if AB:
    a, b = AB["co_so_tay"], AB["khong_so_tay"]
    para(f"Về sổ tay AgentGG (thử riêng trên mẫu 121 cảnh báo, cùng S1, cùng ngân sách token): có sổ tay giảm {pc(a['fp_reduction'])} cảnh báo sai (Precision {n3(a['precision'])}), "
         f"bỏ sổ tay giảm {pc(b['fp_reduction'])} (Precision {n3(b['precision'])}). Chênh lệch nằm trong sai số của mẫu nên nhóm chưa kết luận sổ tay có ích hay không.")

# ---------------- 5 ----------------
doc.add_heading("5. Vướng mắc", 1)
table("Các vấn đề gặp phải",
      ["Vấn đề", "Biểu hiện", "Cách xử lý"],
      [["Số đo cũ bị overfit", "Luật kiểm tra khớp tên biến của OWASP Benchmark", "Bỏ luật, chia tập luyện/tập thi, đo lại. Không dùng số cũ"],
       ["Câu trả lời LLM bị cắt cụt", "Qwen dùng hết token để suy luận. Với giới hạn 2048 token có 26% câu không đọc được; 8192 token còn khoảng 5,5%",
        "Tăng ngân sách token, đọc được kết luận từ câu bị cắt, ghi tỉ lệ không đọc được như một chỉ số"],
       ["Kiểm tra trích dẫn quá chặt", "Lúc đầu LLM trích một dòng cụ thể trong đoạn code đã cung cấp vẫn bị coi là sai", "Đã sửa: chấp nhận dòng nằm trong phạm vi hồ sơ, vẫn loại trích dẫn ngoài hồ sơ"],
       ["Ổ đĩa đầy", "Ổ C: hết chỗ làm Semgrep chạy chậm, ra kết quả rỗng và một lượt chạy bị lỗi giữa chừng", "Thêm thư mục làm việc cấu hình được (AEGIS_WORK), ghi bộ nhớ đệm và file tạm sang ổ D:"],
       ["Tốc độ máy chủ LLM", "Hội đồng cần 5 lượt gọi mỗi cảnh báo, chạy cả tập thi mất vài giờ", "Dùng bộ nhớ đệm; S5 cho kết quả tốt hơn với chi phí thấp hơn nhiều"],
       ["Recall bị chặn bởi Semgrep", f"Chỉ bắt {pc(SG['recall'], 0)} lỗi thật; phần lọc không cải thiện được", "Cần Thợ viết luật và Thợ săn lỗi, nhưng hai phần này chưa chạy thật"],
       ["Dữ liệu chưa đa dạng", "Chỉ OWASP Benchmark Python (dữ liệu tổng hợp), chạy một lần; mẫu luyện chọn ngưỡng chỉ 60 cảnh báo", "Lặp lại để đo dao động, thêm bộ dữ liệu thứ hai (xem mục 6)"],
       ["Kiểm chứng khai thác (Shannon)", "Cần ứng dụng đang chạy, Docker, Node 22; giấy phép AGPL", "Chỉ đọc báo cáo của Shannon, chưa chạy thật. Để vào hướng phát triển"]],
      [3.4, 6.6, 5.5], font=9.5)

# ---------------- 6 ----------------
doc.add_heading("6. Kế hoạch bốn tuần tới", 1)
figure("w8_04_ke_hoach.png", "Kế hoạch tuần 9 đến tuần 12.", 16)
para("Việc đầu tiên là lặp lại S1, S3, S5 vài lần để biết kết quả dao động bao nhiêu. Tiếp theo là đo tác dụng của bằng chứng AST và của S2 (LLM có công cụ) "
     "trên cùng tập thi, vì đây là cách thay cho tranh luận mà nhóm muốn thử. Song song, nhóm cần một bộ dữ liệu thứ hai để biết kết quả có đúng ngoài OWASP Python không.")
para("Nhóm xin ý kiến thầy ba việc:", bold=True, after=2)
bullets([
    "Đóng góp chính của khóa luận nên là phần lọc cảnh báo (S1 đến S5, ngưỡng chuyển ca khó) hay đầu tư thêm cho Thợ viết luật để nâng Recall?",
    "Có cần đo thêm trên Java không, hay OWASP Python cộng một bộ lỗ hổng thật ngoài đời là đủ?",
    "Kết quả hội đồng không hơn một LLM đơn lẻ nhưng tốn gấp 8 lần chi phí: nhóm có nên trình bày đây như một kết quả chính (so sánh chi phí và hiệu quả) không?",
])

doc.save(OUT)
print("saved", OUT)
