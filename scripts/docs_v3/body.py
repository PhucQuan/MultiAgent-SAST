# Nội dung tài liệu (chạy trong build_docx.py). Từ ngữ đơn giản, câu ngắn.

# ---------------- Trang bìa ----------------
for _ in range(6):
    doc.add_paragraph()
para("AEGIS v3", bold=True, size=34, align=WD_ALIGN_PARAGRAPH.CENTER, color=NAVY, after=4)
para("Công cụ quét lỗi bảo mật mã nguồn có AI hỗ trợ và kiểm tra lại", bold=True, size=17,
     align=WD_ALIGN_PARAGRAPH.CENTER, after=14)
para("Kiến trúc · Ý tưởng từ các bài báo khoa học · Hướng triển khai", size=13, align=WD_ALIGN_PARAGRAPH.CENTER, after=40)
para("Tài liệu phục vụ khóa luận tốt nghiệp và nghiên cứu khoa học", italic=True, size=12, align=WD_ALIGN_PARAGRAPH.CENTER, after=2)
para("Ngày 15 tháng 11 năm 2026", size=12, align=WD_ALIGN_PARAGRAPH.CENTER)
doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

# ---------------- 0 Giải thích từ ----------------
doc.add_heading("Một vài từ dùng trong tài liệu", 1)
table("Giải thích nhanh",
      ["Từ", "Nghĩa đơn giản"],
      [["SAST", "Công cụ đọc mã nguồn để tìm lỗi bảo mật, không cần chạy chương trình"],
       ["Cảnh báo sai (false positive)", "Công cụ báo có lỗi nhưng thực ra không có"],
       ["Lỗi thật bị bỏ sót", "Có lỗi thật nhưng bị loại nhầm hoặc không phát hiện"],
       ["AI", "Mô hình ngôn ngữ lớn (LLM), ví dụ Qwen, GPT"],
       ["Semgrep, CodeQL", "Hai công cụ quét lỗi phổ biến, quét bằng luật có sẵn"],
       ["CWE / CVE", "CWE là tên loại lỗi (ví dụ CWE-89 là SQL injection); CVE là lỗ hổng cụ thể đã được công bố"],
       ["Benchmark", "Bộ bài kiểm tra đã biết trước đáp án để chấm điểm công cụ"],
       ["Token", "Đơn vị tính chi phí khi dùng AI"]],
      [4.8, 10.7])

# ---------------- 1 ----------------
doc.add_heading("1. Ý tưởng chính", 1)
figure("01_y_tuong.png", "Ba bước: AI đề xuất, công cụ kiểm tra lại, phiên tòa giữa các AI đưa ra phán quyết.")
bullets([
    "Vấn đề: công cụ quét lỗi thường báo rất nhiều cảnh báo sai. Giao hết cho AI thì lại khó tin vì AI có thể bịa.",
    "Cách làm: vẫn dùng công cụ quét truyền thống làm nền. AI chỉ gợi ý, công cụ chạy thật để kiểm tra lại, rồi một phiên tòa giữa các AI đưa ra kết luận.",
    "Kết quả mong đợi: đo được rõ việc giảm cảnh báo sai đổi lại bỏ sót bao nhiêu lỗi thật và tốn bao nhiêu chi phí.",
])

# ---------------- 2 ----------------
doc.add_heading("2. Từ mã hiện tại đến kiến trúc mới", 1)
figure("02_truoc_sau.png", "Gộp ba quy trình rời rạc thành một kiến trúc dùng được cho thực nghiệm.")
table("Vấn đề hiện tại và cách giải quyết",
      ["Vấn đề", "Hậu quả", "Cách giải quyết"],
      [["Có 3 quy trình chạy song song, 2 kiểu dữ liệu khác nhau", "Không biết phần nào thật sự giúp giảm cảnh báo sai",
        "Dùng 1 kiểu dữ liệu, 1 quy trình"],
       ["Luật kiểm tra viết riêng cho tên biến của bộ OWASP", "Điểm cao chỉ vì đã biết đề thi",
        "Bỏ luật này; chia sẵn tập luyện và tập thi"],
       ["Quy tắc cấm loại cảnh báo mức nặng", "Không đo được AI giúp được bao nhiêu",
        "Có hai chế độ: nghiên cứu và sản phẩm"],
       ["Công cụ quét Java tự viết kém Semgrep (tìm được 40% so với 92% lỗi)", "Tốn công mà kết quả thấp",
        "Dùng Semgrep và CodeQL làm nền"]],
      [5.2, 5.2, 5.1])

# ---------------- 3 ----------------
doc.add_heading("3. Kiến trúc tổng thể", 1)
figure("03_kien_truc.png", "Các bước xử lý từ mã nguồn đến báo cáo (luồng chính nằm ngang).")
bullets([
    "Đi qua 6 bước: quét lỗi, gom về một dạng, lập hồ sơ bằng chứng, lọc cảnh báo, chốt kết quả, xuất báo cáo.",
    "Các phần dùng AI đều có thể tắt. Thiếu AI hoặc thiếu CodeQL thì bước đó bị bỏ qua, việc quét vẫn chạy bình thường.",
    "Báo cáo xuất ra JSON, SARIF (chuẩn chung của công cụ bảo mật) và Markdown. Cảnh báo bị loại vẫn được lưu kèm lý do.",
])

# ---------------- 4 ----------------
doc.add_heading("4. Các chức năng của hệ thống", 1)
figure("04_chuc_nang.png", "12 nhóm chức năng của hệ thống.")
table("Mỗi chức năng đã làm đến đâu",
      ["Chức năng", "Làm gì", "Tình trạng"],
      [["Quét lỗi", "Quét bằng Semgrep, CodeQL và gom kết quả về một dạng", "Semgrep chạy thật; CodeQL chưa cài trên máy"],
       ["AI tạo luật quét", "AI xác định chỗ dữ liệu nguy hiểm đi vào và đi ra, rồi chạy thử để kiểm tra luật", "Viết xong; mới thử bằng AI giả"],
       ["AI săn lỗi", "AI nghĩ ra chỗ nghi ngờ, tự viết và tự sửa câu truy vấn CodeQL", "Viết xong; chưa chạy với CodeQL thật"],
       ["Kiểm tra thư viện", "Chỉ báo lỗ hổng thư viện khi code thật sự gọi tới", "Viết xong; chưa có dữ liệu CVE thật"],
       ["Kiến thức AgentGG", "266 sổ tay chuyên gia và 162 luật regex bổ sung", "Chạy thật"],
       ["Phiên tòa + chốt kết quả", "AI tranh luận có bằng chứng; quy tắc kiểm tra bằng chứng", "Chạy thật trên OWASP Python"],
       ["Thử tấn công thật", "Đọc báo cáo Shannon để xác nhận lỗi đã bị khai thác thật", "Đọc được báo cáo mẫu; chưa chạy Shannon"],
       ["Chấm điểm", "Đo độ đúng, số lỗi bỏ sót và chi phí", "Chạy thật trên OWASP Python"]],
      [3.4, 7.2, 4.9])

# ---------------- 5 ----------------
doc.add_heading("5. Cách các AI làm việc", 1)
doc.add_heading("5.1. Phiên tòa giữa các AI", 2)
figure("05_court.png", "Bên buộc tội và bên bào chữa tranh luận, thẩm phán đưa ra kết luận.", 14.5)
bullets(["Mỗi ý kiến phải dẫn đúng đoạn code làm bằng chứng. Dẫn ra ngoài phạm vi bằng chứng thì không được tính.",
         "Nếu AI bị lỗi hoặc trả lời sai định dạng thì không bao giờ loại cảnh báo, chuyển cho người xem lại."])
doc.add_heading("5.2. AI tạo luật quét", 2)
figure("06_spec_agent.png", "Tự phân tích trước, hỏi AI sau, rồi chạy thử để kiểm tra luật.")
bullets(["Câu trả lời của AI chỉ được nhận nếu hàm đó có thật trong dự án.",
         "Luật mới chỉ được dùng khi bắt được ca thử đúng và bỏ qua ca thử sai."])
doc.add_heading("5.3. AI săn lỗi", 2)
figure("07_hunt_agent.png", "AI nghĩ ra chỗ nghi ngờ, viết câu truy vấn, sửa đến khi chạy được.")
bullets(["Câu truy vấn trả về rỗng hoặc quá nhiều kết quả thì bỏ vì gần như chắc chắn vô ích.",
         "Chỗ nghi ngờ tìm được vẫn phải qua phiên tòa như mọi cảnh báo khác."])

# ---------------- 6 ----------------
doc.add_heading("6. Ý tưởng lấy từ các bài báo", 1)
figure("08_bai_bao.png", "Mỗi bài báo đóng góp ý tưởng cho phần nào của Aegis.")
table("Ý tưởng của từng bài và mức độ đã làm",
      ["Bài báo", "Ý tưởng chính", "Dùng trong Aegis", "Tình trạng"],
      [["QASecClaw", "Semgrep quét trước, AI đọc code để giữ hoặc bỏ từng cảnh báo. Giảm 88,6% cảnh báo sai, chỉ sót thêm 3,1% lỗi",
        "Phiên tòa và quy tắc chốt kết quả; cách đo giảm cảnh báo sai so với sót lỗi", "Đã làm, đang đo"],
       ["Sifting the Noise", "Lọc bớt cảnh báo sai của công cụ SAST", "Tham khảo cách đo", "Tham khảo"],
       ["VulTrial / TitanCA", "Phiên tòa giả lập có 4 AI; chạy theo từng lần commit", "Phiên tòa 3 vai kèm quy tắc chốt; chạy theo commit để sau", "Đã làm bản đơn giản"],
       ["SemTaint", "Tự phân tích hàm gọi hàm, AI giải phần khó; xác định chỗ dữ liệu nguy hiểm theo từng loại lỗi", "AI tạo luật quét", "Viết xong, chưa chạy thật"],
       ["QRS", "3 AI; một AI tự viết truy vấn CodeQL từ giả thuyết và tự tạo đòn tấn công để thử", "AI săn lỗi; thử tấn công thật bằng Shannon", "Viết xong, chưa chạy với CodeQL"],
       ["Argus", "Để AI làm trung tâm, có kiểm tra thư viện, tra cứu tài liệu; hướng mở: fuzzing, học tăng cường", "Kiểm tra thư viện, tra cứu kiến thức", "Làm một phần"],
       ["SAST-Genius", "Kết hợp công cụ SAST với AI", "Tài liệu tham khảo thêm", "Tham khảo"]],
      [2.9, 5.7, 4.2, 2.7], font=10)
para("Lưu ý: nội dung các bài báo lấy từ bản tóm tắt của nhóm. Cần đọc lại bài gốc trước khi trích dẫn trong khóa luận.",
     italic=True, size=10.5)

# ---------------- 7 ----------------
doc.add_heading("7. Ghép AgentGG và Shannon", 1)
figure("09_tich_hop.png", "Các thành phần bên ngoài và giới hạn về giấy phép.")
table("Cách dùng từng dự án",
      ["Dự án", "Giấy phép", "Cách dùng", "Lý do"],
      [["AgentGG", "Apache-2.0", "Đọc 266 sổ tay chuyên gia như dữ liệu để đưa vào hồ sơ bằng chứng; chạy 162 luật regex như một công cụ quét thêm",
        "Có sẵn kiến thức theo từng loại lỗi, không cần viết lại"],
       ["Shannon", "AGPL-3.0", "Chạy như một chương trình riêng, chỉ đọc báo cáo để xác nhận lỗi đã bị khai thác thật",
        "Tránh nghĩa vụ của AGPL; cần ứng dụng đang chạy, Docker và Node 22"],
       ["Semgrep", "Mã nguồn mở", "Công cụ quét nền, 1066 luật", "Tìm được nhiều lỗi hơn công cụ tự viết"],
       ["CodeQL", "Nghiên cứu / mã nguồn mở", "Dùng cho AI săn lỗi, thiết kế để thay được", "Cần phương án khác nếu dùng thương mại"]],
      [2.3, 2.7, 6.5, 4.0], font=10)

# ---------------- 8 ----------------
doc.add_heading("8. Cách đánh giá", 1)
figure("10_thuc_nghiem.png", "Quy trình chấm điểm và các chỉ số.")
para("Bốn câu hỏi cần trả lời:", bold=True, after=2)
bullets([
    "Việc lọc giảm được bao nhiêu cảnh báo sai và làm bỏ sót bao nhiêu lỗi thật?",
    "Phiên tòa có tốt hơn một AI đơn lẻ hoặc AI có công cụ khi tốn chi phí như nhau không?",
    "Hồ sơ bằng chứng (đoạn code, nơi hàm được gọi, sổ tay AgentGG) giúp được bao nhiêu?",
    "Có thể chỉnh mức tin cậy để cân bằng giữa giảm cảnh báo sai và sót lỗi không?",
])

res_file = ROOT / "artifacts/aegis_v3/bench_test120/results.json"
base_file = ROOT / "artifacts/aegis_v3/bench_s0_all/results.json"
names = {"S0_none": "S0 Không lọc (Semgrep thô)", "S1_single": "S1 Một AI",
         "S3_court": "S3 Phiên tòa", "S2_agent_tools": "S2 AI có công cụ"}
rows = []
if res_file.exists():
    data = json.loads(res_file.read_text(encoding="utf-8"))
    src = "tập thi, mẫu chọn theo tỉ lệ"
else:
    data = json.loads(base_file.read_text(encoding="utf-8"))
    src = "toàn bộ 1230 ca"
for k, v in data.items():
    nm = names.get(k, "S4 Phiên tòa + người xem lại" if k.startswith("S4") else k)
    rows.append([nm, f"{v['precision']:.3f}", f"{v['recall']:.3f}", f"{v['f1']:.3f}", f"{v['fp_reduction']:.1%}",
                 f"{v['recall_loss']:.1%}", f"{v['tokens_per_finding']:.0f}"])
table(f"Kết quả trên OWASP Benchmark Python ({src}, {next(iter(data.values()))['n']} cảnh báo)",
      ["Cách lọc", "Cảnh báo đúng (Precision)", "Tìm ra lỗi thật (Recall)", "F1", "Giảm cảnh báo sai", "Lỗi thật bị loại nhầm", "Token mỗi cảnh báo"],
      rows, [3.9, 2.2, 2.2, 1.3, 2.0, 2.0, 1.9], font=9.5, align_center_cols=(1, 2, 3, 4, 5, 6))
if not res_file.exists():
    para("Các cách lọc dùng AI (S1, S3, S4) đang chạy. Số liệu sẽ được cập nhật khi chạy xong.", italic=True, size=10.5)
doc.add_heading("Hạn chế hiện tại", 2)
bullets([
    "Mới đo trên OWASP Benchmark Python, chạy một lần, dùng mẫu nhỏ; chưa biết kết quả dao động bao nhiêu giữa các lần chạy.",
    "Chưa đo trên Java và chưa có thực nghiệm cho AI tạo luật quét, AI săn lỗi.",
    "OWASP Benchmark là bộ bài tự tạo. Cần thêm dữ liệu lỗ hổng ngoài đời thật để kết luận thuyết phục hơn.",
])

# ---------------- 9 ----------------
doc.add_heading("9. Lộ trình và việc tiếp theo", 1)
figure("11_lo_trinh.png", "Kế hoạch theo tuần.")
table("Các việc sẽ làm tiếp",
      ["Việc cần làm", "Để làm gì", "Kết quả cần có"],
      [["Thử bỏ từng phần", "Biết phần nào thật sự có ích", "Bảng so sánh: có hoặc không sổ tay, số vòng tranh luận, mức tin cậy"],
       ["Chạy thật AI tạo luật quét", "Tìm thêm lỗi trên framework công cụ chưa hỗ trợ (FastAPI, NestJS)", "Tìm được bao nhiêu lỗi trước và sau; bao nhiêu luật được nhận"],
       ["Chạy AI săn lỗi với CodeQL", "Tìm lỗi mà luật có sẵn bỏ sót", "Bao nhiêu câu truy vấn chạy được; bao nhiêu lỗi thật mới tìm ra"],
       ["Thêm dữ liệu kiểm tra", "Xem kết quả có đúng ngoài OWASP Python không", "Kết quả trên OWASP Java, CWE-Bench-Java, Vul4J"],
       ["Kiểm tra lỗ hổng thư viện", "Giảm cảnh báo thừa về thư viện", "Bao nhiêu cảnh báo bị loại mà không mất lỗ hổng thật"],
       ["Chạy theo từng commit, học tăng cường", "Hướng nghiên cứu mở từ Argus và TitanCA", "Ghi trong phần hướng phát triển của khóa luận"]],
      [4.2, 5.4, 5.9])

doc.save(OUT)
print("saved", OUT)
