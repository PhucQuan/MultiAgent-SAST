# Minh chứng cho các kết quả nổi bật

## 1. Kết quả nổi bật theo tiêu chí của hạng mục

| Loại | Tình trạng |
|---|---|
| Lỗ hổng bảo mật được nhà phát triển xác nhận và ghi công | Có: CVE-2026-59344 trong Spring AI (mục 1.1) |
| Bài báo đã đăng hoặc được nhận đăng | Chưa có |
| Giải thưởng | Chưa có |
| Văn bản xác nhận của đơn vị sử dụng | Chưa có |
| Chứng nhận sở hữu trí tuệ | Chưa có |

### 1.1. CVE-2026-59344 trong Spring AI

Trong quá trình nghiên cứu và thử nghiệm của đề tài, Trần Hoàng Phúc Quân phát hiện một lỗ hổng trong Spring AI và báo cáo có trách nhiệm cho nhóm phát triển Spring. Spring đã xác nhận, phát hành bản vá và công bố mã CVE.

| Mục | Nội dung |
|---|---|
| Mã | CVE-2026-59344 |
| Tên | User-controlled filter keys can bypass Coherence metadata filtering |
| Sản phẩm | Spring AI, thành phần `CoherenceVectorStore` |
| Mức độ | High |
| Loại lỗi | CWE-74 |
| Phiên bản bị ảnh hưởng | 2.0.0 đến 2.0.2; 1.1.0 đến 1.1.9; 1.0.0 đến 1.0.10 |
| Bản vá | 2.0.3 (mã nguồn mở); 2.0.2.1, 1.1.10, 1.0.11 (bản hỗ trợ doanh nghiệp) |
| Ngày công bố | 19/11/2026 |
| Ghi công | "The issue was reported responsibly by Tran Hoang Phuc Quan" |
| Minh chứng | https://spring.io/security/cve-2026-59344 |

Lỗi nằm ở chỗ khóa trong biểu thức lọc không được kiểm tra. Một số chuỗi được Coherence hiểu là thao tác trên chính đối tượng metadata thay vì tra cứu một trường, nên người điều khiển được biểu thức lọc có thể vượt qua giới hạn truy cập theo metadata và đọc tài liệu không được phép.

Ngày 26/12/2026 nhóm quét lại bằng công cụ của đề tài để có bằng chứng lưu lại, trên hai bản: bản lỗi 2.0.2 và bản đã vá 2.0.3. Kết quả như sau:

- Quét tĩnh thuần (Semgrep, taint, luật riêng) không ra cảnh báo nào ở cả hai bản, vì bộ luật chưa có sink cho `UniversalExtractor`.
- Tác tử tự trị, với câu yêu cầu chung về cách bộ lọc được chuyển thành truy vấn (không nêu tên tệp), chỉ ra đúng dòng lỗi ở bản 2.0.2: dòng 77 của bộ chuyển đổi biểu thức lọc, nơi khóa được đưa nguyên văn vào `UniversalExtractor`. Ở bản 2.0.3, tác tử đọc mã đã vá và không báo gì.

Công cụ dừng ở mức chỉ đúng chỗ và đúng nguyên nhân. Việc xác nhận Coherence gọi phương thức qua reflection, và viết báo cáo gửi Spring, do người làm.

Trong lần chạy lại này nhóm cũng tìm ra và sửa hai lỗi của tác tử. Một là đọc tệp chỉ được một dòng khi mô hình không ghi dòng kết thúc. Hai là bước khám phá bỏ qua câu yêu cầu của người dùng. Ảnh chụp, kết quả JSON và cách chạy lại nằm ở `minh-chung/cve-2026-59344/`.

Vì viết luật cho từng thư viện thì không bao giờ phủ hết, ngày 27/12 nhóm bổ sung cho tác tử bước tìm ranh giới tin cậy, học theo cách làm của CodeQL, IRIS và Shannon. Bước này lần theo dữ liệu từ các API công khai của thư viện tới mọi lời gọi sang thư viện bên ngoài, rồi để LLM gán nhãn mỗi API bên ngoài một lần và lưu lại cho các lần sau. Chạy lại trên bản 2.0.2, công cụ tìm được 25 chỗ dữ liệu đi vào 23 API bên ngoài; lớp `UniversalExtractor` được gán là sink CWE-470 và dòng lỗi trở thành ứng viên cần xem lại, còn ba nhãn sink do LLM gán nhầm được tác tử điều tra loại bỏ. Ở bản 2.0.3, chỗ tương ứng cũng bị loại vì khóa đã đi vào lớp của chính dự án. Câu hỏi gửi LLM được chỉnh thêm một nguyên tắc chung về reflection sau khi nhóm thấy ca này, nên kết quả này chỉ là minh họa, chưa phải đánh giá độc lập.

## 2. Sản phẩm nghiên cứu đang chuẩn bị

| Sản phẩm | Tình trạng | Minh chứng |
|---|---|---|
| Bản thảo bài báo về phương pháp kiểm chứng bằng thực thi các quyết định loại cảnh báo của LLM (execution-verified triage) | Bản thảo, chưa gửi hội nghị hay tạp chí | `docs/thesis/163-paper-execution-verified-triage.md` và `.tex` |
| Thuyết minh đề tài nghiên cứu khoa học sinh viên năm 2027 | Đã soạn thuyết minh | `docs/thesis/BM01-thuyet-minh-NCKH-2027-Aegis-SAST.pdf` |

## 3. Kết quả thực nghiệm chính

Các số liệu dưới đây đều chạy lại được bằng script trong repository; cách chạy từng số nằm ở `minh-chung/CACH-KIEM-TRA.md`.

a) OWASP Benchmark (Chương 6 của báo cáo cuối):

| Cấu hình | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| Python, Semgrep | 104 | 150 | 218 | 415 | 0,409 | 0,323 | 0,361 |
| Python, Semgrep + luồng dữ liệu + đặc tả + thẩm định S1 | 316 | 52 | 6 | 513 | 0,859 | 0,981 | 0,916 |
| Java, luồng dữ liệu + đặc tả + thẩm định S1 | 976 | 342 | 29 | 584 | 0,741 | 0,971 | 0,840 |

Trên Python, false positive giảm từ 150 xuống 52 (65,3%) trong khi số ca có lỗ hổng tìm được tăng từ 104 lên 316. Cả hai mức F1 đều đạt chỉ tiêu trong bản cam kết (Python ≥ 0,90; Java ≥ 0,80).

b) Kiểm chứng quyết định loại cảnh báo bằng thực thi (tài liệu 161):
- Trên 63 ca tự xây dựng, bước thực thi xác nhận đúng 36 ca có lỗ hổng, không lật nhầm ca an toàn nào.
- Trên 7 cặp CVE thật (bản lỗi và bản vá) của mistune, pgAdmin 4, Fides, glances, MLflow, oauthlib và guardrails, thuộc bốn loại lỗi CWE-22, CWE-78, CWE-79, CWE-95, phần thực thi (không dùng mô hình) phân biệt đúng cả 14 phiên bản: 7 bản lỗi được xác nhận, 7 bản vá không bị xác nhận.
- Ở CVE của glances, mô hình 27B loại nhầm một lỗ hổng thật ngay cả khi đã đọc mã của hàm làm sạch. Bước thực thi khôi phục đúng cảnh báo đó. Phần có mô hình mới chạy trên 3 CVE, một mô hình, một lượt, nên chưa rút ra được tỷ lệ.

c) Quét dự án thật Langflow: 2.723 tệp; hệ thống chỉ ra đúng vùng mã chạy mã tùy biến liên quan CVE-2025-3248, và bước kiểm tra tĩnh chặn được các đề xuất sửa chưa gỡ hết lệnh nguy hiểm.

## 4. Giới hạn

- Số liệu OWASP đo trên benchmark có mẫu mã lặp lại; nhóm từng xem tập test Python khi tìm lỗi rò rỉ nhãn, nên tập này không còn hoàn toàn độc lập.
- Các kết quả trên kho thật mới ở mức thí điểm (16 CVE Python cho phần phát hiện, 7 CVE cho phần thực thi).
