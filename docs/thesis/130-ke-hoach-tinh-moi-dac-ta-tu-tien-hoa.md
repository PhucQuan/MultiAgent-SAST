# 130. Kế hoạch tính mới: đặc tả taint tự sinh, kiểm chứng được và tự tiến hóa

## 1. Vấn đề của hệ thống hiện tại

Phần quyết định "cái gì là lỗ hổng" vẫn viết tay, nên độ phủ bị chặn bởi những gì người viết đã nghĩ tới:

| Thành phần | Hiện trạng | Hệ quả |
|---|---|---|
| Danh mục source/sink Python | Viết tay theo từng CWE | API của framework hoặc thư viện chưa có trong danh mục thì không bao giờ được xét |
| Danh mục source/sink Java | Viết tay (getParameter, executeQuery, new File...) | Tương tự; chỉ khớp tốt với mẫu của OWASP Benchmark |
| Luật cho hash, cipher, random, cookie | Biểu thức viết tay | Đúng 100% trên benchmark nhưng nhiều khả năng quá khớp với mẫu sinh tự động |
| Skill agent hiện tại | LLM chỉ gán vai trò cho hàm tiện ích của dự án, một lần | Không thêm được sink mới, không học được qua thời gian |

Hệ quả: recall của toàn hệ thống bị chặn trên bởi recall của bước sinh ứng viên (mệnh đề ở mục 4). Không có tri thức trong danh mục thì LLM triage không có ứng viên để xét.

## 2. Ý tưởng chính

Thay danh mục viết tay bằng **đặc tả taint do tác tử LLM tự sinh cho từng dự án, kiểm chứng được bằng thực thi, và tự tiến hóa qua phản hồi**. Danh mục viết tay chỉ còn là hạt giống ban đầu.

Đặc tả *Σ_P* của dự án *P* là tập luật khai báo `(API hoặc hàm, vai trò, tham số liên quan, CWE)`, vai trò thuộc {source, sink, sanitizer, propagator}. Bộ phân tích taint đọc *Σ_P* thay vì danh mục cố định.

Vòng lặp bốn bước:

1. **Đề xuất (Propose).** Thống kê mọi lời gọi API bên ngoài và mọi hàm dùng chung trong dự án. LLM đề xuất luật cho những mục chưa có trong *Σ_P*, ưu tiên theo số lần xuất hiện.
2. **Kiểm chứng (Verify).** Mỗi luật phải qua ít nhất một phép kiểm do chương trình thực hiện:
   - Sanitizer: chạy hàm trong sandbox với bộ payload tấn công của CWE tương ứng. Hàm phải chặn hoặc biến đổi payload thì mới được nhận.
   - Source: hàm phải đọc từ đối tượng yêu cầu, xác định bằng phân tích tĩnh.
   - Sink: LLM sinh một đoạn mã tối thiểu đưa payload vào API; chạy trong sandbox và quan sát hành vi nguy hiểm (lệnh thực thi, tệp ngoài thư mục, truy vấn bị thay đổi). Không chạy được thì luật được giữ ở mức "chưa kiểm chứng" với trọng số thấp.
3. **Tinh chỉnh theo phản ví dụ (Refine).** Luật không qua kiểm chứng được trả lại cho LLM cùng phản ví dụ (payload đi qua sanitizer, đoạn mã không gây hành vi nguy hiểm) để sửa hoặc bỏ, tối đa *k* vòng.
4. **Tiến hóa (Evolve).** Luật đã kiểm chứng vào một thư viện kỹ năng dùng chung giữa các dự án, có nguồn gốc và độ tin cậy. Phản hồi của người rà soát trên dashboard (confirmed / false_positive) cập nhật độ tin cậy của các luật đã sinh ra cảnh báo đó. Luật bị bác nhiều lần bị hạ hoặc gỡ.

Ngoài ra, bổ sung một chỉ số **độ phủ đặc tả**: tỉ lệ lời gọi API trong dự án đã được phân loại. Vòng lặp dừng khi độ phủ vượt ngưỡng hoặc hết ngân sách gọi mô hình.

## 3. Khác gì so với công trình đã có

| Công trình | Sinh đặc tả | Kiểm chứng | Học qua thời gian |
|---|---|---|---|
| IRIS (ICLR 2025) | LLM gán nhãn API theo CWE, một lần | Không, tin kết quả CodeQL | Không |
| AdaTaint (2025) | Source/sink thích ứng | Ràng buộc chương trình | Không nêu |
| KNighter (SOSP 2025) | Sinh checker từ bản vá cũ | Chạy trên bản vá lịch sử | Không |
| LLMDFA (NeurIPS 2024) | Sinh script trích source/sink cho từng truy vấn | Bộ chứng minh định lý cho đường đi | Không |
| **Đề tài** | Luật khai báo cho cả API ngoài lẫn hàm của dự án | **Thực thi trong sandbox với payload theo CWE** + phản ví dụ | **Thư viện kỹ năng giữa các dự án, cập nhật bằng phản hồi người rà soát** |

Tính mới cần chứng minh bằng thực nghiệm, không chỉ bằng thiết kế: hai điểm khác chính là (a) kiểm chứng bằng thực thi thay vì tin LLM, và (b) vòng phản hồi từ người rà soát vào đặc tả.

## 4. Mệnh đề làm khung cho bài báo

Gọi *C* là tập ứng viên, *T* là tập lỗ hổng thật. Với mọi bộ lọc *f* chỉ loại bớt ứng viên:

Recall(f(C)) ≤ |C ∩ T| / |T|.

Vì vậy cải thiện LLM triage không vượt được trần do bước sinh ứng viên đặt ra; muốn tăng độ phủ phải mở rộng *Σ_P*. Grounding policy bảo đảm mỗi ứng viên bị loại đều có trích dẫn kiểm được, nên số false negative do LLM gây ra có thể đo và kiểm toán từng ca.

## 5. Câu hỏi nghiên cứu mới

| RQ | Câu hỏi | Cách đo |
|---|---|---|
| RQ-A | Đặc tả tự sinh có tăng recall so với danh mục viết tay không, đặc biệt với framework chưa có trong danh mục? | Recall trên dự án dùng framework ngoài danh mục (Django, FastAPI, Spring) |
| RQ-B | Kiểm chứng bằng thực thi loại được bao nhiêu luật sai do LLM đề xuất? | Tỉ lệ luật bị bác; precision của luật trước và sau kiểm chứng |
| RQ-C | Thư viện kỹ năng chuyển giao được giữa các dự án không? | Leave-one-project-out: sinh luật trên n−1 dự án, đo trên dự án còn lại |
| RQ-D | Phản hồi người rà soát cải thiện kết quả sau bao nhiêu vòng? | F1 theo số vòng phản hồi (mô phỏng phản hồi bằng nhãn của tập dev) |

## 6. Dữ liệu đánh giá (tránh quá khớp benchmark tổng hợp)

- **CWE-Bench-Java** (công bố cùng IRIS): 120 lỗ hổng thật trong dự án Java, có sẵn baseline CodeQL và IRIS để so sánh trực tiếp.
- **Tập CVE Python tự xây:** 20–30 CVE trong dự án Flask, Django, FastAPI có commit vá công khai; phiên bản trước vá đo recall, phiên bản sau vá đo false positive.
- **OWASP Benchmark** giữ lại làm kiểm tra hồi quy, không phải bằng chứng chính.
- Giao thức leave-one-project-out cho RQ-C để tránh rò rỉ giữa dự án.

## 7. Lộ trình

| Giai đoạn | Việc | Kết quả |
|---|---|---|
| 1 | Chuyển danh mục Python/Java sang định dạng luật khai báo; bộ taint đọc luật | Hệ thống chạy như cũ nhưng không còn danh mục cứng trong mã |
| 2 | Tác tử đề xuất luật cho API ngoài và hàm dự án; chỉ số độ phủ đặc tả | Trả lời RQ-A bước đầu |
| 3 | Sandbox kiểm chứng: payload theo CWE cho sanitizer, harness tối thiểu cho sink | Trả lời RQ-B |
| 4 | Thư viện kỹ năng giữa các dự án; nối phản hồi từ dashboard | Trả lời RQ-C, RQ-D |
| 5 | Đánh giá trên CWE-Bench-Java và tập CVE Python; so với CodeQL, IRIS, Semgrep | Bảng kết quả chính của bài báo |

## 8. Rủi ro

- Sandbox thực thi mã Java/Python của dự án tốn công dựng môi trường; phương án dự phòng là kiểm chứng ở mức hàm cô lập bằng harness do LLM sinh, chấp nhận một phần luật ở trạng thái "chưa kiểm chứng".
- Chạy mã không tin cậy phải cách ly (container không mạng, giới hạn thời gian).
- Chi phí gọi mô hình tăng theo số API; cần ưu tiên theo tần suất và ngân sách cố định cho mỗi dự án.
- CWE-Bench-Java cần CodeQL và build được dự án; kiểm tra khả năng dựng trước khi cam kết.
