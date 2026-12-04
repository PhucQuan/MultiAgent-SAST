# 135. Hiện trạng hệ thống, phân tích mất lỗi trên CVE thật và luận điểm nghiên cứu

Tài liệu gồm ba phần: (1) hệ thống hiện có những gì, viết để báo cáo với giảng viên; (2) phân tích lỗi thật bị mất ở khâu nào trên CVE thật; (3) luận điểm nghiên cứu và kế hoạch thí nghiệm. Mọi số liệu lấy từ kết quả đã chạy, ghi nguồn.

# Phần 1. Hệ thống hiện có những gì

Aegis-SAST là công cụ quét mã nguồn Python và Java tìm lỗ hổng bảo mật. Công cụ tìm các cảnh báo ứng viên bằng phân tích mã, rồi dùng mô hình ngôn ngữ lớn (LLM) loại bớt cảnh báo sai. LLM chỉ được loại một cảnh báo khi chỉ ra được đoạn mã thật làm bằng chứng.

## 1.1. Các bộ phận chính

| Bộ phận | Làm gì | Trạng thái |
|---|---|---|
| Bộ dò Semgrep | Quét theo bộ luật có sẵn để lấy cảnh báo ban đầu | Hoàn thành |
| Đề cử tuyến Python | Dựng đồ thị gọi hàm giữa các tệp, theo dõi dữ liệu từ nơi người dùng nhập tới điểm nguy hiểm (taint analysis) | Hoàn thành |
| Đề cử tuyến Java | Dùng cây cú pháp, theo dõi dữ liệu trong một phương thức; có luật cho băm yếu, mã hóa yếu, số ngẫu nhiên yếu, cookie thiếu cờ secure | Hoàn thành; chạy được trong lệnh quét nhưng chưa đo đầy đủ ở đường này |
| Kỹ năng theo dự án | LLM đọc hàm tiện ích dùng chung của dự án, gán vai trò bảo mật (nguồn, làm sạch, chuyển tiếp, điểm nguy hiểm), mỗi mục kiểm chứng trong mã | Hoàn thành |
| Gói bằng chứng | Cắt đoạn mã liên quan, tìm hàm làm sạch và nơi gọi cho từng cảnh báo | Hoàn thành |
| Lọc bằng LLM | Gán nhãn đúng, sai hoặc không đủ bằng chứng. Chính sách: kết luận "sai" phải trích dẫn vị trí có thật trong bằng chứng, nếu không thì giữ cảnh báo. Khi LLM lỗi cũng giữ cảnh báo | Hoàn thành |
| Tranh luận nhiều tác tử | Công tố, bào chữa và thẩm phán tranh luận ở ca khó | Có, tùy chọn; chưa chứng minh được lợi ích |
| Báo cáo | JSON, Markdown, SARIF | Hoàn thành |
| Máy chủ web và bảng điều khiển | FastAPI cộng giao diện Next.js: quét, xem cảnh báo, đường đi dữ liệu, mã nguồn, xuất báo cáo | Chạy được; web chỉ quét Python, chưa kiểm tra người gọi |
| Bộ chấm benchmark | Chia dev và test, tính Precision, Recall, F1, khoảng tin cậy; lệnh chấm một dòng và bảng scorecard | Hoàn thành |
| Chấm CVE thật | Quét bản lỗi và bản vá của từng CVE, đối chiếu với tệp bị vá, so với Semgrep | Chạy được; mới có kết quả 16 CVE Python |
| Hướng nghiên cứu thử nghiệm | Agent tìm lỗi, đặc tả taint tự sinh, kiểm tra lỗ hổng thư viện có tới được không, đối chiếu bằng chứng khai thác | Có mã và test, chưa nằm trong kết quả chấm |

## 1.2. Kết quả đã đo

| Phép đo | Kết quả | Nguồn |
|---|---|---|
| OWASP Benchmark Python, tập test (887 ca) | F1 0,916; Score +88,9%; false positive giảm từ 150 xuống 52 so với Semgrep không lọc | tài liệu 129 |
| OWASP Benchmark Java, tập test (1.931 ca) | F1 0,840; Score +60,2% | tài liệu 129 |
| Chạy lại tập test cùng cấu hình | chênh tối đa 2 ca | tài liệu 129, mục tái lập |
| CVE thật, Python (16 CVE hợp lệ) | phát hiện sau triage 2/16; Semgrep 1/16 | tài liệu 132 |
| Kiểm thử và chất lượng mã | 71 test đạt, độ phủ 86%, ruff 0 cảnh báo | tài liệu nop-bai/09, 08 |

## 1.3. Điều cần nói thật với giảng viên
- Điểm OWASP cao vì benchmark là mã sinh tự động, cấu trúc lặp lại; danh mục điểm nguy hiểm khớp với các API mà benchmark dùng. Trên CVE thật kết quả thấp hơn nhiều.
- Tập test Python từng được dùng để phát hiện lỗi rò rỉ nhãn nên không hoàn toàn độc lập.
- Phân tích Java chỉ theo dõi trong một phương thức nên false positive còn cao ở các loại cần luồng dữ liệu (tỷ lệ 56% đến 75%).
- Máy chủ web không kiểm tra người gọi và chỉ quét Python.

# Phần 2. Phân tích lỗi thật bị mất ở khâu nào

## 2.1. Cách phân loại
Với mỗi CVE Python hợp lệ (16 CVE), xem cảnh báo cùng họ lỗi nằm trong tệp bị vá. Nguồn: kết quả đã lưu của lượt chạy CVE, không chạy lại LLM.

| Nhóm | Ý nghĩa | Số CVE |
|---|---|---|
| A | Không có cảnh báo nào cùng họ lỗi ở tệp bị vá: lỗi mất ở khâu phát hiện và đề cử | 7 |
| B | Có cảnh báo, nhưng nằm ngoài ngân sách triage (80 cảnh báo mỗi dự án) nên chưa được xem xét | 7 |
| C | Có cảnh báo và triage giữ lại: phát hiện được | 2 |
| D | Có cảnh báo nhưng triage loại nhầm | 0 |

Kết luận ban đầu: **nhóm A và B mỗi nhóm gần một nửa, triage không làm rơi lỗi thật nào** trong mẫu này. Nghĩa là nút thắt không nằm ở LLM mà ở hai khâu trước nó: danh mục phát hiện chưa phủ, và thứ tự xếp hạng cảnh báo trước khi triage. Mẫu nhỏ (16 CVE, và chỉ 2 cảnh báo đã triage khớp), nên cần chạy hết để xác nhận.

Trong nhóm B, 6/7 cảnh báo đến từ bộ đề cử tuyến, chỉ 1/7 từ Semgrep. Ví dụ dự án Django có 1.695 cảnh báo, cảnh báo đúng nằm lẫn trong đó.

## 2.2. Vì sao 7 CVE nhóm A bị bỏ sót
Mình đọc bản vá của từng CVE:

| CVE | Bản vá làm gì | Lý do bị mất |
|---|---|---|
| CVE-2019-7537 | đổi `yaml.load` thành `yaml.safe_load` | **Lỗi gán nhãn khi chấm:** advisory ghi CWE-77 (chèn lệnh) nhưng lỗi thật là nạp YAML không an toàn (CWE-502). Kiểm tra lại: bộ đề cử tuyến **có** tạo tuyến CWE-502 đúng dòng `yaml.load`; chỉ vì khác họ CWE nên bị tính trượt |
| CVE-2021-22557 | đổi `yaml.Loader` thành `yaml.SafeLoader` | Cũng ghi CWE-78 trong khi lỗi là nạp YAML không an toàn. Ở tệp này chưa thấy tuyến nào cho dòng đó, cần xem thêm |
| CVE-2024-5225 | đổi câu SQL nối chuỗi thành tham số `$1` | Câu SQL chạy qua hàm của Prisma (`query_raw`), không nằm trong danh mục điểm nguy hiểm: **thiếu điểm nguy hiểm đặc thù framework** |
| CVE-2026-62982 | thêm hàm làm sạch ký tự điều khiển shell đệ quy | Bản vá chỉ thêm dòng mới, không có dòng cũ bị sửa; lỗi là hàm làm sạch thiếu sót: **lỗi mức logic**, khó bắt bằng danh mục |
| CVE-2026-49264 | bỏ tham số `callback` kiểu JSONP | Lỗi là tính năng không nên có: **lỗi mức thiết kế** |
| CVE-2015-7316 | thêm kiểm tra chuỗi `javascript:` cho URL | Thiếu bước kiểm tra đầu vào: **lỗi mức logic** |
| CVE-2020-36245 | chỉ đổi số phiên bản trong `version.py` và `setup.py` | **Lỗi dữ liệu:** tệp bị vá được ghi nhận không chứa bản sửa thật |

Tóm lại 7 CVE nhóm A gồm: 2 do khác nhãn CWE khi chấm (một cái đã xác nhận), 1 do dữ liệu, 1 thiếu điểm nguy hiểm đặc thù framework, 3 do lỗi mức logic hoặc thiết kế. **Chỉ khoảng 1 trong 7 là lỗi danh mục có thể sửa bằng cách thêm API**, còn lại là do cách chấm, dữ liệu, hoặc loại lỗi mà phân tích taint theo danh mục không bắt được.

## 2.3. Hệ quả cho phương pháp chấm
- Quy tắc "cùng họ CWE" của advisory làm sai số. Nên chấm theo **vị trí bị vá**, và ghi riêng "đúng họ CWE" với "đúng vị trí".
- Cần loại các CVE mà tệp bị vá không chứa bản sửa thật (ví dụ CVE-2020-36245).
- Với lỗi mức logic, hướng khả thi là agent đọc ngữ cảnh (kế hoạch 131), không phải mở rộng danh mục.

# Phần 3. Luận điểm nghiên cứu

## 3.1. Luận điểm
> SAST kết hợp LLM đạt điểm cao trên benchmark sinh tự động nhưng bỏ sót lỗi thật. Phân tích định lượng cho thấy phần lớn lỗi mất ở khâu trước triage (phát hiện và xếp hạng), không phải ở LLM; và một bộ xếp hạng cảnh báo được đánh giá trên repo chưa từng thấy có thể kéo tỷ lệ phát hiện lên.

Phần mới so với công trình hiện có: **phương pháp phân rã nguyên nhân mất lỗi** (phát hiện, xếp hạng, triage) trên CVE thật có kiểm soát rò rỉ nhãn, và đo độ chênh giữa benchmark và thực tế. Các thành phần như triage dựa trên bằng chứng hay đặc tả theo dự án đã có tương tự trong IRIS, nên không coi là đóng góp chính.

## 3.2. Câu hỏi nghiên cứu và cách đo
| RQ | Câu hỏi | Cách đo | Cần LLM? |
|---|---|---|---|
| RQ1 | Lỗi thật mất ở khâu nào? | Phân rã nhóm A, B, C, D trên toàn bộ 40 CVE Python; ghi riêng đúng họ CWE và đúng vị trí | Phần phát hiện thì không; triage thì có |
| RQ2 | Bộ xếp hạng cảnh báo có kéo tỷ lệ phát hiện trong ngân sách lên không? | recall@K (K = 20, 40, 80) của cảnh báo ở tệp bị vá; so với xếp hạng hiện tại và ngẫu nhiên. Đặc trưng: điểm tuyến, số bước gọi, loại điểm nguy hiểm, vị trí tệp. Huấn luyện trên nửa số repo, đánh giá trên nửa còn lại | Không |
| RQ3 | Chính sách bằng chứng có giữ được recall không? | Thí nghiệm bỏ từng phần (ablation): triage có và không có chính sách; đo recall mất và false positive giảm trên OWASP dev và CVE | Có (đã có cache) |

## 3.3. Rủi ro và cách xử lý
- Nếu bộ xếp hạng không cải thiện recall@K, kết quả vẫn là một phân tích âm tính trung thực, nhưng cần báo rõ trong luận văn.
- Tập CVE nhỏ (40 Python), khoảng tin cậy rộng: dùng bootstrap theo repo, nêu rõ hạn chế.
- Tránh overfit: mọi chỉnh sửa danh mục hay bộ xếp hạng chỉ làm trên nửa huấn luyện; nửa đánh giá chạy một lần.
- Mô hình ngôn ngữ có thể đã thấy một số CVE: tách nhóm CVE công bố trước và sau ngày cắt dữ liệu huấn luyện.

## 3.4. Lịch đề xuất
| Ngày | Việc |
|---|---|
| 29 và 30/11 | Sửa cách chấm (theo vị trí vá); loại CVE dữ liệu lỗi; chạy phân rã phát hiện cho 40 CVE (không cần LLM) |
| 01 đến 03/12 | Dựng bộ xếp hạng, chia repo huấn luyện và đánh giá, đo recall@K |
| 04 và 05/12 | Chạy triage trên các CVE đã xếp hạng, ablation chính sách bằng chứng |
| 06 và 07/12 | Viết kết quả, hạn chế, hướng phát triển (đặc tả tự tiến hóa, agent kiểm toán) |
