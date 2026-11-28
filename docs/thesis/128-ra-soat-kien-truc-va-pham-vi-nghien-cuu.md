# Rà soát kiến trúc và phạm vi nghiên cứu

## 1. Kết luận

Aegis-SAST là nguyên mẫu nghiên cứu có thể quét mã Python, hợp nhất phát hiện tĩnh, đề cử tuyến nguồn–điểm nguy hiểm, đưa bằng chứng cho LLM và xuất báo cáo. Chưa có căn cứ để gọi đây là công cụ tự chủ tìm mọi lỗ hổng hoặc sản phẩm SAST sẵn sàng vận hành ở quy mô doanh nghiệp.

Một phép đo lịch sử của Aegis và Semgrep không có triage đạt 14,91/100 theo scorecard OWASP trên 1.230 ca. Đây là đường cơ sở bộ dò. Các điểm tích hợp có triage trước đây đã bị rút khỏi kết luận sau khi phát hiện rò rỉ nhãn trong bước chọn tuyến. Vì tập thi đã được dùng để phát hiện lỗi phương pháp, kết quả chạy lại trên cùng tập không thể được trình bày như đánh giá giữ kín.

## 2. Kiến trúc tích hợp hiện tại

| Tầng | Phương pháp | Vai trò và giới hạn |
|---|---|---|
| Phân tích cú pháp | Tree-sitter AST, chỉ mục ký hiệu và đồ thị lời gọi | Dựng cấu trúc mã và quan hệ gọi; xử lý động và phân tích liên tệp còn hạn chế |
| Phát hiện | Luật tĩnh của Aegis và Semgrep | Tạo cảnh báo độc lập; độ bao phủ phụ thuộc luật và cấu hình |
| Phân tích luồng | Danh mục source/sink, lan truyền taint, duyệt đồ thị có giới hạn | Đề cử tuyến Python; tuyến là giả thuyết xếp hạng, không phải chứng minh an toàn |
| Đóng gói bằng chứng | Vị trí, đoạn mã, ngữ cảnh và tri thức liên quan | Tạo đầu vào có căn cứ cho mô hình; có thể thiếu ngữ cảnh xa |
| S1 triage | Một lượt LLM, lược đồ có cấu trúc, hỏi lại tối đa một lần | Phân loại lỗ hổng thật, báo nhầm hoặc chưa đủ bằng chứng |
| Kiểm tra đường đi | Đối chiếu vị trí, source, sink và liên kết chặng bằng phân tích tĩnh | Khi thiếu bằng chứng phải giữ cảnh báo hoặc hạ mức kết luận; không được loại cứng |
| Báo cáo và đánh giá | JSON, Markdown, SARIF và chỉ số theo CWE | Cho phép rà soát thủ công và tái lập phép đo |
| Hội đồng nhiều vai | Leo thang có chọn lọc ca độ tin cậy thấp | Nhánh tùy chọn, chưa chứng minh cải thiện đủ để đưa vào cấu hình điểm chính |

Các vai trong hội đồng hiện dùng chung một mô hình nền. Vì vậy, khác biệt chủ yếu nằm ở nhiệm vụ và prompt, chưa phải hội đồng đa mô hình độc lập. Pipeline cũng chưa tự quyết định tệp tiếp theo cần đọc như một agent điều tra tự chủ.

## 3. Kiểm tra tính hợp lệ của benchmark

| Hạng mục | Trạng thái có thể báo cáo |
|---|---|
| Bộ dò Aegis + Semgrep, không triage | 14,91/100 OWASP; Precision 0,439; Recall 0,356; F1 0,393 trên 1.230 ca; đường cơ sở lịch sử |
| Pipeline tích hợp có đề cử tuyến và S1 | Chưa có điểm tập thi hợp lệ sau khi phát hiện rò rỉ nhãn |
| Cổng loại cảnh báo | Tập dev: Precision 0,804; Recall 0,346; 0 lỗi dịch vụ; chưa phù hợp để loại cảnh báo |
| Lỗi dịch vụ mô hình | Tách riêng khỏi kết luận; lượt có lỗi API bị đánh dấu không hợp lệ |
| Kiểm thử phần mềm | 58 kiểm thử trong bộ v3 đã qua trước lần cập nhật tài liệu và chọn tuyến mới; cần chạy lại trước khi commit |

Lỗi phương pháp là việc bộ chọn tuyến cũ dùng loại CWE từ nhãn chuẩn để quyết định tuyến nào được chuyển vào triage. Các điểm F1 cũ của cấu hình có triage không được dùng làm kết luận. Bản sửa chọn tuyến theo điểm nội tại, không đọc nhãn; tuy nhiên, tập thi cũ đã được xem trong quá trình sửa nên cần tập độc lập mới để xác nhận hiệu quả.

## 4. Phạm vi đóng góp

**Hiện trạng triển khai:** phân tích tĩnh nhiều bộ dò, tạo tuyến Python có giới hạn, triage trên bằng chứng, chính sách giữ khi chưa chắc và xuất báo cáo.

**Khoảng trống kỹ thuật:** độ chính xác với duyệt đường dẫn và XPath; độ bao phủ tuyến; xử lý luồng điều khiển và lời gọi động; ổn định máy chủ mô hình; đánh giá độc lập ngoài benchmark tổng hợp.

**Đóng góp nghiên cứu có thể bảo vệ:** thiết kế một pipeline kết hợp đồ thị tĩnh, giả thuyết đường đi, phân loại LLM có bằng chứng và bước kiểm tra độc lập. Tuyên bố hiệu quả định lượng phải chờ phép đo giữ kín hợp lệ.

**Giá trị trình diễn:** cho phép chạy cùng một quy trình trên dự án Python, xem căn cứ của cảnh báo và xuất báo cáo máy đọc được. Đây là khả năng kỹ thuật, không đồng nghĩa với độ bao phủ toàn bộ lỗ hổng.

## 5. Quy trình đánh giá tiếp theo

1. Chỉ điều chỉnh luật và prompt trên tập phát triển; kiểm tra riêng duyệt đường dẫn, XPath, định dạng đầu ra và các ca không được đề cử.
2. Khóa mã, prompt, mô hình, cấu hình, phiên bản Semgrep và dấu vân tay dữ liệu trước phép đo giữ kín.
3. Dùng một tập benchmark độc lập hoặc bộ CVE Python mới; không tái sử dụng tập đã tham gia lựa chọn phương án.
4. Báo cáo TP, FP, FN, TN, Precision, Recall, F1, điểm OWASP theo CWE, tỷ lệ abstain, lỗi API, chi phí và khoảng tin cậy.
5. Với CVE thật, dùng cặp trước/sau vá, che nhãn và vị trí bản vá, có người đánh giá độc lập và công bố rõ cỡ mẫu.

## 6. Kết luận học thuật

Kết quả hiện có chứng minh tính khả thi của một nguyên mẫu SAST lai và cung cấp đường cơ sở cho khối phát hiện tĩnh. Chưa đủ bằng chứng để kết luận pipeline LLM tích hợp cải thiện điểm benchmark, và cũng chưa đủ dữ liệu để khẳng định khả năng tự chủ tìm CVE. Báo cáo khóa luận cần giữ rõ giới hạn này thay vì thay bằng điểm số đã bị ảnh hưởng bởi rò rỉ nhãn.
