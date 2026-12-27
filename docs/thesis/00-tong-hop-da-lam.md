# Tổng quan hiện trạng Aegis-SAST

## 1. Kết luận điều hành

Aegis-SAST đã có thể cài đặt, quét mã Python, lọc cảnh báo bằng mô hình ngôn ngữ, kiểm tra một phần hồ sơ đường đi bằng phân tích tĩnh, xuất báo cáo và chấm trên OWASP Benchmark Python. Hệ thống cũng có các nhánh sản phẩm rộng hơn như plugin đa ngôn ngữ, giao diện xem báo cáo và bộ điều phối nhiều công cụ.

Tuy vậy, chưa nên gọi toàn bộ dự án là hoàn thiện ở mức sản phẩm bảo mật dùng trong vận hành. Độ sâu phân tích giữa các ngôn ngữ chưa đồng đều; một số mô-đun mở rộng chưa được đo trong cùng giao thức; pipeline nghiên cứu mới chỉ có phép đo giữ lại cho một cấu hình; đánh giá CVE thực còn ở quy mô thí điểm. Vì vậy, có thể trình bày đây là một nguyên mẫu nghiên cứu có thể chạy và tái lập phép đo, đồng thời nêu rõ giới hạn.

## 2. Luồng xử lý đang có

```mermaid
flowchart LR
    A[Python Source Repository] --> B[AST and Call Graph Analysis]
    A --> C[Aegis and Semgrep Static Rules]
    B --> D[Source-to-Sink Route Candidates]
    C --> E[Finding Normalization and Evidence]
    D --> E
    E --> F[Evidence-Grounded LLM Triage]
    F --> G[Static Path Consistency Check]
    G --> H[JSON, Markdown, SARIF Reports]
    H --> I[OWASP Evaluation and Analyst Review]
```

Luồng quét sản phẩm mặc định và pipeline nghiên cứu có phần dùng chung, nhưng chưa phải cùng một cấu hình. Luồng mặc định hợp nhất cảnh báo từ Aegis và Semgrep. Pipeline nghiên cứu có thể đề cử tuyến bằng phân tích tĩnh, dùng mô hình ngôn ngữ để triage, rồi kiểm tra hồ sơ đường đi. Nhánh hội đồng nhiều vai chỉ xử lý các ca chưa chắc và hiện vẫn là tùy chọn.

## 3. Năng lực và bằng chứng hiện có

| Năng lực | Hiện trạng | Bằng chứng hoặc giới hạn |
|---|---|---|
| Phân tích mã đa ngôn ngữ | Có khung plugin và nhiều bộ phân tích | Độ sâu không đồng đều; phân tích liên tệp và đề cử tuyến tập trung vào Python |
| Phân tích Python | Có AST, đồ thị lời gọi và lan truyền taint có giới hạn | Lời gọi động, thứ tự câu lệnh và một số kiểu truyền dữ liệu vẫn có thể bị bỏ sót hoặc đánh dấu dư |
| Phát hiện | Có luật tĩnh, tích hợp Semgrep và các nhánh mở rộng | Kết quả phụ thuộc tập luật và độ bao phủ của từng bộ dò |
| Triage LLM | Đọc finding cùng bằng chứng; có định dạng có cấu trúc và hỏi lại khi đầu ra không hợp lệ | Có chi phí, phụ thuộc máy chủ và còn trường hợp chưa kết luận |
| Đề cử và kiểm tra tuyến | Có nguyên mẫu Python từ nguồn đến điểm nguy hiểm; kiểm tra vị trí và liên kết chặng | Bộ kiểm tra chưa chứng minh đầy đủ hiệu quả của mọi thao tác làm sạch |
| Báo cáo | Có JSON, Markdown và SARIF; có lớp giao diện đọc kết quả | Cần tiếp tục kiểm tra khả năng tương thích với các trình tiêu thụ SARIF ngoài dự án |
| Benchmark | Có giao thức chia tập, so sánh đối chứng và tính chỉ số | Không gộp điểm giữa các cấu hình hoặc các phiên bản dữ liệu khác nhau |
| Agent nhiều vai, sinh luật, truy vấn chuyên biệt, kiểm chứng động | Có các nhánh tùy chọn | Chưa có bằng chứng ablation đồng nhất để quy kết hiệu quả cho từng nhánh |

## 4. Kết quả benchmark và tính hợp lệ

Phép đo lịch sử của bộ dò Aegis cộng Semgrep, không có triage LLM, đạt 14,91/100 theo scorecard OWASP trên 1.230 ca; Precision vi mô 0,439, Recall 0,356 và F1 0,393. Đây là đường cơ sở của khối phát hiện, không phải điểm của toàn pipeline.

Các điểm triage trước đây trên 887 ca thi đã bị rút khỏi kết luận. Rà soát bộ chạy phát hiện bước chọn tuyến có dùng loại CWE theo nhãn chuẩn, tạo rò rỉ nhãn trước khâu triage. Không được trích dẫn các F1 cũ như kết quả độc lập. Vì tập thi đã tham gia quá trình dò lỗi phương pháp, cần một tập giữ kín mới để xác nhận hiệu quả của cấu hình tích hợp.

Trên tập phát triển, phép đo cổng đường đi hợp lệ khi không có lỗi dịch vụ nhưng chỉ đạt Precision 0,804 và Recall 0,346. Do độ phủ giảm mạnh, cổng chưa được dùng để loại cảnh báo. Cấu hình chuẩn hiện giữ cảnh báo khi thiếu bằng chứng và không bật hội đồng nhiều vai trong điểm chính.

## 5. Khoảng trống cần xử lý

1. **Độ bao phủ detector:** cải thiện nhóm CWE còn yếu, rà tám ca thật chưa được bước đề cử tạo tuyến và tiếp tục đo trên tập phát triển.
2. **Kiểm tra đường đi:** phân biệt thiếu bằng chứng với chứng minh an toàn; không loại cảnh báo chỉ vì bộ kiểm tra chưa xác minh được tuyến.
3. **Báo nhầm:** tập trung vào duyệt đường dẫn và XPath; bổ sung cách nhận biết chuẩn hóa, kiểm tra thư mục gốc, ràng buộc tham số và danh sách cho phép; đánh giá bằng ablation.
4. **Độ ổn định LLM:** ghi nhận tỷ lệ đầu ra không đọc được, lỗi dịch vụ, số lần hỏi lại, thời gian và token; không tính lỗi dịch vụ như kết luận an toàn.
5. **CVE thực:** mở rộng thí điểm theo cặp phiên bản trước/sau bản vá, đánh giá độc lập và báo cáo giới hạn về cỡ mẫu, khả năng mô hình đã biết CVE.
6. **Tích hợp sản phẩm:** kiểm tra cài đặt sạch, chạy CLI, xuất báo cáo, tương thích SARIF và quy trình CI trên môi trường mới.

## 6. Phạm vi tuyên bố trong khóa luận

**Hiện trạng triển khai:** một hệ thống SAST lai có thể chạy, kết hợp phân tích tĩnh, đề cử tuyến Python, triage dựa trên bằng chứng và xuất báo cáo.

**Khoảng trống kỹ thuật:** độ sâu giữa ngôn ngữ chưa cân bằng, phân tích đường đi còn xấp xỉ, một số nhánh chưa được đo chung và kết quả LLM có biến thiên.

**Đóng góp nghiên cứu có bằng chứng:** thiết kế pipeline đề cử tuyến, triage dựa trên bằng chứng và kiểm tra đường đi độc lập. Hiệu quả tích hợp chưa có kết quả giữ kín hợp lệ; không tuyên bố cải thiện định lượng cho đến khi đánh giá độc lập hoàn tất.

**Giá trị trình diễn:** quét dự án Python, xem bằng chứng, phân loại cảnh báo và xuất báo cáo có thể mở bằng công cụ hỗ trợ SARIF.

Không tuyên bố đây là công cụ tự chủ tìm mọi CVE hoặc sản phẩm đã sẵn sàng thay thế SAST thương mại. Các kết luận về CVE thực, khả năng tổng quát hóa và hiệu quả của từng agent cần thêm phép đo.

## 7. Quy trình tái lập phép đo

- Dùng tập phát triển để chẩn đoán và điều chỉnh.
- Chỉ chạy tập thi một lần sau khi khóa mã, lời nhắc, ngưỡng và dữ liệu.
- Chỉ công nhận phép đo cổng đường đi nếu số lỗi gọi dịch vụ bằng không.
- Lưu bộ nhớ đệm, log và kết quả ở thư mục làm việc ngoài kho mã; không lưu khóa truy cập trong kho.
- Chạy toàn bộ kiểm thử của phiên bản v3 trước khi tạo commit.

Lệnh cài đặt, quét và chấm trên máy khác được mô tả trong hướng dẫn vận hành v3 ở thư mục tài liệu này.

## 8. Cập nhật 27/12/2026: ranh giới tin cậy và nhãn API

Chế độ tác tử tự trị có thêm bước vẽ ranh giới tin cậy, chạy ngay sau bước dựng đồ thị. Bước này liệt kê các chỗ dữ liệu từ điểm vào đi tới API bên ngoài; nếu dự án không có route web thì coi là thư viện và lấy API công khai làm điểm vào. Mỗi API chưa có mô hình được LLM gán nhãn một lần rồi lưu lại kèm nguồn gốc. Chỗ rơi vào sink thành ứng viên cho tác tử điều tra. Hỗ trợ Java và Python. Trên CVE-2026-59344 (Spring AI), bước này đưa dòng lỗi gốc của bản 2.0.2 thành ứng viên CWE-470, còn chỗ tương ứng ở bản vá bị loại. Thiết kế, kết quả và giới hạn ở tài liệu 167.
