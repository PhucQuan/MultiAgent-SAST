# Tổng quan hiện trạng Aegis-SAST

## 1. Kết luận điều hành

Aegis-SAST đã có thể cài đặt, quét mã Python, lọc cảnh báo bằng mô hình ngôn ngữ, kiểm tra một phần hồ sơ đường đi bằng phân tích tĩnh, xuất báo cáo và chấm trên OWASP Benchmark Python. Hệ thống cũng có các nhánh sản phẩm rộng hơn như plugin đa ngôn ngữ, giao diện xem báo cáo và bộ điều phối nhiều công cụ.

Tuy vậy, chưa nên gọi toàn bộ dự án là hoàn thiện ở mức sản phẩm bảo mật dùng trong vận hành. Độ sâu phân tích giữa các ngôn ngữ chưa đồng đều; một số mô-đun mở rộng chưa được đo trong cùng giao thức; pipeline nghiên cứu mới chỉ có phép đo giữ lại cho một cấu hình; đánh giá CVE thực còn ở quy mô thí điểm. Vì vậy, có thể trình bày đây là một nguyên mẫu nghiên cứu có thể chạy và tái lập phép đo, đồng thời nêu rõ giới hạn.

## 2. Luồng xử lý đang có

```mermaid
flowchart LR
    A[Kho mã nguồn] --> B[Phát hiện tĩnh: quy tắc và phân tích cú pháp]
    B --> C[Chuẩn hóa cảnh báo và bằng chứng]
    C --> D[Triage bằng mô hình ngôn ngữ]
    A --> E[Phân tích AST và đồ thị lời gọi]
    E --> F[Đề cử tuyến nguồn đến điểm nguy hiểm]
    F --> D
    D --> G[Đối chiếu vị trí và liên kết đường đi]
    G --> H[Báo cáo JSON, Markdown, SARIF]
    H --> I[Chấm điểm và rà soát thủ công]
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

## 4. Kết quả benchmark được phép trích dẫn

### 4.1. OWASP Benchmark Python, tập thi 887 ca

Đây là kết quả giữ lại của cấu hình đề cử tuyến, triage LLM và chính sách hạ kết luận khi kiểm tra đường đi chưa đủ bằng chứng. Tập thi có 322 ca thật và được dùng một lần sau khi khóa cấu hình.

| Hệ thống hoặc cấu hình | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Semgrep, không triage | 104 | 150 | 218 | 0,409 | 0,323 | 0,361 |
| Semgrep rồi triage LLM | 101 | 52 | 221 | 0,660 | 0,314 | 0,425 |
| Aegis đề cử tuyến, không triage | 314 | 312 | 8 | 0,502 | 0,975 | 0,662 |
| **Aegis đề cử tuyến + S1; giữ theo luật điểm nguy hiểm không cần luồng dữ liệu** | **313** | **78** | **9** | **0,801** | **0,972** | **0,878** |

Kết quả trên là của làn nghiên cứu đề cử tuyến + S1 với quy tắc giữ các điểm nguy hiểm không cần luồng dữ liệu, không phải toàn bộ tính năng sản phẩm. Lượt tập thi mới có 8/626 lỗi gọi API ở cổng đường đi; F1 0,878 không dùng cổng. S1 trên mọi tuyến, không có quy tắc này, đạt F1 0,876.

### 4.2. Scorecard OWASP của luồng sản phẩm mặc định

Một phép đo riêng trên 1.230 ca theo scorecard OWASP cho luồng Aegis cộng Semgrep sau hợp nhất đạt **14,91/100**; Precision vi mô 43,87%, Recall 35,62%, F1 vi mô 39,32%. Điểm OWASP dùng trung bình theo nhóm CWE của TPR trừ FPR đã chuẩn hóa, nên không đồng nhất với F1.

Hai kết quả trên khác tập, cấu hình và mục tiêu đánh giá. Không cộng hoặc trộn điểm 14,91/100 với F1 0,876 để tạo một điểm “toàn hệ thống”.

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

**Đóng góp nghiên cứu có bằng chứng:** đánh giá cấu hình đề cử tuyến và triage trên OWASP Benchmark Python, có đối chứng, phân chia tập và đo Precision, Recall, F1; khảo sát việc dùng kiểm tra tĩnh để bảo toàn cảnh báo khi đường đi chưa rõ.

**Giá trị trình diễn:** quét dự án Python, xem bằng chứng, phân loại cảnh báo và xuất báo cáo có thể mở bằng công cụ hỗ trợ SARIF.

Không tuyên bố đây là công cụ tự chủ tìm mọi CVE hoặc sản phẩm đã sẵn sàng thay thế SAST thương mại. Các kết luận về CVE thực, khả năng tổng quát hóa và hiệu quả của từng agent cần thêm phép đo.

## 7. Quy trình tái lập phép đo

- Dùng tập phát triển để chẩn đoán và điều chỉnh.
- Chỉ chạy tập thi một lần sau khi khóa mã, lời nhắc, ngưỡng và dữ liệu.
- Chỉ công nhận phép đo cổng đường đi nếu số lỗi gọi dịch vụ bằng không.
- Lưu bộ nhớ đệm, log và kết quả ở thư mục làm việc ngoài kho mã; không lưu khóa truy cập trong kho.
- Chạy toàn bộ kiểm thử của phiên bản v3 trước khi tạo commit.

Lệnh cài đặt, quét và chấm trên máy khác được mô tả trong hướng dẫn vận hành v3 ở thư mục tài liệu này.
