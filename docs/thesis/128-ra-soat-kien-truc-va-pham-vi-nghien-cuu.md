# Rà soát kiến trúc và phạm vi nghiên cứu của Aegis-SAST

Ngày 22/11/2026. Tài liệu này phân biệt luồng sản phẩm hiện có với nguyên mẫu nghiên cứu, xác định phần nào có bằng chứng thực nghiệm và đề xuất phạm vi nên dùng trong khóa luận.

## 1. Kết luận kiến trúc

Aegis-SAST hiện có **hai luồng chạy riêng**, chưa phải một pipeline duy nhất:

1. **Luồng sản phẩm mặc định:** Aegis và Semgrep quét mã, kết quả được chuẩn hóa, gộp trùng và xuất báo cáo. Lượt chấm 1.230 ca theo CWE đạt điểm OWASP 14,91/100, Precision 43,87%, Recall 35,62% và F1 vi mô 39,32%. Luồng này không gọi S1.
2. **Luồng nghiên cứu:** phân tích tĩnh dựng bề mặt mã Python, đề cử tuyến nguồn–điểm nguy hiểm, tạo hồ sơ bằng chứng, rồi dùng S1 phân loại và bộ kiểm tra tĩnh xác minh đường đi. Trên 887 ca tập thi, cấu hình có S1 và hạ kết luận khi đường đi không xác minh được đạt Precision 0,790, Recall 0,972 và F1 0,872. Luồng này không phải cấu hình mặc định của bộ chấm sản phẩm.

Do đó, **không cộng hai điểm 14,91 và F1 0,872**, cũng không gọi điểm nào là điểm của “toàn bộ tính năng”. Đây là hai cấu hình, hai mục tiêu và hai cách báo chỉ số khác nhau. Muốn có điểm cho cấu hình tích hợp thì phải ghép thành một luồng xác định, khóa chính sách gộp, rồi chạy một thí nghiệm riêng.

S1 **có thể chạy trên một dự án Python khác** qua giao diện quét nghiên cứu: bộ dò tạo finding trước, sau đó S1 đọc finding cùng bằng chứng và phân loại. Vì vậy S1 là thành phần dùng được trên dự án, nhưng không phải bộ phát hiện độc lập; lỗ hổng mà bước dò không tạo thành finding sẽ không được S1 đánh giá. Luồng sản phẩm mặc định hiện vẫn chưa nối sang chiến lược này, và kết quả OWASP không bảo đảm đạt được trên dự án thực.

## 2. Kiến trúc nghiên cứu nên trình bày

Luồng chính của khóa luận nên thu hẹp vào các bước đã chạy và đo được:

**Kho mã Python → phân tích AST và đồ thị lời gọi → lập danh mục nguồn/điểm nguy hiểm → sinh và xếp hạng tuyến → đóng gói mã cùng bằng chứng → S1 phân loại → kiểm tra đường đi độc lập → giữ, loại hoặc hạ kết luận → chấm theo CWE.**

| Tầng | Vai trò trong phương pháp | Mức độ hiện thực và bằng chứng |
|---|---|---|
| Mô hình mã tĩnh | Dùng AST và đồ thị lời gọi để tìm điểm vào, nguồn dữ liệu, lời gọi hàm và điểm nguy hiểm | Có nguyên mẫu cho Python; phạm vi giải lời gọi và taint còn xấp xỉ |
| Đề cử tuyến | Tạo các tuyến nguồn đến điểm nguy hiểm trong giới hạn độ sâu, xếp hạng để giảm số ứng viên | Đã chạy trên tập OWASP; độ phủ tuyến 314/322 lỗi thật, còn bỏ sót 8 |
| Đóng gói bằng chứng | Cung cấp đoạn mã, vị trí và ngữ cảnh cần cho mô hình | Đã dùng trong phép đo; sổ tay tri thức được bật nên cần ablation riêng trước khi quy công cho nó |
| Phân loại S1 | Một lượt LLM phân loại có lỗi thật, báo nhầm hoặc chưa đủ bằng chứng; hỏi lại một lần khi định dạng không hợp lệ | Đã đo; đầu ra không đọc được chưa bằng không |
| Kiểm tra đường đi | Kiểm tra các tệp và dòng mô hình nêu bằng mã; nếu chưa xác minh được thì hạ kết luận và giữ cảnh báo | Đã đo; chế độ loại thẳng từng làm giảm độ phủ, nên không dùng làm chính sách mặc định |
| Đánh giá | Đối chiếu theo CWE chuẩn, tính Precision, Recall, F1 và điểm Youden của OWASP | Có thước đo, nhưng các kết quả giữa hai luồng phải được giữ riêng |

Nguyên mẫu này nên được mô tả là **phân tích tĩnh đề cử tuyến kết hợp LLM triage có kiểm chứng**, không phải agent tự chủ tự chọn file và công cụ để điều tra. Vòng lặp agent tự chủ trong bản thiết kế ban đầu chưa được hiện thực đầy đủ.

## 3. Những phần nên tách khỏi đóng góp chính

Các thành phần dưới đây có thể tiếp tục tồn tại trong sản phẩm, nhưng không nên đưa vào sơ đồ phương pháp chính hoặc gộp vào số liệu S1 khi chưa có thí nghiệm riêng:

| Thành phần | Cách xử lý trong khóa luận | Lý do |
|---|---|---|
| Aegis + Semgrep và hợp nhất báo cáo | Giữ làm cấu hình sản phẩm mặc định và đường cơ sở riêng | Luồng này chưa gọi S1; kết quả 14,91/100 không phải kết quả của phương pháp S1 |
| Phân loại đa tác tử | Để ngoài phương pháp chính; chỉ trình bày như hướng mở rộng | Các lượt thử trước gặp lỗi API và chưa có số đo ổn định |
| Khám phá theo entropy | Để ngoài thí nghiệm chính | Chưa được bật trong lượt đo OWASP có thể báo cáo |
| Agent truy vấn công cụ, sinh luật và dò theo CodeQL | Xem là nhánh thử nghiệm riêng | Không tham gia cấu hình đạt F1 0,872 |
| Kiểm chứng động bằng Shannon | Chỉ trình bày như tích hợp tùy chọn | Chưa có số đo chung trên cùng tập và cùng quy tắc chấm |
| Plugin đa ngôn ngữ, API, dashboard và CI | Đưa vào phần triển khai sản phẩm hoặc demo | Là giá trị kỹ thuật, nhưng không phải biến nghiên cứu đã được đánh giá ở kết quả Python này |

Không cần xóa các thành phần trên khỏi mã nguồn chỉ để làm sơ đồ gọn. Việc cần bỏ là **đưa chúng vào claim hoặc điểm số chính khi chưa có bằng chứng**, không phải xóa tùy tiện các năng lực sản phẩm.

## 4. Các điểm cần khóa để kiến trúc nghiên cứu chặt chẽ

### 4.1. Định nghĩa rõ S1 và cấu hình đạt F1 0,872

S1 là một lượt LLM xử lý một finding đã có bằng chứng. F1 0,872 thuộc cấu hình đề cử tuyến + S1 + kiểm tra đường đi với chính sách giữ cảnh báo khi chưa xác minh được; đây không phải chỉ số của S1 đơn lẻ, cũng không phải điểm của sản phẩm mặc định. Bảng kết quả phải ghi đủ tên cấu hình, số ca, cách xử lý trường hợp chưa đủ bằng chứng và tình trạng lỗi API.

### 4.2. Định lượng đóng góp của tri thức bổ sung

Phép đo hiện tại dùng sổ tay tri thức trong gói bằng chứng. Cần so sánh cùng các tuyến và cùng mô hình với tri thức bật/tắt. Nếu chưa có phép so sánh đó, kết luận chỉ được quy cho toàn bộ cấu hình, không được khẳng định sổ tay làm tăng F1.

### 4.3. Giữ chính sách kiểm chứng bảo toàn độ phủ

Không dùng kết quả “đường đi không hợp lệ thì xóa cảnh báo” làm cấu hình đề xuất: số đo phát triển trước cho thấy độ phủ giảm mạnh. Dùng kết quả kiểm tra để tăng độ tin cậy hoặc hạ kết luận; chỉ loại cảnh báo khi có bằng chứng an toàn được kiểm tra độc lập. Báo riêng số tuyến xác minh được, số tuyến hạ kết luận và số lỗi gọi mô hình.

### 4.4. Định vị thí điểm CVE đúng mức

Ba CVE đã xem xét chỉ là thí điểm quy trình trên lát mã nguồn nhỏ. Chúng chưa chứng minh agent tự tìm CVE mới, chưa đo độ chính xác/độ phủ trên nhiều dự án, và chưa loại trừ khả năng mô hình nhớ thông tin công bố. Muốn giữ claim “agent lần theo mã tìm CVE”, cần tập CVE mù theo dự án và cặp trước/sau bản vá, tiêu chí định vị khóa trước, cùng người đánh giá độc lập.

## 5. Phạm vi đóng góp có thể bảo vệ

Với bằng chứng hiện có, đóng góp hợp lý là: **một phương pháp dùng mô hình mã tĩnh để đề cử tuyến nguồn–điểm nguy hiểm, dùng LLM phân loại trên bằng chứng mã, và dùng bộ kiểm tra độc lập để đánh giá hồ sơ đường đi; đồng thời đo độ chính xác, độ phủ và F1 trên OWASP Benchmark Python.**

Không nên tuyên bố rằng hệ thống đã tìm được mọi loại lỗ hổng, đã tự chủ điều tra CVE, hoặc mọi tầng AI đều cải thiện kết quả. Các tuyên bố đó cần thí nghiệm riêng và dữ liệu ngoài benchmark tổng hợp.
