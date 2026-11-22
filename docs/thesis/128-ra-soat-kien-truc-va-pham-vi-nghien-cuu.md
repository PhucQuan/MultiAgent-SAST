# Rà soát kiến trúc và phạm vi nghiên cứu của Aegis-SAST

Ngày 22/11/2026. Tài liệu này phân biệt luồng sản phẩm hiện có với nguyên mẫu nghiên cứu, xác định phần nào có bằng chứng thực nghiệm và đề xuất phạm vi nên dùng trong khóa luận.

## 1. Kết luận kiến trúc

Aegis-SAST có đường quét sản phẩm mặc định và một pipeline nghiên cứu tích hợp. Hai cấu hình dùng chung dữ liệu cảnh báo nhưng được báo cáo riêng vì mục tiêu và quy tắc đánh giá khác nhau:

1. **Luồng sản phẩm mặc định:** Aegis và Semgrep quét mã, kết quả được chuẩn hóa, gộp trùng và xuất báo cáo. Lượt chấm 1.230 ca theo CWE đạt điểm OWASP 14,91/100, Precision 43,87%, Recall 35,62% và F1 vi mô 39,32%. Luồng này không gọi S1.
2. **Pipeline nghiên cứu tích hợp:** hợp nhất cảnh báo từ bộ dò hiện có với tuyến nguồn–điểm nguy hiểm do phân tích tĩnh đề cử; S1 xử lý trước, hội đồng nhiều vai chỉ nhận ca chưa chắc, sau đó bộ kiểm tra tĩnh xác minh hồ sơ đường đi. Tuyến chưa đủ bằng chứng được giữ ở mức cần xem xét. Cấu hình này đã được chạy trên tập phát triển; kết quả chỉ là phép đo phát triển, chưa có điểm OWASP trên tập thi.
3. **Kết quả nghiên cứu đã khóa trước đó:** cấu hình đề cử tuyến + S1 + chính sách hạ kết luận đạt Precision 0,790, Recall 0,972 và F1 0,872 trên 887 ca thi. Kết quả này không bao gồm hội đồng nhiều vai và không phải điểm của pipeline tích hợp mới.

Do đó, **không cộng các điểm 14,91 và F1 0,872**, cũng không gọi điểm nào là điểm của “toàn bộ tính năng”. Điểm 14,91 thuộc bộ dò sản phẩm; F1 0,872 thuộc làn đề cử tuyến + S1 đã khóa. Pipeline có thêm hội đồng là cấu hình mới, cần đo riêng trên tập phát triển và chỉ chạy tập thi sau khi khóa cấu hình.

S1 **có thể chạy trên một dự án Python khác** qua giao diện quét nghiên cứu: bộ dò tạo finding trước, sau đó S1 đọc finding cùng bằng chứng và phân loại. Vì vậy S1 là thành phần dùng được trên dự án, nhưng không phải bộ phát hiện độc lập; lỗ hổng mà bước dò không tạo thành finding sẽ không được S1 đánh giá. Luồng sản phẩm mặc định hiện vẫn chưa nối sang chiến lược này, và kết quả OWASP không bảo đảm đạt được trên dự án thực.

## 2. Kiến trúc nghiên cứu tích hợp

Sơ đồ thể hiện pipeline từ mã nguồn đến báo cáo và phép đánh giá. AST cùng đồ thị lời gọi tạo tuyến ứng viên; S1 thực hiện lượt triage đầu; hội đồng nhiều vai chỉ nhận ca chưa chắc; bộ kiểm tra độc lập xác minh hồ sơ trước khi chốt mức cảnh báo. Các nhánh mở rộng được vẽ riêng vì chưa tham gia scorecard S1/S5.

![Sơ đồ kiến trúc tích hợp Aegis-SAST](assets/128-so-do-kien-truc-aegis.svg)

*Hình 1. Kiến trúc tích hợp của pipeline nghiên cứu và các thành phần mở rộng tùy chọn.*

Ở bước đề cử, tìm kiếm duyệt đồ thị theo chiều sâu, giới hạn tối đa bốn cạnh lời gọi và giữ tối đa ba tuyến cho mỗi điểm nguy hiểm. Điểm xếp hạng tăng khi dữ liệu có thể nhiễm và khi tuyến bắt đầu từ route/view; tăng ít hơn với điểm vào khác; giảm 0,5 cho mỗi cạnh lời gọi và giảm 1 nếu điểm nguy hiểm chỉ được khớp yếu. Lan truyền dữ liệu lặp đến điểm cố định qua phép gán, tham số lời gọi và một số thao tác trên container. Phân tích này chưa theo dõi thứ tự câu lệnh nên có thể đánh dấu nhiễm dư; điểm chỉ dùng xếp hạng, không quyết định kết luận.

S1 trả một nhãn có cấu trúc và độ tin cậy. Cascade chuyển sang hội đồng khi nhãn là chưa đủ bằng chứng hoặc độ tin cậy thấp hơn ngưỡng θ. Hội đồng gồm Prosecutor, Defense, hai lượt phản biện và Judge; các vai hiện dùng cùng một mô hình nền nên không phải bỏ phiếu giữa các mô hình độc lập. Bộ kiểm chứng cuối xác nhận vị trí, nguồn, sink/CWE và liên kết lời gọi hoặc luồng dữ liệu giữa các chặng; nó không chứng minh sanitizer có hiệu lực bảo mật.

Các thành phần tùy chọn như sinh luật theo CWE, truy vấn phân tích tĩnh chuyên biệt và kiểm chứng động có thể bổ sung trước bước chuẩn hóa báo cáo. Chúng không được gộp vào kết quả dưới đây vì chưa tham gia phép đo tích hợp.

| Tầng | Vai trò trong phương pháp | Mức độ hiện thực và bằng chứng |
|---|---|---|
| Mô hình mã tĩnh | Dùng AST và đồ thị lời gọi để tìm điểm vào, nguồn dữ liệu, lời gọi hàm và điểm nguy hiểm | Có nguyên mẫu cho Python; phạm vi giải lời gọi và taint còn xấp xỉ |
| Đề cử tuyến | Tạo các tuyến nguồn đến điểm nguy hiểm trong giới hạn độ sâu, xếp hạng để giảm số ứng viên | Đã chạy trên tập OWASP; độ phủ tuyến 314/322 lỗi thật, còn bỏ sót 8 |
| Đóng gói bằng chứng | Cung cấp đoạn mã, vị trí và ngữ cảnh cần cho mô hình | Đã dùng trong phép đo; sổ tay tri thức được bật nên cần ablation riêng trước khi quy công cho nó |
| S1 sàng lọc | Một lượt LLM phân loại có lỗi thật, báo nhầm hoặc chưa đủ bằng chứng; đầu ra sai khuôn dạng được hỏi lại một lần | Đã đo riêng; tỷ lệ không đọc được còn khác nhau theo tập |
| Hội đồng nhiều vai có chọn lọc | S1 xử lý trước; chỉ ca dưới ngưỡng tin cậy mới chuyển qua các vai lập luận, phản biện và thẩm định | Đã chạy dev; chỉ 14/244 ca leo thang ở ngưỡng 0,8; cần xem ablation và chi phí |
| Kiểm tra đường đi | Đối chiếu vị trí, nguồn, điểm nguy hiểm và liên kết giữa các chặng bằng phân tích tĩnh; khi thiếu bằng chứng thì hạ kết luận và giữ cảnh báo | Đã đo cùng S1 và hội đồng; cả hai lượt hợp lệ đều có 0 lỗi gọi mô hình ở cổng |
| Đánh giá | Đối chiếu theo CWE chuẩn, tính Precision, Recall, F1 và điểm Youden của OWASP | Có thước đo, nhưng các kết quả giữa hai luồng phải được giữ riêng |

Pipeline nghiên cứu nên được mô tả là **phân tích tĩnh đề cử tuyến, triage nhiều vai có chọn lọc và kiểm chứng bằng mã**. Nó chưa phải agent tự chủ tự chọn tệp và công cụ để điều tra. Các vai trò hội đồng hiện gọi chung một mô hình nền, vì vậy chưa có tính độc lập giữa các mô hình.

### Cơ sở tham khảo cho thiết kế nhiều tác tử

Pipeline áp dụng ba nguyên tắc: điều phối theo giai đoạn và vai trò chuyên môn như [QASecClaw](https://arxiv.org/abs/2605.01885); để phân tích tĩnh dựng cấu trúc trước, mô hình xử lý phần chưa chắc như [SemTaint](https://arxiv.org/abs/2601.10865); và chỉ leo thang các ca khó như [VulnAgent-R2](https://arxiv.org/abs/2603.13384). Các công trình này dùng tác vụ và tập dữ liệu khác, nên chỉ làm căn cứ thiết kế, không dùng để đối chiếu điểm. Kết quả dev ban đầu cho thấy cần cân nhắc lợi ích rất nhỏ so với chi phí tăng.

### Kết quả tích hợp trên tập phát triển

Ngày 22/11/2026, chạy trên 343 ca dev, trong đó có 130 ca thật; phân tích tĩnh đề cử 244 ca. Lượt hợp lệ có 0/244 lỗi gọi mô hình ở cổng. Kết quả S1 thay đổi nhẹ giữa hai lần chạy cùng cấu hình, phù hợp với tính không hoàn toàn tất định của máy chủ mô hình; vì vậy, bảng dưới chỉ là một lần chạy hợp lệ, không phải ước lượng chắc chắn.

| Cấu hình trên cùng 244 tuyến | TP | Cảnh báo giữ | Precision | Recall trên 130 ca thật | F1 | Token trung bình mỗi ca |
|---|---:|---:|---:|---:|---:|---:|
| S1 và hạ kết luận khi không xác minh được đường đi | 130 | 159 | 0,818 | 1,000 | 0,900 | 2.301 |
| S1 → hội đồng cho ca chưa chắc → kiểm tra đường đi | 129 | 156 | 0,827 | 0,992 | 0,902 | 4.724 |

Hội đồng được gọi cho 14/244 ca; toàn nhánh tích hợp ghi nhận 453 lượt gọi mô hình. F1 tăng 0,002, nhưng khoảng tin cậy 95% của hai cấu hình chồng lấn rộng; Recall giảm một ca thật, còn số token trung bình tăng khoảng 105%. Chưa có bằng chứng cho thấy hội đồng cải thiện có ý nghĩa so với S1. Vì vậy, nên giữ nó như nhánh thử nghiệm tùy chọn, không bật mặc định và không dùng kết quả F1 0,902 làm thành tích chính. Lượt chạy đầu có 11 lỗi kết nối; không dùng lượt đó để báo điểm. Lượt báo cáo ở bảng đã chạy lại với mức đồng thời thấp hơn và không có lỗi.

## 3. Những phần nên tách khỏi đóng góp chính

Các thành phần dưới đây có thể tiếp tục tồn tại trong sản phẩm, nhưng không nên đưa vào sơ đồ phương pháp chính hoặc gộp vào số liệu S1 khi chưa có thí nghiệm riêng:

| Thành phần | Cách xử lý trong khóa luận | Lý do |
|---|---|---|
| Aegis + Semgrep và hợp nhất báo cáo | Giữ làm cấu hình sản phẩm mặc định và đường cơ sở riêng | Luồng này chưa gọi S1; kết quả 14,91/100 không phải kết quả của phương pháp S1 |
| Hội đồng nhiều vai | Giữ trong cấu hình nghiên cứu dưới dạng nhánh leo thang tùy chọn; chưa gộp vào kết quả chính | Dev chưa cho thấy cải thiện rõ, trong khi chi phí tăng; các vai hiện dùng chung mô hình nền |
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
