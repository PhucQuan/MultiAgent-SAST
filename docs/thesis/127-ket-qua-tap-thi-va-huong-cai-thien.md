# 127. Kết quả đo trên tập thi và hướng cải thiện

Ngày đo: 21/11/2026. Dữ liệu: phần tập thi của bộ OWASP Benchmark bản Python, gồm 887 case, trong đó 322 case có lỗ hổng thật.
Tập thi được tách riêng từ đầu và không dùng để chỉnh lời nhắc hay luật, nên số đo trên tập này phản ánh khả năng tổng quát hóa.

## 1. Bảng kết quả

| Cấu hình | Số cảnh báo giữ lại | Đúng | Độ chính xác | Độ phủ | F1 |
|---|---|---|---|---|---|
| Semgrep (công cụ đối chứng), không lọc | 254 | 104 | 0,409 | 0,323 | 0,361 |
| Semgrep + bộ lọc LLM | 153 | 101 | 0,660 | 0,314 | 0,425 |
| Aegis: tuyến đề cử, không lọc | 626 | 314 | 0,502 | 0,975 | 0,662 |
| **Aegis: tuyến đề cử + bộ lọc LLM** | **396** | **313** | **0,790** (0,75–0,83) | **0,972** (0,95–0,99) | **0,872** |

Khoảng trong ngoặc là khoảng tin cậy 95% tính bằng lấy mẫu lại.

Nhận xét chính:

- **Độ phủ đến từ bước đề cử tuyến.** Semgrep chỉ chạm tới khoảng 1/3 số lỗ hổng thật. Bước đề cử tuyến của Aegis chạm tới 314/322 (97,5%). Bộ lọc LLM không thể cứu những lỗ hổng mà bước trước bỏ sót, nên trần độ phủ do bước đề cử quyết định.
- **Độ chính xác đến từ bộ lọc LLM.** Trên cùng bộ tuyến, bộ lọc nâng độ chính xác từ 0,50 lên 0,79 mà chỉ đánh rơi 1 lỗ hổng thật (độ phủ 0,975 → 0,972). Trên Semgrep, bộ lọc cũng nâng độ chính xác từ 0,41 lên 0,66, đánh rơi 3 lỗ hổng thật.
- So với Semgrep có lọc, Aegis cao hơn cả độ chính xác (0,79 so với 0,66) lẫn độ phủ (0,97 so với 0,31).

## 2. Kết quả theo nhóm lỗi (Aegis, tuyến đề cử + bộ lọc)

| Nhóm lỗi | Lỗ hổng thật được giữ | Case an toàn bị báo nhầm |
|---|---|---|
| Duyệt đường dẫn | 48/48 | **33/76** |
| Chèn biểu thức XPath | 35/35 | **19/96** |
| Chèn mã | 14/14 | 6/25 |
| Chèn XML thực thể ngoài | 6/6 | 6/12 |
| Vượt ranh giới tin cậy | 14/14 | 5/16 |
| Chuyển hướng mở | 5/6 | 4/16 |
| Giải tuần tự hóa không an toàn | 12/12 | 3/10 |
| Chèn mã kịch bản (XSS) | 19/19 | 3/40 |
| Chèn lệnh hệ điều hành | 9/9 | 2/5 |
| Chèn truy vấn LDAP | 10/10 | 2/10 |
| Chèn truy vấn SQL | 3/3 | 0/6 |
| Băm yếu, số ngẫu nhiên yếu, cookie thiếu cờ bảo mật | 138/138 | 0/0 |

Tổng cộng có 83 cảnh báo nhầm. Riêng **duyệt đường dẫn và XPath chiếm 52 cảnh báo, tức 63%**. Đây là chỗ đáng cải thiện nhất.
Có 2,2% case mà câu trả lời của mô hình không đọc được. Những case này được xử lý theo hướng giữ lại cảnh báo, nên chúng góp vào số báo nhầm.

## 3. Thử nghiệm và hướng cải thiện

### 3.1 Chẩn đoán và điều chỉnh cổng đường đi

Trên mẫu chẩn đoán gồm 80 tuyến có lỗ hổng thật, 48 tuyến cần xác minh luồng dữ liệu và 32 tuyến là điểm nguy hiểm không đòi hỏi luồng dữ liệu. Trong nhóm thứ nhất, 25 tuyến được xác minh, 23 tuyến bị bác; nguyên nhân thường gặp là không chứng minh được liên kết giữa hai chặng liên tiếp. Trong nhóm thứ hai, 30/32 tuyến bị bác, dù yêu cầu lần theo nguồn đến điểm nguy hiểm không phù hợp với loại điểm nguy hiểm này. Một số câu trả lời của mô hình cũng không đọc được hoặc khai thiếu chặng. Đây là mẫu chẩn đoán, không phải toàn bộ tập phát triển.

Điều chỉnh thử nghiệm bỏ qua kiểm tra đường đi với điểm nguy hiểm không cần luồng dữ liệu. Nếu đường đi còn lại không được xác minh sau lượt hỏi lại, kết luận được hạ thành cần người xem xét nhưng cảnh báo vẫn được giữ. Trên tập phát triển gồm 244 tuyến, trong đó có 130 tuyến thật, máy chủ không gặp lỗi gọi API. Có 52 tuyến được xác minh, 56 tuyến không cần kiểm tra luồng dữ liệu và 47 kết luận được hạ mức nhưng vẫn giữ cảnh báo. Bộ lọc đơn đạt độ chính xác 0,812, độ phủ 1,000 và F1 0,897. Cổng theo cách loại cảnh báo đạt độ chính xác 0,898 nhưng độ phủ chỉ 0,746 và F1 0,815; cách hạ kết luận, giữ cảnh báo đạt cùng kết quả với bộ lọc đơn: độ chính xác 0,812, độ phủ 1,000 và F1 0,897. Vì vậy, cách giữ cảnh báo tránh làm mất lỗ hổng thật trong lượt đo này nhưng chưa cải thiện độ chính xác. Cổng vẫn chưa bật mặc định; các số liệu ở mục 1 không dùng cổng.

### 3.2 Giảm báo nhầm ở duyệt đường dẫn và XPath

Lời nhắc đã được bổ sung cách đánh giá theo luồng thực tế: với đường dẫn, kiểm tra đường dẫn sau chuẩn hóa có còn nằm trong thư mục gốc hay không, và việc chỉ lấy tên tệp có loại được dấu phân cách của hệ điều hành không; với XPath, phân biệt truy vấn có tham số với ghép chuỗi, xét ngữ cảnh dấu nháy và không xem mã hóa HTML/XML là biện pháp thoát XPath. Trên lượt đo phát triển mới, nhóm duyệt đường dẫn còn 8/27 cảnh báo nhầm và nhóm XPath còn 7/33. Tổng 15 trường hợp này không giảm so với lượt đo phát triển trước; do đó chưa có bằng chứng rằng lời nhắc mới đã cải thiện hai nhóm. Cần tiếp tục phân loại từng trường hợp an toàn và mở rộng bằng chứng mã đưa cho mô hình.

### 3.3 Câu trả lời có cấu trúc và lượt hỏi lại

Mô hình được yêu cầu trả lời theo cấu trúc JSON và chỉ được hỏi lại một lần khi định dạng hoặc nhãn không hợp lệ; câu trả lời hợp lệ nhưng chủ động chọn chưa đủ bằng chứng không bị hỏi lại. Tỷ lệ không đọc được trong lượt đo phát triển cuối là 0,4% (1/244), giảm so với 2,5% ở lượt trước. Độ chính xác, độ phủ và F1 lần lượt là 0,812, 1,000 và 0,897. Một lượt đo phát triển trước đó đạt độ chính xác 0,850; do lời nhắc và cách xử lý khác nhau, chưa thể quy sự khác biệt cho riêng định dạng có cấu trúc. Kết quả cho thấy lỗi định dạng giảm, nhưng chưa chứng minh được cải thiện tổng thể về phân loại.

### 3.4 Các lỗ hổng bước đề cử bỏ sót

Rà soát chỉ đọc 8 lỗ hổng thật mà bước đề cử bỏ sót trên tập thi cho thấy chúng cùng liên quan đến kiểu truy vấn XPath đã biên dịch. Quan sát này được ghi nhận để định hướng công việc sau, nhưng chưa dùng để sửa luật hay lời nhắc nhằm giữ nguyên tính độc lập của tập thi. Bộ lọc cũng từng đánh rơi một trường hợp chuyển hướng mở trong số đo tập thi.

### 3.5 Thí điểm với CVE Python đã công bố

Theo quy trình trong tài liệu 126, đã khảo sát ba cặp mã trước và sau bản vá: Langflow, MLflow và Google ADK, tương ứng với CVE-2026-33309, CVE-2026-0596 và CVE-2026-4810. Thông tin ảnh hưởng và phiên bản đã sửa được đối chiếu với [cảnh báo Langflow](https://github.com/advisories/GHSA-g2j9-7rj2-gm6c), [cảnh báo MLflow](https://github.com/advisories/GHSA-rvhj-8chj-8v3c) và [cảnh báo Google ADK](https://github.com/advisories/GHSA-rg7c-g689-fr3x).

Đây là thí điểm trên các lát mã nguồn gắn với điểm vào, điểm nguy hiểm và đường đi đã công bố, không phải phép quét toàn bộ ba kho mã. Phân tích tĩnh tìm được điểm nguy hiểm phù hợp trong một trường hợp nhưng không nối được chắc chắn với điểm vào đã chú giải; hai trường hợp còn lại chưa tạo được tuyến nguồn đến điểm nguy hiểm phù hợp. Với trường hợp MLflow, khi cung cấp thêm đoạn mã của thành phần dựng lệnh, bộ lọc nhận diện đúng bản dễ tổn thương; trên bản đã vá, mô hình chọn cần xem xét thay vì kết luận an toàn. Như vậy, thử nghiệm cho thấy khả năng nhận diện có điều kiện khi bằng chứng liên quan được cung cấp, nhưng chưa chứng minh được khả năng phân biệt bản trước và sau vá một cách tự động. Ba trường hợp không đủ để suy rộng độ chính xác hoặc độ phủ.

### 3.6 Điều kiện máy khi chạy đo

Trong các lần đo trước, tệp bộ nhớ hoán đổi của Windows tăng từ 17,7 GB lên 22,9 GB và làm ổ C: gần đầy; đây có thể là một nguyên nhân khiến một số lượt chạy dừng giữa chừng. Các lượt đo hiện tại ghi dữ liệu lớn và bộ nhớ đệm LLM trên ổ D:.

## 4. Phân tách theo yêu cầu khóa luận

### Hiện trạng

Aegis dựng bản đồ mã Python, đề cử tuyến từ nguồn đến điểm nguy hiểm, dùng LLM đánh giá cảnh báo và có bộ kiểm tra đường đi bằng mã. Trên tập thi OWASP Python, cấu hình đề cử tuyến kết hợp bộ lọc đạt F1 0,872. Cổng đường đi vẫn là thử nghiệm, chưa bật mặc định. Thí điểm CVE mới giới hạn ở ba cặp lát mã nguồn.

### Khoảng trống kỹ thuật

Bộ kiểm tra đường đi còn bác các tuyến thật khi thiếu bằng chứng liên kết giữa chặng; các điểm nguy hiểm không cần luồng dữ liệu không nên chịu cùng điều kiện kiểm tra. Báo nhầm vẫn tập trung ở duyệt đường dẫn và XPath. Tỷ lệ câu trả lời không đọc được chưa về không, và bước đề cử còn bỏ sót một số lỗ hổng. Thí điểm CVE chưa xác minh được toàn bộ luồng từ điểm vào đến điểm nguy hiểm trên các dự án.

### Đóng góp nghiên cứu

Kết quả tập thi cho thấy cách phối hợp đề cử tuyến có độ phủ cao với lọc LLM đạt F1 0,872, cao hơn mức 0,425 của Semgrep kết hợp cùng bộ lọc trên cùng tập. Thí nghiệm trên tập phát triển cũng chỉ ra rằng dùng kiểm tra đường đi để loại cảnh báo làm giảm độ phủ, trong khi hạ mức kết luận và giữ cảnh báo bảo toàn độ phủ ở lượt đo này. Hai kết quả cần được trình bày cùng giới hạn về dữ liệu tổng hợp và độ dao động của mô hình.

### Giá trị trình diễn

Có thể trình bày luồng từ điểm nhận dữ liệu, qua các chặng xử lý, đến thao tác nguy hiểm; sau đó cho thấy bằng chứng nào được LLM dùng và cách bộ kiểm tra độc lập xác minh tuyến. Ví dụ CVE MLflow minh họa cả giới hạn hiện tại: mô hình nhận ra bản dễ tổn thương khi có đủ đoạn mã liên quan, nhưng chưa đủ bằng chứng để xác nhận bản đã vá là an toàn.
