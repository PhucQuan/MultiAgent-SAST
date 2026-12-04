# BÁO CÁO TUẦN 7: NGHIÊN CỨU

Đề tài Aegis-SAST     Công việc từ 17/11/2026 đến 23/11/2026  
Nhóm: [Họ tên 1], [Họ tên 2], [Họ tên 3]     GVHD: [điền]  

## 1. Mục tiêu của tuần

Nhóm em xác định mục tiêu của đề tài là giữ được gần hết lỗ hổng thật nhưng giảm số cảnh báo sai mà công cụ quét mã báo ra. Tuần 7 nhóm em đặt ra ba việc: (1) thêm một bước tìm cảnh báo bằng cách theo dõi dữ liệu trong mã, để không chỉ dựa vào luật có sẵn của Semgrep; (2) so sánh các cách lọc cảnh báo bằng mô hình để chọn cách dùng; (3) làm cho cách chấm điểm công bằng, tức là không để đáp án lọt vào quá trình chọn dữ liệu đầu vào cho mô hình.


## 2. Hệ thống trong tuần này gồm những gì

Hình 1 là sơ đồ các thành phần. Một lượt quét đi từ trên xuống: người dùng gửi thư mục mã nguồn, máy chủ gọi Pipeline, Pipeline lần lượt chạy Semgrep, bước đề cử tuyến dữ liệu, bước gói bằng chứng, bước lọc bằng mô hình, rồi chính sách quyết định và xuất báo cáo. Trong tuần 7 nhóm em làm chủ yếu ba khối: đề cử tuyến dữ liệu, lọc bằng LLM và chính sách quyết định.

*Hình 1. Các thành phần của Aegis-SAST và thứ tự một lượt quét*

## 3. Việc 1: bước theo dõi dữ liệu (đề cử tuyến)

Semgrep tìm cảnh báo bằng cách khớp mẫu, nên nó bỏ sót những lỗi mà dữ liệu đi vòng qua nhiều dòng hoặc nhiều hàm. Trên tập dev của OWASP Python, Semgrep bỏ sót 80 trong 130 ca có lỗi thật. Để tìm thêm, nhóm em viết bước theo dõi dữ liệu, chạy hoàn toàn bằng phân tích cấu trúc mã (cây cú pháp AST), không gọi mô hình ngôn ngữ. Bước này gồm hai phần.

Phần thứ nhất dựng bản đồ ứng dụng. Chương trình đọc mọi tệp Python, tìm tất cả các hàm và đồ thị lời gọi giữa chúng (hàm nào gọi hàm nào, kể cả khác tệp). Nó cũng tìm hai loại điểm đặc biệt. Điểm vào là chỗ dữ liệu người dùng đi vào chương trình, ví dụ hàm xử lý đường dẫn web của Flask, hay chỗ đọc request.form, request.args, request.cookies. Điểm nguy hiểm là chỗ gọi hàm mà nếu dữ liệu xấu tới đó thì thành lỗ hổng, ví dụ mở tệp, chạy lệnh hệ thống, thực thi câu SQL, nạp YAML. Danh mục điểm nguy hiểm viết theo API của các thư viện phổ biến và gắn với từng loại lỗi (CWE). Lời gọi hàm nào không xác định chắc chắn được thì chương trình đánh dấu là mơ hồ chứ không đoán.

Phần thứ hai chọn tuyến cần xem. Từ mỗi điểm nguy hiểm, chương trình đi ngược theo đồ thị lời gọi tới điểm vào, tối đa 4 bước gọi, mỗi điểm nguy hiểm giữ tối đa 3 tuyến. Dọc đường, một biến được coi là có thể nhiễm nếu nó được gán từ một biểu thức chứa nguồn dữ liệu người dùng hoặc từ một biến đã nhiễm. Nhóm em cố ý làm thô: không xét thứ tự câu lệnh, nên chương trình thà thừa còn hơn thiếu. Lý do là bước này chỉ để đề cử ứng viên, quyết định đúng sai là việc của bước lọc phía sau. Mỗi tuyến được chấm điểm để xếp hạng:

```
điểm = 3,0 nếu có thể nhiễm (2,0 nếu là lỗi dùng API không cần luồng dữ liệu, 0 nếu không)
     + 1,0 nếu điểm vào là hàm xử lý đường dẫn web (0,5 nếu là hàm khác)
     - 0,5 cho mỗi bước gọi hàm
     - 1,0 nếu là kiểu dùng API yếu
```
Ví dụ thật từ ca BenchmarkTest00004 của OWASP. Mã đọc giá trị từ cookie, gán vào biến bar qua một biểu thức điều kiện, rồi mở tệp theo đường dẫn chứa bar:

```
param = urllib.parse.unquote_plus(request.cookies.get("BenchmarkTest00004", "..."))
num = 106
bar = "This_should_always_happen" if 7 * 18 + num > 200 else param
fileTarget = codecs.open(f'{helpers.utils.TESTFILES_DIR}/{bar}', 'r', 'utf-8')
```
Bước đề cử tuyến thấy dữ liệu từ request.cookies (nguồn) có thể chảy vào bar rồi vào codecs.open (điểm nguy hiểm, loại lỗi CWE-22 duyệt đường dẫn) nên đưa ra làm ứng viên. Nó chưa biết biểu thức điều kiện thực ra luôn chọn hằng số, việc đó để bước lọc làm.

Kết quả của việc 1 trên tập dev (343 ca, trong đó 130 ca có lỗi thật):


| Cấu hình | Báo đúng | Báo nhầm | Bỏ sót |
|---|---|---|---|
| Chỉ Semgrep | 50 | 51 | 80 |
| Semgrep cộng bước theo dõi dữ liệu | 130 | 117 | 0 |

Bỏ sót giảm từ 80 xuống 0, nghĩa là mọi ca có lỗi thật đều có ít nhất một ứng viên đúng loại. Đổi lại số báo nhầm tăng từ 51 lên 117, vì bước này thà thừa còn hơn thiếu. Đó là lý do cần bước lọc.


## 4. Việc 2: lọc cảnh báo bằng mô hình ngôn ngữ

Với mỗi cảnh báo ứng viên (từ Semgrep hoặc từ bước theo dõi dữ liệu), nhóm em đóng gói một gói bằng chứng rồi đưa cho mô hình. Gói bằng chứng gồm: đoạn mã quanh dòng cảnh báo, các hàm làm sạch dữ liệu tìm thấy trong đoạn đó (tìm bằng các từ khóa như escape, quote, realpath, secure_filename, startswith), nơi gọi hàm, và tri thức ngắn về loại lỗi đó. Mỗi mục trong gói có một mã vị trí kiểm chứng được, ví dụ BenchmarkTest00004.py:41-43.

Mô hình phải trả lời bằng JSON có ba lựa chọn: true_positive (đúng là lỗi), false_positive (cảnh báo sai) hoặc abstain (chưa đủ bằng chứng), kèm lý do và danh sách vị trí đã trích dẫn. Nhóm em đặt một chính sách bằng mã chương trình chứ không chỉ dặn trong lời nhắc:

- Nếu mô hình kết luận cảnh báo sai mà vị trí trích dẫn không nằm trong gói bằng chứng, chương trình hạ kết luận xuống abstain và giữ cảnh báo.
- Nếu mô hình trả lời lỗi hoặc trả lời cụt, cảnh báo cũng được giữ. Nhóm em gọi cách này là fail-open: chịu dư cảnh báo còn hơn bỏ sót.
- Ở chế độ sản phẩm, cảnh báo mức High và Critical không bao giờ bị loại.
Ví dụ thật 1, cảnh báo bị loại đúng. Với ca BenchmarkTest00004 ở trên, Semgrep báo CWE-22 ở dòng 49. Mô hình trả lời false_positive với độ tin cậy 0,98 và trích dẫn dòng 41 đến 43 và dòng 49. Lý do mô hình đưa ra: biến bar được gán bằng biểu thức điều kiện 7 * 18 + num > 200 với num = 106, tức 126 + 106 = 232, luôn lớn hơn 200, nên nhánh được chọn là hằng số, giá trị từ cookie không chảy tới codecs.open nên không có path traversal. Chương trình kiểm tra hai vị trí trích dẫn nằm trong gói bằng chứng, nên chấp nhận kết luận.

Ví dụ thật 2, cảnh báo được giữ đúng. Ở ca BenchmarkTest00172, giá trị từ request.form đi qua một phép cắt chuỗi string[4:-17]. Mô hình tính ra tiền tố dài 4 ký tự, hậu tố dài 17 ký tự, nên phép cắt giữ nguyên toàn bộ nội dung người dùng nhập, không loại được ký tự ../, và kết luận true_positive.

Kết quả trên toàn bộ tập dev ở lượt chạy cuối (đã bật cả kỹ năng theo dự án của tuần 8): có 1.602 cảnh báo ứng viên. Mô hình loại 1.183 cái (74%), giữ lại 419 cái, trong đó 303 cái kết luận là lỗi thật và 116 cái chưa đủ bằng chứng nên giữ lại.


| Cấu hình trên tập dev | Báo đúng | Báo nhầm | Bỏ sót | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Chỉ Semgrep | 50 | 51 | 80 | 0,495 | 0,385 | 0,433 |
| Semgrep cộng lọc bằng mô hình | 50 | 10 | 80 | 0,833 | 0,385 | 0,526 |
| Semgrep cộng theo dõi dữ liệu, chưa lọc | 130 | 117 | 0 | 0,526 | 1,000 | 0,690 |
| Cả ba bước | 130 | 26 | 0 | 0,833 | 1,000 | 0,909 |

Đọc bảng này: chỉ thêm lọc vào Semgrep thì F1 chỉ lên 0,526 vì Semgrep đã bỏ sót sẵn 80 ca, mô hình lọc không cứu được ca không có cảnh báo. Chỉ thêm theo dõi dữ liệu thì tìm được hết nhưng báo nhầm nhiều. Phải có cả hai thì mới được 0,909, tức báo nhầm giảm từ 117 xuống 26 mà không mất ca có lỗi nào. Điều này cho thấy hai bước bổ sung cho nhau chứ không thay thế nhau. Bảng này là lượt đo ghi nhận ngày 24/11; sau đó nhóm em thêm tùy chọn giữ một tuyến cho mỗi loại lỗi và kỹ năng theo dự án, nên F1 dev của lượt chạy cuối là 0,932 (báo cáo tuần 8).


## 5. Việc 3: hai cách làm nhóm em thử nhưng chưa dùng

Tranh luận nhiều tác tử. Với ca mô hình chưa chắc, nhóm em chuyển cho ba vai: bên buộc tội nêu lý do đây là lỗi, bên bào chữa nêu lý do ngược lại, thẩm phán đọc cả hai rồi kết luận. Nhóm em viết xong mã và test, cho chạy được. Nhưng đến hết tuần chưa chứng minh được cách này tốt hơn việc hỏi mô hình một lượt, trong khi gọi mô hình nhiều lần hơn. Vì vậy hiện để ở chế độ tùy chọn, không dùng trong cấu hình chuẩn.

Cổng kiểm tra đường đi. Nhóm em yêu cầu mô hình nêu rõ đường đi của dữ liệu thành một chuỗi (tệp, dòng), rồi chương trình kiểm tra: mỗi bước có thật trong mã không, dữ liệu có chảy giữa các dòng đó không, và nếu mô hình bảo an toàn thì có hàm làm sạch thật không. Kết luận nào không qua kiểm tra thì bị bác. Khi dùng cổng này như một bộ lọc cứng, tỷ lệ tìm được ca có lỗi (recall) rơi xuống còn 0,346, vì mô hình hay nêu đường đi sai hoặc thiếu nên cổng bác cả những ca đúng. Nhóm em bỏ nó khỏi cấu hình chuẩn, chỉ giữ mã.


## 6. Lỗi rò rỉ đáp án trong bộ chấm

Đây là vấn đề quan trọng nhất của tuần. Khi chạy bộ chấm, mỗi ca của OWASP có thể có nhiều tuyến ứng viên. Bộ chấm cũ chọn một tuyến để đưa cho mô hình, và cách chọn có dùng loại lỗi chuẩn (CWE đáp án) của ca đó để ưu tiên tuyến đúng loại. Như vậy bộ chấm đã dùng đáp án để chọn dữ liệu đầu vào, nên điểm F1 0,872 mà nhóm em báo trước đó cao hơn thực tế. Nhóm em nhận ra khi thấy điểm cao hơn mức hợp lý, đọc lại mã chọn tuyến và tìm ra chỗ dùng đáp án.

Cách sửa: bộ chấm giờ giữ tuyến điểm cao nhất cho từng loại lỗi trong mỗi ca (tùy chọn --routes-per-cwe), không cần biết loại nào là đáp án. Đáp án chỉ được dùng ở bước cuối cùng để đếm đúng sai. Nhóm em viết thêm hai test: một test kiểm tra việc chọn tuyến không đọc đáp án, một test kiểm tra mỗi loại lỗi đều giữ được tuyến của nó. Con số 0,872 cũ được rút lại, không dùng nữa. Các số ở mục 4 là số sau khi sửa.


## 7. Điều nhóm em cần nói thẳng

Lời nhắc cho mô hình có thêm hướng dẫn riêng cho hai loại lỗi CWE-22 (duyệt đường dẫn) và CWE-643 (chèn XPath). Phần hướng dẫn đó rất cụ thể: dặn mô hình tính giá trị thật sau các nhánh điều kiện toàn hằng số, phép gán lại, thao tác thêm và lấy phần tử khỏi danh sách, chỉ số từ điển, phép cắt chuỗi, và có cả một quy tắc về cách thư viện lxml xử lý dấu nháy. Những điều này nhóm em viết sau khi xem các ca mô hình trả lời sai trên tập dev, và chúng khớp với kiểu mã mà OWASP Benchmark sinh ra (ca BenchmarkTest00004 và 00172 ở trên chính là hai kiểu đó). Vì vậy điểm trên tập dev có một phần là do lời nhắc đã được chỉnh theo kiểu mẫu của benchmark, chứ chưa chắc tốt như thế trên mã thật. Nhóm em đưa vào kế hoạch tuần 8 một phép thử để đo phần này: đổi mã mà giữ nguyên hành vi rồi chấm lại.


## 8. Khó khăn trong tuần và cách xử lý

- Lỗi rò rỉ đáp án ở bộ chấm: đã sửa, rút số cũ, thêm test (mục 6).
- Ổ C hết chỗ trống: nhóm em chuyển bộ nhớ đệm của mô hình, kết quả chạy và tệp tạm sang ổ D (thư mục làm việc chọn bằng biến AEGIS_WORK).
- Ngày 20/11 nhóm em đổi sang máy chủ mô hình ngôn ngữ khác và chạy lại các phép đo.
- Tranh luận nhiều tác tử và cổng kiểm tra đường đi chưa cho kết quả tốt (mục 5). Nhóm em giữ lại mã, ghi rõ là chưa dùng, và không đưa vào số liệu chính.

## 9. Kế hoạch tuần 8

- Gom các phần thành một sản phẩm duy nhất cho Python và Java, nối với giao diện web.
- Thêm tính năng cho mô hình đọc các hàm tiện ích của từng dự án và ghi lại vai trò, rồi đo xem có cải thiện không.
- Chấm tập test một lần với cấu hình đã chốt trên tập dev.
- Chuẩn bị dữ liệu lỗ hổng thật (CVE) để thử ngoài benchmark, và làm phép thử đổi mã giữ nguyên hành vi.
