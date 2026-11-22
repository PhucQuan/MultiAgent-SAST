# Kết quả đánh giá và kiến trúc Aegis-SAST

Tài liệu này tóm tắt kết quả chấm trên OWASP Benchmark Python và mô tả luồng xử lý hiện tại của Aegis-SAST. Tài liệu phân biệt scorecard OWASP của tuyến SAST mặc định trên 1.230 ca với thí nghiệm lần theo đường đi trên tập thi 887 ca; hai kết quả đo các cấu hình khác nhau.

Ngày đo: 21/11/2026.

## Kết quả trên tập thi

Tập thi có 887 trường hợp, gồm 322 trường hợp có lỗ hổng thật và 565 trường hợp an toàn. Bảng dưới so sánh các cấu hình đã đo. Các chỉ số lần lượt là độ chính xác, độ phủ và F1.

| Hệ thống và cấu hình | Cảnh báo | Phát hiện đúng | Báo nhầm | Bỏ sót | Độ chính xác | Độ phủ | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Semgrep, không lọc | 254 | 104 | 150 | 218 | 0,409 | 0,323 | 0,361 |
| Semgrep, có lọc mô hình | 153 | 101 | 52 | 221 | 0,660 | 0,314 | 0,425 |
| Aegis, chỉ đề cử tuyến | 626 | 314 | 312 | 8 | 0,502 | 0,975 | 0,662 |
| Aegis, lọc mô hình | 406 | 313 | 93 | 9 | 0,771 | 0,972 | 0,860 |
| Aegis, lọc mô hình và giữ theo luật một số điểm nguy hiểm | 407 | 314 | 93 | 8 | 0,771 | 0,975 | 0,861 |
| **Aegis, lọc mô hình và cổng hạ mức nhưng giữ cảnh báo** | **396** | **313** | **83** | **9** | **0,790** | **0,972** | **0,872** |

Cấu hình cuối giảm số báo nhầm so với lọc mô hình đơn, đồng thời vẫn giữ 313/322 lỗ hổng thật. Khoảng tin cậy 95% của độ chính xác là 0,75–0,83 và của độ phủ là 0,95–0,99. Cổng hạ mức là cấu hình thử nghiệm, chưa bật mặc định. Kết quả Semgrep là mốc đối chứng được đo trước, không phải lượt chạy đồng thời với Aegis.

## Kết quả gộp của làn nghiên cứu

Phán quyết S1 đã lưu trên 244 tuyến phát triển và 626 tuyến tập thi được ghép theo mã ca, sau đó chấm lại bằng nhãn CWE chuẩn trên 1.230 ca. Tổng hợp có 443 TP, 105 FP, 9 FN và 673 TN; Precision=0,808, Recall=0,980, F1 vi mô=0,886 và điểm OWASP=81,62/100. Bảng theo 14 nhóm lỗi nằm trong tài liệu kết quả benchmark.

| Cấu hình | Số ca | TP | FP | FN | TN | Precision | Recall | F1 vi mô | OWASP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| SAST mặc định trước S1 | 1.230 | 161 | 206 | 291 | 572 | 0,439 | 0,356 | 0,393 | 14,91 |
| **Làn nghiên cứu sau S1** | **1.230** | **443** | **105** | **9** | **673** | **0,808** | **0,980** | **0,886** | **81,62** |

Đây là tổng hợp mô tả vì có cả tập phát triển đã dùng trong quá trình hoàn thiện. Kết quả tập thi riêng vẫn là căn cứ đánh giá giữ lại: F1=0,872, Precision=0,790, Recall=0,972. Không lấy số gộp thay cho kết quả tập thi khi kết luận khả năng tổng quát hóa.

## Scorecard OWASP của tuyến SAST mặc định

Ngày 21/11/2026, toàn bộ 1.230 ca được chấm bằng tiện ích scorecard OWASP BenchmarkUtils. Tuyến đo gồm Aegis, Semgrep và hợp nhất cảnh báo. Hai engine hoàn tất, lần lượt tạo 880 và 819 phát hiện thô; sau hợp nhất còn 1.131 vị trí. Thời gian quét là 517 giây.

| Cấu hình | Điểm OWASP (0–100) | TP | FN | TN | FP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Aegis | 14,48 | 130 | 322 | 592 | 186 | 0,411 | 0,288 | 0,339 |
| Semgrep | 7,40 | 89 | 363 | 680 | 98 | 0,476 | 0,197 | 0,279 |
| **Aegis + Semgrep + hợp nhất** | **14,91** | **161** | **291** | **572** | **206** | **0,439** | **0,356** | **0,393** |

Theo quy ước [OWASP Benchmark](https://owasp.org/projects/benchmark?tab=scoring), điểm từng nhóm là (TPR − FPR) × 100 và điểm tổng là trung bình theo nhóm, không phải F1. Với toàn bộ ca, F1 vi mô là 0,393; F1 trung bình theo 14 nhóm là 0,448. Bảng theo từng CWE cho thấy nhóm SQL đạt 100 điểm; các nhóm deserialization, redirect và path traversal có điểm dương thấp hơn; XSS và XPath âm; một số nhóm có TPR=100% nhưng FPR cũng 100% nên điểm nhóm bằng 0. Bảng phân rã đủ 14 nhóm và F1 từng nhóm nằm trong phần kết quả benchmark của khóa luận.

Kết quả này bao phủ toàn bộ tuyến SAST mặc định đã chạy, không đại diện cho mọi tích hợp tùy chọn của sản phẩm. Lớp khám phá chưa bật. Lượt thử AI triage có 20/20 lỗi HTTP 403 nên không được tính vào điểm. Các lớp tích hợp động hoặc chuyên biệt không tham gia chấm mã nguồn. Vì vậy, không diễn giải 14,91/100 là điểm của AI triage hoặc của mọi mô-đun.

Phép đo nội bộ trước đó từng ghi F1=0,2681 do bộ chấm tự ánh xạ và gộp nhóm CWE. Đây không phải điểm OWASP chính thức và đã được thay bằng scorecard theo CWE ở trên. Kết quả F1=0,872 thuộc làn nghiên cứu lần theo đường đi trên tập thi, không so sánh trực tiếp với cấu hình SAST đa engine này.

Đây là lượt đo thăm dò trên toàn bộ bộ dữ liệu sau khi tập thi đã từng được dùng cho thí nghiệm nghiên cứu khác; không xem đây là phép đo độc lập mới hoặc bằng chứng tổng quát hóa. Các phép đo tiếp theo cần bộ dữ liệu độc lập hoặc giao thức tách tập mới.

## Nhóm báo nhầm cần ưu tiên

Ở cấu hình lọc mô hình kết hợp giữ theo luật, duyệt đường dẫn còn 29/76 trường hợp an toàn bị báo nhầm; XPath còn 15/96. Hai nhóm này tạo ra phần lớn báo nhầm cần xử lý tiếp. Các tỷ lệ theo nhóm được thống kê trên cấu hình đó, không phải bảng phân rã của cấu hình cổng cuối.

## Kiến trúc thực thi và thuật toán

### Kiến trúc hệ thống toàn cục

Luồng sản phẩm bắt đầu từ CLI, REST API hoặc dashboard. Lớp điều phối nhận kho mã và cấu hình lần quét, sau đó gọi Aegis Core cùng các engine ngoài được chọn. Core dùng plugin đa ngôn ngữ, Tree-sitter và rule engine; phân tích liên tệp và taint/data-flow hiện tập trung ở Python. Các engine ngoài gồm Semgrep, AgentGG, Shannon và SkillSpector, chạy qua adapter riêng.

Kết quả thô được chuẩn hóa về finding schema chung rồi hợp nhất liên engine. Cơ chế dedup nhóm theo cùng tệp, cùng vulnerability family và vị trí gần nhau trong phạm vi hai dòng; confidence được tăng theo số engine đồng thuận. Hai lớp AI chạy tùy chọn sau đó: entropy-guided discovery tìm vùng mã chưa được các engine đánh dấu; multi-agent triage xem xét finding của Aegis Core. Finding từ engine ngoài không đi vào multi-agent graph, mà sử dụng tín hiệu đồng thuận liên engine. Quality gate áp chính sách ngưỡng mức độ nghiêm trọng trước khi hệ thống xuất JSON, SARIF hoặc Markdown và cung cấp dữ liệu cho dashboard.

### Multi-agent triage

Multi-agent workflow được thực thi bằng LangGraph theo trạng thái từng finding. Eligibility gate và các planner đầu tiên là deterministic, kiểm tra mức độ ưu tiên, chất lượng evidence, giới hạn ngân sách và việc có cần chạy thêm static tool hay không. Evidence inventory đưa bằng chứng sẵn có vào ledger; tool executor chạy các truy vấn mã tĩnh được chọn và lưu artifact để có thể kiểm tra lại.

Hypothesis Builder tạo giả thuyết có cấu trúc; Knowledge Loader bổ sung các knowledge card liên quan theo hướng RAG. Auditor đánh giá khả năng khai thác và có thể yêu cầu tool-use. Skeptic đưa ra phản biện độc lập; nếu Auditor có confidence cao thì có thể bỏ qua bước này để tiết kiệm chi phí. Deterministic Validator chạy lại các phép kiểm tra có thể tái lập. Judge kết hợp verdict, evidence và policy để trả trạng thái cuối.

Vòng phản biện chỉ quay lại investigation planner khi còn bất đồng hoặc thiếu evidence, ngân sách chưa cạn và vòng trước tạo artifact mới. Vòng lặp bị chặn theo số round và tool-call budget. LLM lỗi thì fail-open về trạng thái cần review. Verdict loại bỏ chỉ được áp dụng khi deterministic policy xác minh điều kiện an toàn và citation trỏ tới evidence hợp lệ; AI không được tự xóa finding chỉ bằng lời giải thích.

### Trace-based research lane dùng để chấm OWASP

Kết quả F1 0,872 trên tập thi và 0,886 khi mô tả gộp 1.230 ca trong bảng thuộc một lane nghiên cứu riêng, không phải toàn bộ multi-engine enterprise pipeline. Làn này dùng Python AST để lập call graph và đánh dấu source/sink theo catalog; bounded DFS tối đa bốn cạnh sinh tuyến. Taint propagation qua phép gán được tính lặp đến điểm cố định, sau đó dùng làm ranking signal cùng độ dài tuyến, loại entry và độ tin cậy của sink match. Tối đa ba tuyến được giữ cho mỗi sink.

Single-LLM triage phân loại từng tuyến; PathGate yêu cầu một path claim rồi kiểm tra vị trí, source/sink và quan hệ giữa các hop. Claim sai định dạng hoặc không hợp lệ được hỏi lại một lần; nếu vẫn không qua kiểm tra thì kết quả được hạ xuống trạng thái cần xem xét thủ công và vẫn được giữ như cảnh báo. Lane này có catalog hữu hạn và taint analysis xấp xỉ, không xác minh ngữ nghĩa sanitizer đầy đủ; nó là đối tượng đo thực nghiệm, chưa thay thế kiến trúc sản phẩm mặc định.

### 1. Phân tích cú pháp và lập bản đồ

Hệ thống phân tích từng tệp Python thành cây cú pháp trừu tượng. Từ cây này, hệ thống thu thập hàm, tham số, vị trí gọi hàm, thông tin nhập mô-đun, điểm vào của bộ định tuyến web, vị trí đọc dữ liệu đầu vào và các thao tác nguy hiểm trong danh mục bảo mật. Tên hàm được giải quyết qua phạm vi hiện tại, phương thức của lớp và mô-đun được nhập. Lời gọi chưa đủ căn cứ để giải quyết được giữ là chưa rõ thay vì tự đoán.

Kết quả là đồ thị lời gọi có nút biểu diễn hàm và cạnh biểu diễn lời gọi đã giải quyết được. Danh mục nguồn và thao tác nguy hiểm hiện là danh mục hữu hạn dựa trên API phổ biến; do đó, phân tích này chưa bao phủ mọi cách nhận dữ liệu hay mọi thao tác nguy hiểm có thể có.

### 2. Sinh và xếp hạng tuyến

Từ mỗi điểm vào, thuật toán duyệt đồ thị theo chiều sâu, tránh quay lại hàm đã có trên tuyến và giới hạn độ dài tối đa bốn cạnh. Tại điểm gọi hàm, tham số được đánh dấu có khả năng mang dữ liệu đầu vào sẽ được truyền sang tham số tương ứng của hàm được gọi.

Trong từng hàm, dấu vết dữ liệu được lan truyền lặp qua phép gán, phép cập nhật, vòng lặp, biểu thức gán và một số thao tác thêm dữ liệu vào đối tượng. Phép lan truyền dừng khi không còn biến mới được đánh dấu. Phân tích này không xét đầy đủ thứ tự thực thi câu lệnh và tác dụng làm sạch, nên chỉ là tín hiệu xếp hạng tuyến, không phải kết luận lỗ hổng.

Quy tắc điểm xếp hạng hiện tại cộng 3 điểm khi có dấu vết dữ liệu, cộng 2 điểm cho thao tác nguy hiểm không cần luồng dữ liệu, cộng 1 điểm cho điểm vào web hoặc 0,5 điểm cho điểm vào khác; mỗi cạnh gọi hàm trừ 0,5 điểm và khớp sink yếu trừ 1 điểm. Hệ thống giữ tối đa ba tuyến điểm cao nhất cho mỗi vị trí nguy hiểm. Các thao tác nguy hiểm không cần luồng dữ liệu, như dùng số ngẫu nhiên yếu, được ghi nhận riêng mà không yêu cầu tuyến từ nguồn.

### 3. Đánh giá bằng mô hình

Với mỗi tuyến, bộ lọc nhận thông tin cảnh báo, mô tả loại lỗi và các đoạn mã liên quan. Mô hình trả một trong ba kết luận: có căn cứ là lỗ hổng, có căn cứ bác bỏ, hoặc chưa đủ bằng chứng. Câu trả lời được yêu cầu theo cấu trúc dữ liệu cố định; nếu nhãn không đọc được, hệ thống hỏi lại một lần. Lời nhắc có hướng dẫn riêng cho duyệt đường dẫn và XPath, nhưng các hướng dẫn này mô tả nguyên tắc làm sạch chung, không gắn với từng trường hợp trong bộ kiểm thử.

### 4. Xác minh đường đi và chính sách cổng

Sau khi mô hình nhận định có lỗ hổng, cổng yêu cầu danh sách vị trí từ nguồn đến thao tác nguy hiểm. Bộ kiểm tra bằng mã xác minh tệp và dòng có thật, chặng đầu phù hợp với nguồn hoặc điểm vào, chặng cuối khớp loại thao tác nguy hiểm, và quan hệ giữa hai chặng liền nhau: cùng hàm thì phải đúng thứ tự và có liên hệ qua biến; khác hàm thì phải có lời gọi tương ứng tại vị trí đã nêu. Nếu hồ sơ không hợp lệ, mô hình có một lượt sửa. Nếu vẫn không xác minh được, kết luận được hạ xuống trạng thái cần người xem xét; cảnh báo vẫn được giữ.

Bộ kiểm tra xác minh cấu trúc và liên kết của hồ sơ, không chứng minh đầy đủ khả năng khai thác. Với kết luận an toàn, mã hiện tại chỉ kiểm tra có nêu vị trí làm sạch, vị trí đó tồn tại và thuộc tệp trên đường đi; nó chưa chứng minh phép làm sạch thực sự vô hiệu hóa đầu vào nguy hiểm. Cổng vẫn là cấu hình thử nghiệm, chưa bật mặc định.

### 5. Đánh giá thực nghiệm

Trình chấm đối chiếu cảnh báo với nhãn chuẩn của tập thi, tính độ chính xác, độ phủ và F1, đồng thời ghi số trường hợp đúng, báo nhầm, bỏ sót và khoảng tin cậy. Tập thi gồm 887 trường hợp, trong đó có 322 lỗ hổng thật; cấu hình cổng cuối ghi nhận không có lỗi gọi mô hình. Dữ liệu chấm dùng để đánh giá, không tham gia vào luồng phân tích mã của sản phẩm.

## Sơ đồ kiến trúc

Sơ đồ dưới đây thể hiện kiến trúc toàn cục: multi-engine product pipeline, chi tiết multi-agent graph và trace-based research lane. Các lane được phân biệt để không nhầm số benchmark của một thí nghiệm với kết quả của toàn bộ enterprise pipeline. Tên khối dùng thuật ngữ chuyên ngành; không đưa tên hàm hoặc tên tệp vào sơ đồ.

![Sơ đồ kiến trúc Aegis-SAST](128-so-do-kien-truc-aegis.png)

Hình 1. Kiến trúc toàn cục, multi-agent triage và lane nghiên cứu OWASP của Aegis-SAST.

## Cách đọc kết quả

- Độ chính xác thể hiện tỷ lệ cảnh báo giữ lại đúng; độ phủ thể hiện tỷ lệ lỗ hổng thật được phát hiện; F1 cân bằng hai chỉ số này.
- Tám lỗ hổng thật chưa được bước đề cử tạo tuyến; bước lọc phía sau không thể khôi phục các trường hợp đó.
- Các phép đo trên OWASP Benchmark là đánh giá chuẩn hóa trên mã kiểm thử tổng hợp. Chúng chưa chứng minh khả năng phát hiện mọi lỗ hổng trong dự án thực tế; kết quả CVE mới chỉ ở quy mô thí điểm nhỏ.
