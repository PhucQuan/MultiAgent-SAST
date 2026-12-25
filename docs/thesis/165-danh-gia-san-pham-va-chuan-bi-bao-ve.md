# Đánh giá lại sản phẩm Aegis-SAST và tài liệu chuẩn bị bảo vệ

Tài liệu này tổng hợp lần rà soát toàn bộ dự án ngày 25/12/2026. Nhóm chạy lại toàn bộ kiểm thử, benchmark OWASP BenchmarkPython, một lần quét thử trên dự án mẫu và một lần quét đầy đủ có AI trên langflow-core, sau đó sửa những điểm yếu tìm được. Các thay đổi sau lần rà soát này (ý kiến thứ hai, vòng đời cảnh báo, đăng nhập) nằm ở tài liệu 166; những con số mới nhất cũng lấy theo tài liệu đó. Phần cuối là bộ câu hỏi vấn đáp kèm hướng trả lời và kịch bản trình diễn. Các sơ đồ nằm trong thư mục sơ đồ bảo vệ, vẽ lại được bằng script đi kèm.

## 1. Aegis-SAST làm gì

Aegis-SAST là một hệ thống kiểm thử bảo mật tĩnh (SAST) cho mã Python, có hỗ trợ ở mức luật cho một số ngôn ngữ khác. Hệ thống kết hợp nhiều bộ phát hiện (Semgrep, Bandit và bộ phân tích luồng dữ liệu Python do nhóm tự viết), gộp cảnh báo, loại các cảnh báo chứng minh được là vô hại bằng quy tắc tất định, rồi dùng mô hình ngôn ngữ lớn (LLM) đọc từng cảnh báo cùng đoạn mã liên quan để phân loại true positive hay false positive. Cảnh báo bị LLM loại có thể được kiểm tra lại bằng cách chạy thật đoạn mã trong sandbox Docker với dữ liệu tấn công. Kết quả hiện trên dashboard web, xuất ra SARIF, Markdown, JSON và có thể sinh bản vá, mở pull request.

Vấn đề nhóm giải quyết là số lượng false positive của SAST. Một công cụ báo hàng nghìn cảnh báo mà phần lớn là sai thì người dùng sẽ bỏ qua cả những lỗi thật. Mục tiêu của Aegis là danh sách cảnh báo ngắn, mỗi cảnh báo bị ẩn đều có lý do kiểm tra lại được, và không bao giờ âm thầm làm mất một lỗi thật.

## 2. Nghiệp vụ

![Tác nhân và chức năng](so-do/bao-ve/01_nghiep_vu.png)

| Tác nhân | Chức năng chính |
|---|---|
| Lập trình viên | Gửi mã (tệp ZIP, đường dẫn Git, thư mục hoặc một đoạn mã), theo dõi tiến trình quét, xem cảnh báo kèm luồng dữ liệu, duyệt bản vá và mở pull request |
| Chuyên viên bảo mật | Rà soát cảnh báo và đánh dấu true positive, false positive hoặc chấp nhận rủi ro; gán nhãn mẫu trong chế độ Evaluate; chạy Autonomous Agent để điều tra sâu một kho mã |
| Quản trị viên | Quản lý người dùng và token truy cập, cấu hình tích hợp CI và webhook, cấu hình dịch vụ LLM |
| GitHub / CI | Gửi sự kiện webhook khi có thay đổi, cho phép clone mã và nhận pull request chứa bản vá |
| Dịch vụ LLM | Phân loại cảnh báo, lập kế hoạch cho tác tử, sinh bản vá; dùng model Qwen 27B qua API tương thích OpenAI |
| Docker | Chạy harness kiểm chứng trong môi trường không mạng, hệ thống tệp chỉ đọc, giới hạn bộ nhớ và số tiến trình |

Dashboard có các trang Dashboard (tổng quan rủi ro theo dự án), Issues (danh sách cảnh báo và bộ lọc), Scans (tạo lần quét), Evaluate (gán nhãn đánh giá chất lượng), Autonomous Agent, Source Explorer, CI/CD & Auto-PR, Reports, Team & Access và Settings.

## 3. Flow tổng thể của một lần quét

![Flow tổng thể](so-do/bao-ve/02_flow_tong_the.png)

1. **Tiếp nhận mã.** Mã đến từ tệp ZIP tải lên, đường dẫn Git, thư mục trên máy chủ hoặc sự kiện webhook. Mã tải lên được giải nén an toàn, bỏ liên kết tượng trưng, thư mục `.git` và `node_modules`.
2. **Lập hồ sơ.** Hệ thống đếm tệp theo ngôn ngữ và chọn gói luật tương ứng. Với Python, gói luật Semgrep chỉ giữ các luật bảo mật.
3. **Phát hiện đa engine.** Semgrep, Bandit và bộ phân tích luồng dữ liệu Python chạy lần lượt trên cùng kho mã, rồi kết quả được gộp lại. Bộ phân tích này dựng AST và call graph cho toàn kho mã, lần từ source (tham số route, thuộc tính request, `input()`) qua tối đa bốn bước gọi hàm tới sink (câu lệnh SQL, lệnh hệ thống, đường dẫn tệp, `eval`).
4. **Gộp trùng.** Các cảnh báo cùng tệp, cùng dòng và cùng CWE được gộp. Mỗi cảnh báo có một fingerprint không phụ thuộc số dòng, nên nhãn của reviewer vẫn khớp khi mã phía trên thay đổi.
5. **Lọc tất định.** Cảnh báo mà mọi đối số nguy hiểm đều là hằng số bị loại kèm dòng mã chứng minh, trước khi tốn lượt gọi LLM nào.
6. **LLM triage.** 80 cảnh báo ưu tiên được đọc riêng từng cái, phần còn lại được đọc theo lô 8 cảnh báo mỗi lần gọi. Kết luận false positive phải trích dẫn đúng dòng mã có thật trong evidence pack; kết luận không trích dẫn được thì cảnh báo được giữ.
7. **Kiểm chứng bằng thực thi.** PoC witness chạy tối đa 15 luồng dữ liệu của cảnh báo được giữ; dismissal audit chạy lại tối đa 30 cảnh báo bị loại với các biến thể payload. Nếu payload chạm sink, cảnh báo được nâng lên Confirmed hoặc được mở lại. Kết quả thực thi không bao giờ dùng để loại thêm cảnh báo.
8. **Gán trạng thái.** Trạng thái phản ánh nguồn của kết luận (mục 4.3).
9. **Dashboard và báo cáo.** Kết quả lưu theo lần quét, xuất SARIF, Markdown và JSON; có thể sinh bản vá và mở pull request.
10. **Người rà soát.** Nhãn của reviewer gắn với fingerprint và tự áp dụng cho lần quét sau.

## 4. Kiến trúc và các hướng giải quyết

![Các hướng giải quyết](so-do/bao-ve/03_cac_huong.png)

Nhóm tấn công vấn đề false positive theo bốn hướng bổ sung cho nhau. Hướng sau không thay hướng trước: giảm nhiễu ở bộ phát hiện rẻ và chắc chắn nhất, LLM xử lý phần cần đọc hiểu ngữ cảnh, thực thi bắt các lỗi LLM loại nhầm, và đo lường cho biết từng hướng có thật sự hiệu quả.

### 4.1 Hướng 1: giảm nhiễu ngay tại bộ phát hiện

![Phân tích luồng dữ liệu](so-do/bao-ve/04_phan_tich_luong.png)

Bộ phân tích luồng dữ liệu không coi mọi lời gọi sink là nguy hiểm. Với mỗi sink, hệ thống mô hình hóa đối số nào thật sự mang payload. Với SQL, đó là chuỗi câu lệnh, còn tham số ràng buộc của SQLAlchemy thì an toàn. Với lệnh hệ thống ở dạng danh sách không qua shell, chỉ chương trình được gọi và đoạn mã sau cờ thực thi mã inline mới mang payload. Đối số toàn hằng số hoặc là `sys.executable` thì không sinh cảnh báo. Các hàm kiểm tra tồn tại tệp chỉ thành cảnh báo khi có dữ liệu nhiễm tới.

Lần rà soát ngày 25/12 tìm ra một nguồn nhiễu lớn hơn nữa: gói luật Semgrep mã nguồn mở mà hệ thống dùng có 109 luật về chất lượng mã (maintainability, correctness, best-practice, compatibility, performance), không nhằm vào lỗ hổng nào. Trên langflow-core, các luật này sinh 908 trong số 1.938 cảnh báo, đúng bằng nhóm cảnh báo không gán được CWE, và LLM phải đọc rồi loại từng cái. Nhóm bổ sung bước bỏ các luật không thuộc nhóm bảo mật và không có CWE. Bước này không ảnh hưởng điểm OWASP vì benchmark chỉ chấm các cảnh báo có CWE khớp với test case.

### 4.2 Hướng 2: LLM triage dựa trên bằng chứng

Mỗi cảnh báo được gửi cho LLM kèm evidence pack: đoạn mã có đánh số dòng quanh source và sink, các chặng của luồng dữ liệu và hàm làm sạch nếu có. LLM trả về kết luận TP, FP hoặc ABSTAIN kèm độ tin cậy và danh sách dòng trích dẫn. Chính sách quyết định chỉ chấp nhận kết luận FP khi các dòng trích dẫn nằm trong evidence pack; lỗi gọi dịch vụ hoặc đầu ra không đọc được thì cảnh báo được giữ.

Trên tập test giữ kín của OWASP BenchmarkPython, LLM triage nâng precision từ 0,506 lên 0,599 và F1 từ 0,502 lên 0,543 (chênh lệch +0,042, khoảng tin cậy 95% từ +0,031 đến +0,054), loại 31,4% false positive và không làm mất true positive nào.

Cảnh báo còn mở sau bước này được một tác tử thứ hai đọc lại độc lập, có thêm nơi gọi hàm; quy tắc gộp phiếu do mã chương trình thực hiện. Theo cách triage theo lô mà web sử dụng, bước này nâng precision trên tập test từ 0,600 lên 0,757 và F1 từ 0,536 lên 0,591 mà không mất thêm true positive nào. Riêng bước theo lô trước đó loại nhầm 4 true positive, đều thuộc CWE-614. Chi tiết ở tài liệu 166.

![Ý kiến thứ hai](so-do/bao-ve/07_y_kien_thu_hai.png)

### 4.3 Hướng 3: kiểm chứng một chiều bằng thực thi

![Vòng đời một cảnh báo](so-do/bao-ve/05_vong_doi.png)

Recall tổng thể không giảm chưa có nghĩa là an toàn: LLM vẫn có thể loại nhầm đúng một lỗi thật cụ thể. Nhóm bổ sung bước thực thi: harness gọi hàm chứa luồng dữ liệu với payload có chuỗi đánh dấu trong Docker không mạng, chỉ đọc, chạy bằng người dùng không có quyền, giới hạn 512 MB bộ nhớ và 128 tiến trình. Nếu payload chạm sink thì cảnh báo được giữ lại. Bước này một chiều: thực thi chỉ chuyển cảnh báo theo hướng giữ lại, vì không chạm được sink trong môi trường giả lập không chứng minh mã an toàn.

Trên bộ 63 ca dựng sẵn, bước thực thi xác nhận đủ 36/36 ca có lỗi và không lật nhầm ca nào trong 27 ca an toàn. Khi LLM loại nhầm 2/36 lỗi thật, bước thực thi cứu lại cả hai. Với CVE thật của thư viện glances (chèn lệnh), LLM vẫn loại cảnh báo ngay cả khi mã hàm làm sạch có trong lời nhắc, còn bước thực thi xác nhận được lỗi.

Trạng thái hiển thị tách theo nguồn kết luận. Confirmed chỉ dành cho cảnh báo có bằng chứng thực thi. Kết luận TP của LLM dừng ở Likely. Needs review là LLM chưa chắc. Not triaged là cảnh báo chưa được LLM đọc (vượt ngân sách hoặc tắt AI) và không hiện độ tin cậy. Dismissed là cảnh báo bị loại có trích dẫn hoặc có bằng chứng hằng số.

### 4.4 Hướng 4: đo lường trung thực

![Phương pháp đánh giá](so-do/bao-ve/06_danh_gia.png)

Trên OWASP BenchmarkPython (1.230 ca, 14 nhóm lỗi), nhóm tách tập dev để dò lỗi và tinh chỉnh, còn tập test chỉ chạy một lần sau khi khóa mã, lời nhắc và ngưỡng. Các cấu hình được so sánh ghép cặp trên cùng tập finding, khoảng tin cậy 95% tính bằng bootstrap 10.000 lần, ý nghĩa thống kê kiểm định bằng McNemar chính xác. Các điểm triage cũ trên 887 ca đã bị rút khỏi kết luận vì bước chọn luồng dữ liệu khi đó dùng nhãn CWE của benchmark, tức là rò rỉ nhãn.

Trên dự án thật không có nhãn sẵn, chế độ Evaluate lấy mẫu phân tầng: toàn bộ cảnh báo còn mở và một mẫu ngẫu nhiên cố định trong số cảnh báo bị loại. Hai người gán nhãn độc lập, không thấy kết luận của công cụ và nhãn của nhau. Hệ thống tính precision của danh sách mở với khoảng tin cậy Wilson, ước lượng số lỗi thật bị loại nhầm và độ đồng thuận Cohen's kappa.

### 4.5 Hướng đã thử nhưng không giữ

| Hướng | Kết quả | Quyết định |
|---|---|---|
| Hội đồng ba tác tử LLM tranh luận (S3) | F1 thấp hơn LLM đơn 0,024 (khoảng tin cậy 0,015 đến 0,034), loại ít false positive hơn, tốn khoảng 11 lần token | Không dùng trong cấu hình chính |
| Cổng kiểm tra đường đi tĩnh | Precision 0,804 nhưng recall chỉ 0,346 | Chỉ ghi nhận, không dùng để loại cảnh báo |
| Điểm triage cũ trên 887 ca | Có rò rỉ nhãn | Rút khỏi kết luận |

Đây là phần nên chủ động trình bày khi bảo vệ: nhóm có đo và có bỏ những hướng không hiệu quả, kể cả hướng phức tạp hơn.

## 5. Kết quả rà soát ngày 25/12/2026

### 5.1 Những gì đã chạy

| Hạng mục | Kết quả |
|---|---|
| Bộ kiểm thử tự động | 190 kiểm thử đạt, 1 bỏ qua có chủ đích, sau khi sửa (lần chạy đầu phát hiện một kiểm thử hủy lần quét bị trễ do phần ghi phiên bản engine gọi Semgrep ở mỗi lần quét; đã sửa để chỉ gọi một lần, sau khi quét xong) |
| OWASP, chỉ bộ phát hiện, tập test | Semgrep + Bandit: P 0,506, R 0,497, F1 0,502, trùng khớp số đã công bố. Chỉ Semgrep: P 0,409, R 0,323, F1 0,361 |
| OWASP, chỉ bộ phát hiện, toàn bộ 1.230 ca | Semgrep + Bandit: P 0,521, R 0,511, F1 0,516. Chỉ Semgrep: P 0,434, R 0,341, F1 0,382 |
| Quét dự án mẫu có AI | 133 cảnh báo, giữ 116, loại 17; xuất đủ SARIF, Markdown, JSON. Máy không bật Docker nên bước PoC được bỏ qua và báo cáo ghi rõ lý do |
| Quét langflow-core có AI, lần 12 giờ 34 | 1.030 cảnh báo sau gộp (lần 23/12: 1.938); 175 bị loại bằng bằng chứng hằng số, 855 được LLM đọc; còn mở 198 (30 Likely, 168 Needs review), loại 832. Không còn cảnh báo nào thiếu CWE. Máy không bật Docker nên bước PoC được bỏ qua |
| Quét langflow-core có AI, lần 16 giờ 35 (sau các sửa đổi ở tài liệu 166) | 898 cảnh báo sau gộp; 174 bị loại bằng chứng minh hằng số, 724 được LLM đọc, 149 được đọc lại lần hai; còn mở 85 (17 vulnerability, 68 hotspot), loại 813 |
| Giao diện | Dashboard, Issues, Evaluate hiển thị đúng trạng thái mới; số Needs review trên Dashboard đếm lại đúng cho các lần quét cũ |

### 5.2 Những gì đã sửa trong lần rà soát

| Vấn đề tìm thấy | Cách sửa | Tác động |
|---|---|---|
| Gói luật Semgrep lẫn 109 luật chất lượng mã, sinh 908/1.938 cảnh báo trên langflow-core | Bỏ luật không thuộc nhóm bảo mật và không có CWE; nhật ký lần quét ghi số cảnh báo bị bỏ | Cảnh báo sau gộp giảm 47% (1.938 → 1.030), lượt LLM đọc giảm từ 1.763 xuống 855, danh sách mở từ 241 xuống 198; điểm OWASP không đổi |
| Lần quét không ghi phiên bản engine; tiến trình web nạp mã một lần nên sửa engine mà không khởi động lại thì lần quét vẫn chạy mã cũ | Mỗi lần quét ghi commit lúc nạp engine, commit hiện tại, trạng thái cây làm việc, phiên bản Semgrep, Python và model | Mọi con số của lần quét gắn được với đúng phiên bản mã |
| Bài báo ghép recall của toàn bộ 1.230 ca (0,341 → 0,511) với F1 của tập test (0,361 → 0,502) trong cùng một câu | Sửa thành số của tập test: recall 0,323 → 0,497, F1 0,361 → 0,502; số toàn bộ bộ ca ghi riêng | Các con số trong bài thống nhất với Bảng 1 |
| Dashboard đếm cảnh báo chưa triage của lần quét cũ là Needs review (6.561) | Đếm lại theo quy tắc trạng thái mới, lưu kết quả cho lần sau | Hiện 2.269 Needs review và 4.292 Not triaged |
| Cảnh báo chưa được LLM đọc hiện "Needs Review 50%" | Trạng thái Not triaged, không có độ tin cậy; Confirmed chỉ dành cho thực thi | Không còn trạng thái gây hiểu sai |

### 5.3 Điểm mạnh

- Pipeline chạy được từ đầu đến cuối trên dự án thật cỡ 2.700 tệp Python, có tiến trình theo thời gian thực và báo cáo chuẩn SARIF.
- Mỗi kết luận loại cảnh báo đều có bằng chứng: dòng mã hằng số, dòng mã LLM trích dẫn, hoặc kết quả chạy thật.
- Kết quả trên benchmark có khoảng tin cậy và kiểm định thống kê, tái lập được bằng một lệnh; lần rà soát này chạy lại và ra đúng số cũ.
- Có kết quả âm tính được ghi nhận rõ ràng (hội đồng tác tử, cổng đường đi tĩnh), cho thấy các quyết định thiết kế dựa trên đo đạc.

### 5.4 Hạn chế còn lại

- Phân tích luồng dữ liệu liên tệp và bước thực thi chỉ hỗ trợ Python; các ngôn ngữ khác dừng ở mức luật Semgrep.
- Bước thực thi phủ hẹp trên dự án thật: lần quét 23/12 chạy 15 luồng dữ liệu và kiểm tra lại 30 trong khoảng 1.700 cảnh báo bị loại, vì harness chỉ gọi được hàm có tham số đơn giản. Máy không có Docker thì bước này bị bỏ qua.
- OWASP BenchmarkPython là bộ ca tổng hợp; precision tuyệt đối thấp với mọi cấu hình nên nhóm báo cáo mức cải thiện tương đối. Kết quả LLM là một lần chạy ở nhiệt độ 0 và có thể thay đổi theo endpoint.
- Lần quét chạy trong tiến trình web, kết quả lưu ở tệp JSON theo lần quét. Tách worker riêng là hạng mục G3 của bản thiết kế hoàn thiện. API đã bắt buộc đăng nhập khi mở ra ngoài localhost; chế độ chạy cục bộ thì không.
- Chưa có nhãn của hai người gán độc lập cho langflow-core, nên precision trên dự án thật chưa có số chính thức; chế độ Evaluate đã sẵn sàng để thu thập.

## 6. Bộ câu hỏi vấn đáp

### Về bài toán và đóng góp

**1. Đóng góp chính của đề tài là gì?**
Một pipeline SAST cho Python giảm false positive theo bốn lớp, trong đó lớp kiểm chứng bằng thực thi là điểm mới: nó chỉ được phép giữ lại cảnh báo, không được phép loại, nên không thể làm mất lỗi thật. Kèm theo là phép đo có khoảng tin cậy trên tập test giữ kín và kết quả âm tính về hội đồng tác tử.

**2. Tại sao không chỉ dùng Semgrep hay CodeQL?**
Semgrep và Bandit là bộ phát hiện của hệ thống; vấn đề không nằm ở chỗ thiếu công cụ mà ở chỗ chúng báo quá nhiều. Trên langflow-core, riêng bộ phát hiện sinh gần 2.000 cảnh báo. Aegis đặt các lớp lọc có bằng chứng phía sau để danh sách cuối còn khoảng 200 cảnh báo. CodeQL có trong mã nhưng chưa chạy thật trong phép đo nên nhóm không tuyên bố về nó.

**3. Khác gì so với việc đưa toàn bộ mã cho ChatGPT hỏi có lỗi không?**
LLM thuần không có cơ chế bảo đảm: nó có thể bịa lỗi hoặc bỏ qua lỗi mà không để lại dấu vết. Trong Aegis, LLM chỉ phân loại cảnh báo đã có từ bộ phát hiện, phải trích dẫn dòng mã có thật, được phép trả lời không chắc, và kết luận loại cảnh báo có thể bị bước thực thi lật lại. Hội đồng ba tác tử phức tạp hơn còn cho kết quả kém hơn một LLM đơn có bằng chứng.

### Về kỹ thuật

**4. Phân tích luồng dữ liệu làm thế nào?**
Hệ thống phân tích cú pháp mọi tệp Python thành AST, dựng call graph, đánh dấu source là tham số của hàm xử lý route và các thuộc tính của request, rồi lần dữ liệu qua phép gán, nối chuỗi, f-string và tham số hàm, tối đa bốn bước gọi (chỉnh được từ 1 đến 20). Khi tới một sink, hệ thống kiểm tra đúng đối số mang payload có chứa dữ liệu nhiễm hay không.

**5. Mô hình đối số mang payload là gì, tại sao cần?**
Cùng là `session.execute(...)` nhưng `execute(text(sql_string))` khác hẳn `execute(select(User).where(User.id == uid))`: cái sau dùng tham số ràng buộc nên an toàn. Nếu coi mọi lời gọi execute là sink thì sinh rất nhiều false positive. Trên OWASP, bản sửa này đưa số false positive có luồng dữ liệu của nhóm CWE-89 từ 10 xuống 0 mà không mất ca đúng nào; trên langflow-core, các cảnh báo SQL injection kiểu này cũng biến mất.

**6. Làm sao biết LLM không bịa trích dẫn?**
Hệ thống kiểm tra mọi dòng trích dẫn có nằm trong evidence pack đã gửi đi không. Kết luận false positive mà trích dẫn không hợp lệ bị hạ về cần xem lại, tức là cảnh báo được giữ.

**7. Nếu dịch vụ LLM lỗi hoặc hết thời gian thì sao?**
Cảnh báo được giữ nguyên và ghi lý do. Lỗi dịch vụ không bao giờ được tính là kết luận an toàn. Những cảnh báo chưa được đọc có trạng thái Not triaged riêng, không hiện độ tin cậy giả.

**8. Tại sao bước thực thi chỉ được nâng mà không được loại?**
Harness chạy hàm trong môi trường giả lập, thiếu cơ sở dữ liệu thật, thiếu cấu hình thật. Payload không chạm sink có thể chỉ vì môi trường giả lập khác thật, không chứng minh mã an toàn. Ngược lại, payload đã chạm sink là bằng chứng cụ thể. Vì vậy chỉ chiều nâng là đáng tin.

**9. Chạy mã của người khác có nguy hiểm không?**
Mã chạy trong Docker với mạng bị tắt, hệ thống tệp chỉ đọc, người dùng không có quyền, bỏ mọi capability, giới hạn 512 MB bộ nhớ, một CPU và 128 tiến trình. Mã tải lên không bao giờ chạy ngoài Docker; máy không có Docker thì bước này bị bỏ qua.

**10. Fingerprint là gì, tại sao không dùng số dòng?**
Fingerprint là mã băm của tệp, luật, nội dung dòng sink đã chuẩn hóa và thứ tự xuất hiện. Nếu dùng số dòng thì chỉ cần thêm một dòng import ở đầu tệp là mọi nhãn reviewer bên dưới bị mất. Fingerprint cũ vẫn được tra cứu để nhãn đã gán không bị mất khi nâng cấp.

**11. Ngân sách 80 cảnh báo nghĩa là gì?**
Cảnh báo được xếp theo thứ tự: mã sản phẩm trước mã phụ trợ (migration, script, test), cảnh báo có luồng dữ liệu từ source trước, rồi các lỗ hổng khác, rồi hotspot, cuối cùng theo mức độ. 80 cảnh báo đầu được LLM đọc riêng từng cái với evidence pack đầy đủ. Phần còn lại vẫn được đọc, nhưng theo lô 8 cảnh báo mỗi lượt gọi để tiết kiệm thời gian, và vẫn phải trích dẫn.

### Về đánh giá

**12. Tại sao tin được kết quả trên OWASP?**
Tập test chỉ chạy một lần sau khi khóa mã và lời nhắc; khoảng tin cậy bootstrap và McNemar cho thấy cải thiện không phải ngẫu nhiên; bộ phát hiện tất định nên ai chạy lại cũng ra đúng số (lần rà soát 25/12 ra đúng P 0,506, R 0,497, F1 0,502). Nhóm cũng đã rút các số cũ có rò rỉ nhãn.

**13. Precision 0,599 có thấp không?**
Thấp theo giá trị tuyệt đối, nhưng OWASP BenchmarkPython được thiết kế để làm khó các bộ phân tích mẫu và taint: các ca giả trông rất giống ca thật. Vì vậy nhóm báo cáo mức cải thiện tương đối so với chính bộ phát hiện trên cùng tập finding, và giữ recall không đổi.

**14. Recall không đổi nghĩa là LLM không bao giờ loại nhầm?**
Không. Recall tổng không đổi trên OWASP, nhưng trong thí nghiệm có kiểm soát LLM loại nhầm 2/36 lỗi thật, và loại nhầm CVE của glances. Đó chính là lý do có bước thực thi.

**15. Trên dự án thật đo thế nào khi không có nhãn?**
Bằng chế độ Evaluate: hai người gán nhãn độc lập toàn bộ cảnh báo còn mở và một mẫu cố định trong số cảnh báo bị loại, rồi hệ thống tính precision có khoảng tin cậy Wilson, ước lượng số lỗi thật bị loại nhầm và Cohen's kappa. Số chính thức cho langflow-core cần hai người gán nhãn xong.

**16. Kappa dùng để làm gì?**
Kappa đo mức hai người đồng ý với nhau sau khi trừ phần trùng hợp ngẫu nhiên. Kappa thấp nghĩa là chính con người còn bất đồng, nên con số precision dựa trên nhãn đó kém tin cậy và cần thống nhất lại tiêu chí gán nhãn.

**17. Tại sao hội đồng nhiều tác tử lại kém hơn?**
Các tác tử tranh luận dễ rơi vào trạng thái không chắc, nên ABSTAIN nhiều hơn (37% so với 26%) và loại ít false positive hơn, trong khi tốn gấp khoảng 11 lần token. Kết quả này cho thấy độ phức tạp của tác tử không tự nó mang lại hiệu quả. Bước ý kiến thứ hai hiện dùng cũng có nhiều tác tử nhưng khác cách tổ chức: chỉ chạy trên phần còn mở, hai tác tử không thấy câu trả lời của nhau, tác tử thứ hai có thêm bằng chứng, và mã chương trình gộp phiếu.

### Về sản phẩm và triển khai

**18. Dùng trong CI được không?**
Có tích hợp webhook GitHub, workflow mẫu và tùy chọn chặn theo mức độ. Hạn chế là hiện quét toàn bộ kho mã chứ chưa quét theo thay đổi, nên dự án lớn mất 15 đến 20 phút. Quét theo diff và dùng lại kết luận cũ là giai đoạn G5 của bản thiết kế.

**19. Thời gian và chi phí một lần quét?**
langflow-core (2.723 tệp) mất khoảng 19 phút với AI ở lần 23/12, trong đó riêng Semgrep khoảng 8 phút. Lần 25/12 mất 22 phút vì máy đồng thời chạy bộ kiểm thử, nên thời gian hai lần không so sánh trực tiếp được; phần triage ngắn hơn rõ vì số cảnh báo cần đọc giảm một nửa. Trên OWASP, LLM triage dùng trung bình khoảng 2.900 token cho mỗi cảnh báo; hội đồng ba tác tử dùng khoảng 33.000.

**20. Hỗ trợ ngôn ngữ nào?**
Python được phân tích sâu nhất (luồng dữ liệu liên tệp, thực thi). Java có phân tích luồng trong phương thức. Các ngôn ngữ khác (JavaScript, Go, PHP, C/C++, C#, Ruby, Rust, IaC) dùng gói luật Semgrep tương ứng.

**21. Auto-Fix có an toàn không?**
Bản vá phải qua bước kiểm tra: cú pháp hợp lệ và lời gọi nguy hiểm đã được gỡ. Bản vá không tự commit lên nhánh chính mà vào nhánh riêng và mở pull request để người duyệt.

**22. Nếu được làm tiếp thì làm gì?**
Tăng độ phủ của bước thực thi bằng harness tự sinh stub cho tham số kiểu đối tượng và gọi qua test client của framework; tách worker quét khỏi tiến trình web; quét theo thay đổi trong CI; thu nhãn hai người cho langflow-core để có precision chính thức trên dự án thật.

## 7. Kịch bản trình diễn (khoảng 7 phút)

1. Mở Dashboard: tổng quan nhiều dự án, chỉ rõ các nhóm Needs review và Not triaged tách riêng.
2. Vào Issues, chọn langflow-core, so sánh lần quét 21/12 (2.958 cảnh báo mở, phần lớn Not triaged) với lần quét 16 giờ 35 ngày 25/12 (85 cảnh báo mở); chỉ vào quality gate và phần so với lần trước.
3. Mở một cảnh báo Likely: xem luồng dữ liệu từ source tới sink, dòng mã LLM trích dẫn, nguồn kết luận.
4. Mở một cảnh báo bị loại: xem lý do và dòng trích dẫn; bấm đánh dấu để lật lại.
5. Vào Scans, quét dự án mẫu có AI, theo dõi từng bước trên sơ đồ tiến trình.
6. Vào Evaluate, rút mẫu, gán nhãn vài cảnh báo, xem precision và kappa cập nhật.
7. Mở sơ đồ các hướng giải quyết để tóm tắt kết quả đo, nhấn mạnh hướng hội đồng tranh luận đã thử và bỏ, thay bằng ý kiến thứ hai độc lập.

Trước buổi trình diễn cần bật Docker Desktop để bước PoC chạy được, và khởi động lại backend sau khi cập nhật mã.

## 8. Tái tạo sơ đồ

Các sơ đồ được vẽ bằng script trong thư mục sơ đồ bảo vệ (cần Python và Playwright với Chromium). Chạy script không kèm tham số để vẽ lại cả sáu hình, hoặc kèm tên hình để vẽ riêng. Số liệu phễu cảnh báo của langflow-core khai báo ở đầu script.
