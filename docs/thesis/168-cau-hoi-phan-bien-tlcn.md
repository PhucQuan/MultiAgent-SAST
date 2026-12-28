# Chuẩn bị buổi phản biện tiểu luận chuyên ngành

Mọi con số trong tài liệu này lấy từ bản nộp (`ban-nop.pdf`, 127 trang). Khi thầy hỏi số nào, nên trả lời đúng số trong báo cáo và nói nó nằm ở bảng nào. Không đưa số của các đợt sau (tài liệu 165, 166) vào câu trả lời, trừ khi thầy hỏi về việc nhóm làm tiếp sau khi nộp.

Phân vai gợi ý: Quân trả lời phần lõi phân tích, thực nghiệm và CVE; Ánh trả lời phần giao diện, luồng nghiệp vụ trên web, đối chứng với Semgrep và thực nghiệm người dùng. Ai không chắc thì nhường người kia, không đoán.

## 1. Giới thiệu trong một phút

> Công cụ quét bảo mật tĩnh báo rất nhiều cảnh báo, phần lớn là sai, nên lập trình viên thường bỏ qua luôn cả lỗi thật. Nhóm em xây dựng MultiAgent-SAST: lấy cảnh báo của Semgrep, thêm các luồng dữ liệu do bộ truy vết trên AST tìm ra, rồi cho một tác tử LLM đọc từng cảnh báo kèm đoạn mã, luồng dữ liệu và vị trí tham chiếu để quyết định giữ hay loại. Nguyên tắc chính là cảnh báo nào chưa đủ bằng chứng để loại thì giữ lại cho người xem, và kết luận loại phải chỉ ra đúng dòng mã có thật. Nhóm bổ sung thêm bước chạy thật đoạn mã trong container cách ly để kiểm tra lại các quyết định loại của mô hình; bước này chỉ được giữ lại cảnh báo chứ không được loại. Trên OWASP Benchmark Python, cấu hình đầy đủ đạt F1 0,916 so với 0,361 của Semgrep, nhưng đây là cấu hình đã hiệu chỉnh trên chính bộ dữ liệu này, nên nhóm em coi đó là mức tốt nhất chứ chưa phải kết quả độc lập. Trên bảy CVE thật, bước thực thi phân biệt đúng cả 14 phiên bản lỗi và đã vá.

Nói câu "đã hiệu chỉnh trên chính bộ dữ liệu" ngay từ đầu. Thầy đọc tóm tắt sẽ thấy, nhóm tự nói trước thì không bị coi là giấu.

## 2. Số cần thuộc

| Nội dung | Số | Ở đâu trong báo cáo |
|---|---|---|
| OWASP Python, tập dùng để chấm | 887 ca: 322 có lỗi, 565 an toàn | 6.3.2 |
| Semgrep | TP 104, FP 150, P 0,409, R 0,323, F1 0,361 | Bảng 6.4 |
| Semgrep + S1 (chỉ thẩm định) | FP 150 → 27, TP giữ 104, F1 0,459 | Bảng 6.4 |
| Semgrep + luồng dữ liệu, chưa lọc | TP 316, FP 326, R 0,981, F1 0,656 | Bảng 6.4 |
| Cấu hình đầy đủ | TP 316, FP 52, FN 6, P 0,859, R 0,981, F1 0,916 | Bảng 6.4 |
| Khoảng tin cậy F1 Python | 0,893 đến 0,937; chạy lại được 0,917 | 6.3.2 |
| FPR Python | 26,5% → 9,2% | 6.3.2 |
| Java | 1.931 ca, F1 0,840, FPR 36,9%, quy trình riêng | Bảng 6.4 |
| CVE Python | 24 ca đã thử, 16 hợp lệ; Semgrep khớp 1/16; hệ thống khớp 9/16 (tính cả cảnh báo chờ) và 2/16 (chỉ tính đã thẩm định và giữ lại) | 6.3.4 |
| Langflow | 2.723 tệp, 1.938 cảnh báo, giữ 241 (19 xác nhận, 222 chờ), loại 1.697 (87,6%), 18 phút 44 giây | 6.3.4 |
| Đối chứng tác tử thuần | 20 ca: ReAct F1 0,952, hệ thống 0,857. 16 ca: Codex CLI 0,941, hệ thống 0,824, token 72.246 so với 1.862 | Bảng 6.6 |
| 10 kho có CVE | Khớp tệp 8/10, khớp vùng 7/10, khớp CWE 3/10; ReAct 2, 1, 0 | Bảng 6.7 |
| Kiểm chứng bằng thực thi | 63 ca tự dựng: cứu lại 2/2 lỗi bị mô hình loại nhầm, không lật nhầm ca an toàn. 7 CVE thật: đúng 14/14 phiên bản | 6.3.6 |
| Kiểm thử phần mềm | Lượt 26/12: 270 ca, 268 đạt, 1 bỏ qua, 1 lỗi, độ phủ 78% | 6.2.1 |
| Mô hình | Qwen3.8-27B-FP8, nhiệt độ 0, Semgrep 1.168.0 | 6.3.1 |

## 3. Câu hỏi về số liệu (thầy hay hỏi nhất)

**3.1. F1 0,916 có đáng tin không, khi chính báo cáo nói đã hiệu chỉnh có dùng nhãn?**
Con số 0,916 là thật, chạy lại được (lần chạy lại ra 0,917), nhưng nó không phải kết quả trên dữ liệu độc lập. Trong quá trình làm, nhóm em phát hiện bộ chọn luồng dữ liệu cũ có dùng mã CWE của benchmark, tức là rò rỉ nhãn. Nhóm em đã sửa để bộ chọn chỉ dùng thông tin do bộ phân tích sinh ra, có ca kiểm thử hồi quy cho việc này, và nhãn chỉ dùng sau khi đã có đầu ra để chấm. Tuy vậy, khi tìm lỗi đó nhóm em đã phải xem tập thử, nên trong báo cáo nhóm em ghi rõ 0,916 là mức tốt nhất của cấu hình đã tinh chỉnh. Điều nhóm em khẳng định được là xu hướng giữa các cấu hình trên cùng tập ca: thêm bước thẩm định thì FP giảm mạnh mà TP giữ nguyên.

*Nếu thầy hỏi tiếp "vậy số độc lập là bao nhiêu":* sau khi nộp, nhóm em chạy lại trên một tập test tách riêng chỉ chạy một lần, với đúng bộ phát hiện của sản phẩm (Semgrep cộng Bandit). Ở đó precision tăng từ 0,506 lên 0,599 và F1 từ 0,502 lên 0,543, có khoảng tin cậy và không mất true positive nào. Mức tăng nhỏ hơn nhiều so với 0,361 → 0,916, và đó là con số nhóm em tin hơn.

**3.2. Recall tăng từ 32,3% lên 98,1% là nhờ LLM à?**
Không. Phần lớn đến từ bước sinh luồng dữ liệu bằng bộ truy vết trên AST. Chỉ thêm luồng dữ liệu, chưa lọc gì, recall đã lên 0,981 nhưng FP cũng tăng lên 326. LLM không làm tăng recall; việc của nó là loại FP. Thẩm định chỉ trên cảnh báo của Semgrep thì F1 chỉ khoảng 0,46. Hai bước bổ sung cho nhau: bộ truy vết mở rộng độ phủ, LLM trả lại phần chi phí rà soát mà độ phủ đó gây ra.

**3.3. Tại sao bỏ 343 ca, chỉ dùng 887 trên 1.230 ca của OWASP Python?**
887 ca là phần test sau khi chia dev và test bằng hàm băm cố định trên mã ca; phần dev dùng để dò lỗi và chỉnh. Mỗi ca được gán cố định vào một phía nên ai chạy lại cũng ra cùng cách chia.

**3.4. Sao F1 Java 0,840 lại không so được với Python?**
Java dùng tập 1.931 ca, bộ luật, cách sinh cảnh báo và quy tắc chấm riêng. Muốn so thì phải có đường cơ sở Java trên cùng 1.931 ca rồi chỉ thay đúng bước đề xuất luồng dữ liệu; việc này nhóm em chưa làm.

**3.5. Bảng 6.6 cho thấy ReAct thắng hệ thống của nhóm (0,952 so với 0,857). Vậy kiến trúc của nhóm có ích gì?**
Đúng là trên 20 ca đó ReAct cao hơn, và nhóm em báo cáo nguyên như vậy. Chênh lệch chỉ là 1 TP và 1 FP trên 20 ca, mỗi ca tương ứng 5 điểm phần trăm, nên không kết luận được bên nào tốt hơn. Phép so này là thăm dò. Ở phép thử thực tế hơn trên 10 kho có CVE (Bảng 6.7), cùng mô hình Qwen, hệ thống của nhóm em khớp vùng sửa 7/10 còn ReAct chỉ 1/10, vì ReAct phải tự tìm chỗ đọc trong cả kho mã còn hệ thống có bộ phát hiện chỉ chỗ trước. Với Codex CLI, hệ thống tốn khoảng 1.862 token mỗi ca so với hơn 72 nghìn, nhưng mỗi bên đếm token theo cách khác nhau nên nhóm em chỉ coi đây là tham khảo.

**3.6. Thí điểm CVE: 9/16 hay 2/16, con số nào là thật?**
Cả hai đều thật, chỉ khác cách đếm. 9/16 là có cảnh báo đúng CWE trong tệp liên quan bản vá, kể cả cảnh báo còn đang chờ người xem. 2/16 là chỉ tính những cảnh báo đã được thẩm định và giữ lại. Khoảng cách lớn cho thấy nhiều cảnh báo đúng nằm trong hàng chờ vì hết ngân sách thẩm định hoặc mô hình chưa kết luận được, nên thứ tự hàng đợi và ngân sách là chỗ cần cải thiện. Semgrep cùng điều kiện chỉ khớp 1/16.

**3.7. Langflow loại 87,6% cảnh báo, làm sao biết không loại nhầm?**
Hiện chưa có con số chính thức, vì chưa có hai người gán nhãn độc lập cho Langflow. Báo cáo chỉ nói giảm số lượng, không nói precision. Nhóm em đã xây chế độ đánh giá có lấy mẫu phân tầng (toàn bộ cảnh báo còn mở và một mẫu cố định trong số bị loại) để đo việc này. Có một dấu hiệu tốt: 14 trong 19 cảnh báo được xác nhận nằm ở module kiểm tra và chạy mã tùy biến của Langflow, đúng khu vực từng có lỗ hổng đã công bố (CVE-2025-3248).

**3.8. Một lần chạy ở nhiệt độ 0 thì có tái lập được không?**
Phần bộ phát hiện là tất định nên chạy lại ra đúng số. Phần LLM ở nhiệt độ 0 vẫn có thể thay đổi theo phiên bản mô hình hay endpoint; lần chạy lại cho F1 0,917 so với 0,916. Nhóm em lưu kết quả từng cảnh báo và phiên bản mã, phiên bản mô hình của từng lần quét. Chạy nhiều lần, nhiều mô hình là việc còn thiếu, có ghi ở 7.3.4.

**3.9. OWASP là mã sinh tự động, kết quả có phản ánh mã thật không?**
Không hoàn toàn, đó là lý do có thí điểm CVE, Langflow và phần thực thi trên CVE thật. Nhóm em có thử đổi tên biến và chèn câu lệnh vô hại (mục 6.3.3): F1 giữ trong khoảng 0,935 đến 0,947, nhưng chỉ với các kiểu biến đổi đã thử.

## 4. Câu hỏi về đề tài và đóng góp

**4.1. Đề tài tên "Multi-Agent", vậy đa tác tử ở đâu?**
Có ba vai: tác tử thẩm định đọc từng cảnh báo (S1), tác tử điều tra (Investigator) có công cụ đọc mã để xem sâu những ca S1 chưa kết luận, và trong chế độ tự trị có thêm tác tử lập kế hoạch và tác tử khám phá. Nhưng nhóm em nói thẳng: báo cáo chưa chứng minh được nhiều tác tử tốt hơn một tác tử. Trên 100 cảnh báo cân bằng, S1 được 0,901, Investigator 0,893, chuyển ca chưa kết luận sang Investigator được 0,917. Chênh lệch nhỏ. Muốn kết luận phải giữ cố định tập cảnh báo, mô hình và ngân sách rồi so, việc này để ở hướng phát triển 7.4.3.

**4.2. Khác gì đưa mã cho ChatGPT hỏi có lỗi không?**
LLM thuần có thể bịa lỗi hoặc bỏ lỗi mà không để lại dấu vết. Ở đây LLM chỉ phân loại cảnh báo đã có, kết luận loại phải trích đúng dòng mã có trong gói bằng chứng, được phép trả lời "chưa chắc" và khi đó cảnh báo được giữ. Lỗi gọi dịch vụ không bao giờ được tính là an toàn. Bước thực thi còn có thể lật ngược quyết định loại sai.

**4.3. Khác gì Semgrep, CodeQL, SonarQube, DeepAudit?**
Semgrep là bộ phát hiện của hệ thống, nhóm em không thay nó mà lọc phía sau. CodeQL có phân tích luồng dữ liệu mạnh nhưng không có bước đọc ngữ cảnh để loại FP; SonarQube và Snyk là sản phẩm đóng. DeepAudit cho LLM đọc mã trực tiếp; nhóm em khác ở chỗ bắt kết luận phải có trích dẫn kiểm tra được và có bước thực thi chỉ được giữ lại cảnh báo. Mục 1.4 của báo cáo có so sánh chi tiết.

**4.4. Đóng góp mới nhất là gì?**
Bước kiểm chứng quyết định loại bằng thực thi, theo một chiều. Nó chạy mã thật với payload trong container; nếu payload chạm sink thì cảnh báo bị mô hình loại sẽ được khôi phục, còn nếu không chạm thì không được dùng để loại thêm. Ví dụ rõ nhất là CVE chèn lệnh của glances: mô hình loại nhầm ngay cả khi đã đọc nguyên văn hàm làm sạch, còn bước thực thi xác nhận được lỗi.

**4.5. Tại sao thực thi chỉ được giữ lại mà không được loại?**
Container thiếu cơ sở dữ liệu thật, cấu hình thật. Payload không chạm sink có thể chỉ vì môi trường giả lập khác môi trường thật, không chứng minh mã an toàn. Còn payload đã chạm sink thì là bằng chứng cụ thể. Nếu cho phép loại theo kiểu "không khai thác được thì bỏ" thì lỗi trong thư viện, như CVE Spring AI ở mục 6, sẽ bị loại oan.

## 5. Câu hỏi về kỹ thuật

**5.1. Bộ truy vết hoạt động thế nào?**
Phân tích mọi tệp Python thành AST, dựng đồ thị lời gọi, đánh dấu source là tham số của hàm xử lý route và các thuộc tính của request, rồi lần dữ liệu qua phép gán, nối chuỗi, f-string và tham số hàm qua nhiều tệp, tới sink như câu lệnh SQL, lệnh hệ thống, đường dẫn tệp, eval. Tới sink thì kiểm tra đúng đối số mang payload có bị nhiễm không. Java mới truy vết trong một phương thức.

**5.2. "Đối số mang payload" là gì?**
Cùng là gọi `execute` nhưng truyền chuỗi SQL ghép tay thì nguy hiểm, còn truyền câu truy vấn có tham số ràng buộc thì an toàn. Coi mọi lời gọi `execute` là sink thì sinh rất nhiều FP. Vì vậy với mỗi sink, hệ thống ghi rõ đối số nào thật sự mang dữ liệu nguy hiểm, và đối số toàn hằng thì không báo.

**5.3. Đặc tả dự án là gì?**
Là danh sách source, sink và hàm làm sạch riêng của một dự án, do hệ thống tự sinh từ mã nguồn, giúp bộ truy vết hiểu các hàm bọc riêng của dự án. Báo cáo chưa tách riêng được đóng góp của đặc tả so với S1, có ghi rõ ở 6.3.2.

**5.4. Làm sao biết LLM không bịa trích dẫn?**
Hệ thống so tệp và khoảng dòng được trích với tập tham chiếu đã gửi cho mô hình. Trích dẫn không có trong đó thì kết luận loại bị hạ về chờ xem. Nhưng trích đúng vị trí chưa chắc là lập luận đúng: hàm làm sạch có thể có thật nhưng không chạy trên nhánh đang xét. Phần đó là lý do có bước thực thi.

**5.5. Chạy mã người khác trong container có an toàn không?**
Container tắt mạng, hệ thống tệp chỉ đọc, chạy bằng người dùng không có quyền, bỏ mọi capability, giới hạn 512 MB bộ nhớ, một CPU và 128 tiến trình. Mã tải lên không bao giờ chạy ngoài container; máy không có Docker thì bỏ qua bước này và báo cáo ghi rõ lý do.

**5.6. Oracle biết payload "chạm sink" bằng cách nào?**
Không chỉ dò chuỗi con mà xét theo ngữ cảnh của từng loại lỗi: với SQL và shell thì ký tự nguy hiểm phải nằm ngoài chuỗi literal; với path traversal phải có một đoạn đường dẫn đúng bằng `..`; với XSS thì dấu hiệu phải nằm trong một thẻ HTML. Nhóm em đã phải sửa ba lỗi của chính oracle, cả ba phát hiện được nhờ có ca an toàn đi kèm.

**5.7. Gửi mã nguồn lên dịch vụ LLM có lộ mã không?**
Có rủi ro nếu dùng dịch vụ bên ngoài. Hệ thống dùng API tương thích OpenAI nên có thể trỏ sang mô hình chạy nội bộ; nhóm em dùng Qwen 27B là mô hình mở, tự triển khai được. Chỉ đoạn mã liên quan đến cảnh báo được gửi đi, không phải toàn bộ kho. Có thể tắt hẳn AI, khi đó hệ thống chạy như công cụ quét tĩnh (chiến lược S0).

## 6. Câu hỏi về CVE-2026-59344 (Spring AI)

**6.1. Công cụ của nhóm tìm ra CVE này à?**
Trả lời đúng mức, không nói quá. Em (Quân) phát hiện lỗi này trong quá trình nghiên cứu và báo cáo có trách nhiệm cho Spring; Spring công bố ngày 19/11/2026 và ghi công người báo cáo. Khi quét lại bằng công cụ ngày 26/12, quét tĩnh không ra cảnh báo nào vì bộ luật chưa có sink cho lớp trích xuất của Coherence. Tác tử tự trị, với một yêu cầu chung không nêu tên tệp, chỉ đúng dòng lỗi ở bản 2.0.2 và không báo gì ở bản vá 2.0.3. Công cụ dừng ở mức chỉ đúng vị trí và nguyên nhân; xác nhận lỗi và viết báo cáo cho Spring là người làm.

**6.2. Vậy với những lỗi không có luật thì làm sao?**
Viết thêm luật cho từng thư viện thì không bao giờ phủ hết. Sau lần quét lại, nhóm em thêm bước tìm ranh giới tin cậy, học theo CodeQL, IRIS và Shannon: lần theo dữ liệu từ API công khai (hoặc route nếu là ứng dụng web) tới mọi lời gọi sang thư viện ngoài, rồi để LLM gán nhãn mỗi API ngoài một lần và lưu lại cho các lần sau. Trên bản 2.0.2, công cụ tìm 25 chỗ dữ liệu đi vào 23 API ngoài; lớp trích xuất được gán sink CWE-470 và dòng lỗi thành ứng viên cần xem lại; ba nhãn sink sai bị tác tử điều tra loại.

**6.3. Có phải chỉnh câu hỏi cho khớp ca này không?**
Có, và nhóm em ghi rõ trong Phụ lục J. Trước khi sửa, LLM có lúc gán lớp này là sink, có lúc là an toàn. Nhóm em thêm một nguyên tắc chung (tra thuộc tính theo tên do người ngoài chọn là reflection không an toàn) sau khi thấy ca này, nên kết quả trên CVE này chỉ là minh họa, chưa phải đánh giá độc lập. Mô hình cũng có thể đã biết CVE này qua dữ liệu huấn luyện. Muốn đánh giá công bằng cần tập CVE công bố sau ngày cắt dữ liệu của mô hình.

## 7. Câu hỏi về sản phẩm và quy trình

**7.1. (Ánh) Người dùng làm gì trên web?**
Gửi mã (ZIP, đường dẫn Git, thư mục), theo dõi tiến trình, xem danh sách cảnh báo và chi tiết có luồng dữ liệu, đoạn mã được trích dẫn và nguồn kết luận (luật, AI, thực thi hay người). Người rà soát đánh dấu đúng, sai hoặc chấp nhận rủi ro; quyết định được gắn với định danh của cảnh báo nên lần quét sau vẫn giữ. Có xuất SARIF, Markdown, JSON và đề xuất bản vá.

**7.2. Định danh cảnh báo sao không dùng số dòng?**
Thêm một dòng import ở đầu tệp là mọi số dòng phía dưới đổi, quyết định của người rà soát bị mất. Định danh được băm từ tệp, luật và nội dung dòng sink đã chuẩn hóa.

**7.3. Bản vá tự động có an toàn không?**
Bản vá phải qua kiểm tra cú pháp và kiểm tra lời gọi nguy hiểm đã bị gỡ, rồi vào nhánh riêng và mở pull request cho người duyệt. Không tự đẩy lên nhánh chính. Chưa có bước dựng và chạy kiểm thử hồi quy cho bản vá, đây là hạn chế ở 7.3.6.

**7.4. Độ phủ kiểm thử 78%, sao thấp hơn lần trước 81,2%?**
Hai lượt đo trên phạm vi mã khác nhau: lượt sau có thêm nhiều mã mới, tổng câu lệnh tăng từ 7.786 lên 10.720. Lượt 18/12 chưa có báo cáo chi tiết để xác nhận 81,2%, còn lượt 26/12 có báo cáo đầy đủ. Phần harness thực thi chạy trong tiến trình hoặc container riêng nên công cụ đo độ phủ không ghi nhận được, đó là lý do chính khiến tỷ lệ chung dưới 80%. Một ca lỗi ở lượt 26/12 là do máy đo có Docker nên bước chạy thử trong container chạy thật và đổi trạng thái cảnh báo, trong khi ca đó chỉ kiểm tra độ sâu phân tích; nhóm em tắt bước chạy thử trong ca đó và chạy lại thì đạt.

**7.5. Lịch sử commit nhiều commit tên "test", ai làm?**
Máy của Quân chưa đặt tên Git từ đầu, nên các commit từ 15/07 đến 20/12 mang tên `test`. Từ 22/12 dùng đúng tên. Bảng phân công có link từng commit và pull request cho từng người.

**7.6. Nhóm dùng AI hỗ trợ thế nào?**
Có nhật ký sử dụng AI ở Phụ lục B, kèm các prompt gốc đã che thông tin nhạy cảm. AI hỗ trợ viết mã và soạn tài liệu, còn thiết kế, số liệu và kết luận do nhóm kiểm tra lại bằng cách chạy thật. Ví dụ lỗi rò rỉ nhãn là nhóm tự phát hiện khi đối chiếu kết quả.

**7.7. Thực nghiệm người dùng đã làm chưa?**
Chưa có dữ liệu. Nhóm em mới thiết kế xong kịch bản (12 cảnh báo, ba loại tác vụ, tối thiểu 10 người, xếp thứ tự luân phiên). Không nên nói đã làm.

## 8. Câu hỏi về hạn chế và hướng phát triển

**8.1. Hạn chế lớn nhất là gì?**
Nên chọn đúng ba điều:
- Số OWASP tốt nhất chưa phải số trên dữ liệu độc lập.
- Chưa có precision trên dự án thật vì chưa có nhãn của hai người độc lập.
- Truy vết liên tệp và thực thi mới có cho Python; Java chỉ trong phương thức, các ngôn ngữ khác dừng ở luật Semgrep.

**8.2. Nếu làm tiếp sẽ làm gì?**
- Đo trên tập dữ liệu độc lập và chạy nhiều lần, nhiều mô hình.
- So một tác tử với nhiều tác tử khi giữ cố định cảnh báo, mô hình và ngân sách.
- Gán nhãn Langflow bằng hai người để có precision thật.
- Kiểm chứng bản vá bằng dựng và chạy kiểm thử.
- Mở rộng bước thực thi và bước ranh giới tin cậy, kèm một tập CVE công bố sau ngày cắt dữ liệu của mô hình để đo.

## 9. Những điều không nên nói

- Không nói "công cụ tự tìm ra CVE-2026-59344". Nói: em tìm ra trong lúc nghiên cứu, công cụ quét lại thì chỉ đúng dòng lỗi khi chạy ở chế độ tác tử.
- Không nói "F1 0,916 chứng minh hệ thống chính xác 91,6%". Nói: mức tốt nhất của cấu hình đã hiệu chỉnh.
- Không nói "đa tác tử tốt hơn một tác tử". Báo cáo chưa chứng minh điều này.
- Không nói "LLM không bao giờ loại nhầm". Trong thí nghiệm có kiểm soát, mô hình loại nhầm 2 lỗi thật, và loại nhầm CVE glances.
- Không nói đã có kết quả thực nghiệm người dùng.
- Khi không nhớ số, nói "số này ở bảng 6.x, em xin mở báo cáo" rồi mở, không đoán.

## 10. Chuẩn bị trước buổi phản biện

- Mở sẵn PDF bản nộp, đánh dấu Bảng 6.4, 6.5, 6.6, 6.7, mục 6.3.6 và Phụ lục J.
- Bật Docker Desktop nếu định trình diễn bước thực thi.
- Chạy sẵn backend và dashboard, mở sẵn một lần quét Langflow và lần chạy tác tử trên Spring AI 2.0.2 và 2.0.3, để không phải chờ quét trực tiếp.
- Có sẵn ảnh chụp trong thư mục minh chứng CVE-2026-59344 phòng khi máy lỗi.
- Tập trả lời to ba câu 3.1, 3.5 và 4.1, vì đó là chỗ thầy dễ hỏi vặn nhất.
