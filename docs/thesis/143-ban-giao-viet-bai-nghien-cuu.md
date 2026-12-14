# Bộ bàn giao viết bài Aegis-SAST

Ngày 14/12/2026. Người viết đọc tài liệu này trước, sau đó đọc tài liệu 00, 04, 141 và 142. Đây là kế hoạch viết và nghiệm thu nghiên cứu; các phép đo chưa chạy được ghi là chờ đo, không điền số ước lượng vào bản thảo.

## 1. Câu chuyện nghiên cứu nên chọn

Tên làm việc: **Kiểm toán mã nguồn nhiều tác tử với triage dựa trên bằng chứng và kiểm tra trích dẫn**. Bản dịch tên bài và bản thảo tiếng Anh do nhóm tác giả biên soạn theo kết quả cuối.

Câu hỏi trung tâm: khi giữ nguyên bộ ứng viên và ngân sách, tác tử tự lấy thêm mã và chính sách kiểm tra bằng chứng có giảm báo nhầm mà vẫn giữ khả năng phát hiện lỗi thật hay không?

Phạm vi bài đầu ưu tiên Python. Java là thí nghiệm bổ sung nếu có dữ liệu hợp lệ; không để số ngôn ngữ hoặc số skill trở thành luận điểm chính. Trình bày hệ thống là nguyên mẫu kiểm toán có giới hạn ngân sách. Một lượt Explorer tối đa vài bước không chứng minh mọi dòng mã được kiểm toán ngữ nghĩa, dù bộ dò có duyệt toàn bộ tệp hỗ trợ.

## 2. Đóng góp và mức bằng chứng

| Đóng góp ứng viên | Đã có trong mã | Cần chứng minh trước khi viết kết luận |
|---|---|---|
| Triage có bằng chứng, giữ cảnh báo khi chưa đủ căn cứ bác bỏ | `aegis/triage/policy.py`, gói EvidencePack; kiểm tra trích dẫn và khoảng dòng | So sánh cùng đầu ra LLM trước/sau chính sách; FP, FN và số quyết định bị hạ xuống abstain |
| Điều tra mã theo công cụ, chia sẻ hồ sơ và đồ thị | `autonomous/investigator.py`, `graph.py`, `kg_build.py`, TraceStore | So với S1 cùng ứng viên, mô hình và ngân sách; đo độ chính xác lẫn chi phí |
| Hội đồng chọn lọc cho ca khó | `triage/strategies/court.py`, prosecutor và defense độc lập ban đầu | So với một tác tử có ngân sách tương đương; không quy lợi ích của nhiều token thành lợi ích nhiều vai |
| Phân rã nguyên nhân bỏ sót CVE | `scripts/run_cve_eval.py`: không có ứng viên, ngoài ngân sách, bị triage loại, giữ sau triage | Rà nhãn CVE, commit trước/sau vá và vị trí liên quan; báo số ca hợp lệ trên tổng số ca |
| Lựa chọn skill theo nghĩa vụ bằng chứng | Đã thêm ObligationLedger, ngữ cảnh câu hỏi còn mở, công cụ gợi ý, skill theo trạng thái và chặn gọi trùng; xem tài liệu 145 | Bản thử nghiệm; cần đối chứng riêng và kiểm tra ngữ nghĩa. Có trích dẫn chưa đồng nghĩa nhận định đúng |

ReAct, MCP, đa tác tử và việc clone skill là thành phần kỹ thuật đã phổ biến. Đóng góp của bài phải nằm ở phương pháp phối hợp/kiểm tra và bằng chứng thực nghiệm; tính mới so với công trình liên quan chưa được xác lập. Không dùng câu “đầu tiên” nếu chưa khảo sát có hệ thống.

## 3. Số liệu được phép sử dụng

| Nguồn | Có thể viết | Giới hạn bắt buộc |
|---|---|---|
| `nop-bai/minh-chung/tac-tu-dieu-tra/danh-gia-can-bang-n100.json` | Thí điểm triage 100 cảnh báo cân bằng: S1 TP=50, FP=11, TN=39; Investigator TP=50, FP=12, TN=38; cascade TP=50, FP=9, TN=41; tất cả FN=0 | Không phải đánh giá phát hiện đầu cuối; mẫu đã biết và thuộc bộ OWASP từng được dùng; precision phụ thuộc tỷ lệ cân bằng của mẫu |
| Cùng hồ sơ | Cascade giảm 2 FP so với S1, tương đương 18,2% của 11 FP trong mẫu | Chỉ là chênh lệch mô tả; chưa đủ kết luận có ý nghĩa thống kê hoặc khái quát sang repo thật |
| `chay-thuc-cross-file-rce.json` | Một phiên tự trị hoàn tất, hệ thống gán confirmed cho một finding | Đây là trạng thái hệ thống, không thay xác nhận độc lập hoặc oracle thực thi |
| Kiểm thử phần mềm đã chạy | 116 passed, 1 skipped ở lượt trước | Không phải benchmark phát hiện lỗ hổng; ghi phiên bản và chạy lại sau sửa mã |
| Lượt dev 343 ca bị dừng | Báo là phép chạy chưa hoàn tất | Chưa xác định dừng ở detector, dựng tuyến, bằng chứng hay LLM; không gán nguyên nhân endpoint từ việc thiếu log |

Các điểm OWASP tích hợp cũ bị ảnh hưởng bởi rò rỉ nhãn đã rút trong tài liệu 00: không phục hồi chúng vào bảng kết quả chính. Tập test cũ được xem là dữ liệu đã tiếp xúc. `run_trace_e2e.py` hiện mặc định `--triage multiagent`: S1 rồi Court trên ca abstain hoặc confidence dưới 0,9; ghi `multiagent=True`, phạm vi `selective_court` và số ca nâng tầng. `--triage s1` là đối chứng một tác tử. Phép đo này kiểm chứng hội đồng chọn lọc, chưa đo toàn phiên Explorer/Planner tự trị.

## 4. Câu hỏi và thiết kế thực nghiệm

RQ1: chính sách trích dẫn ảnh hưởng FP và FN thế nào? Giữ cùng ứng viên, cùng câu trả lời LLM, chấm trước và sau chính sách. Đây là đối chứng chính sách, không phải phép thử bỏ toàn bộ yêu cầu bằng chứng khỏi prompt.

RQ2: điều tra bằng công cụ giúp gì so với S1? Dùng cùng ứng viên đầu vào, cùng mô hình, giới hạn token/công cụ; so S1, Investigator và cascade chỉ nâng ca abstain. Báo cả ngân sách tối đa và chi phí thực tế.

RQ3: khám phá tự trị tìm thêm lỗi gì ngoài detector? Chạy detector và toàn phiên tự trị trên cùng repo. Mỗi finding mới phải được người rà xác nhận; đo TP bổ sung, FP bổ sung, tệp/hàm thực sự được đọc, thời gian và chi phí. Không dùng kết quả RQ2 để thay RQ3.

RQ4: trên CVE thật, hệ thống bỏ sót ở đâu? Chạy cặp trước/sau vá; nhãn và diff chỉ vào khâu chấm sau khi quét. Chia tập theo repo. Khi nghiên cứu biến thể có xem advisory/diff qua MCP, tạo nhiệm vụ riêng và ghi rõ có quyền truy cập bản vá.

Ma trận tối thiểu: A0 Semgrep; A1 ứng viên Aegis tĩnh; A2 A1+S1; A3 A1+Investigator; A4 A1+S1 rồi Investigator trên abstain. Court và skill theo trạng thái là mở rộng nếu hoàn thành. Nếu đầu vào A0/A1 khác nhau, so đầu cuối; nếu đánh giá triage, cố định tập ứng viên A1 cho A2–A4.

Chỉ số: TP/FP/TN/FN ở cấp ca; precision, recall, F1; recall ứng viên; mất recall do triage; abstain; lỗi dịch vụ; số finding trên mỗi repo; token, tool, thời gian. Báo kích thước mẫu và đơn vị chấm ở từng bảng. Trên repo thật không có nhãn mọi vị trí an toàn, không tự suy TN hoặc FPR toàn repo. Với cặp bản vá, cảnh báo ở bản sau vá chỉ là ứng viên cần rà, không mặc nhiên là FP.

Khoảng tin cậy lấy mẫu theo repo khi có nhiều finding cùng repo. Lặp nhiều seed nếu ngân sách cho phép; nếu chỉ chạy một lần thì ghi rõ. Ca lỗi dịch vụ được ghi riêng, không loại khỏi mẫu để làm đẹp số; một lượt thiếu ca phải gắn trạng thái không hoàn tất.

## 5. Dàn ý để bạn viết ngay

| Phần | Nội dung phải viết | Tư liệu và đầu ra |
|---|---|---|
| Tóm tắt | Bài toán FP và thiếu ngữ cảnh; phương pháp; dữ liệu và kết quả chính; giới hạn | Viết cuối; để `[CHỜ ĐO]` cho số liệu chưa có |
| Mở đầu | Vì sao cảnh báo cần bằng chứng; chi phí audit; khoảng trống cần kiểm chứng; 2–3 đóng góp chính | Phân biệt triển khai với kết luận định lượng |
| Công trình liên quan | SAST/taint, LLM triage, agent audit, kiểm chứng và CVE benchmark | Bảng so sánh có nguồn gốc; đối chiếu phương pháp chứ không chỉ liệt kê sản phẩm |
| Mô hình bài toán | Target, finding, evidence, TP/FP/abstain; ngân sách; phạm vi Python | Ghi giả định và điểm phân tích xấp xỉ |
| Phương pháp | Recon, detector, Explorer, Investigator, Court tùy chọn, policy, reporter | Một sơ đồ; một thuật toán; ví dụ xuyên tệp có cả guard |
| Hiện thực | Tool đọc mã, kiểm tra đường dẫn, đồ thị, TraceStore, skill runtime, phiên điều tra | Phiên bản commit, luật, prompt, model; MCP chỉ mô tả mức đã kiểm thử |
| Thiết lập thí nghiệm | RQ, dữ liệu, chia repo, baseline, ngân sách, matching, cách rà thủ công | Tài liệu 144; cấu hình khóa |
| Kết quả | Mỗi RQ một đoạn với bảng, chi phí và ca thất bại | Số phải lấy từ JSON gốc; báo cả kết quả âm tính |
| Thảo luận và giới hạn | Dữ liệu tổng hợp, CVE có thể có trong huấn luyện, chia tập, xấp xỉ đồ thị, cùng model cho nhiều vai | Công khai lịch sử rò nhãn và chọn tập giữ kín mới |
| Kết luận | Những gì thực nghiệm thực sự hỗ trợ; công việc còn lại | Không hứa tự tìm mọi zero-day |

Phân bổ làm việc cho bản ngắn khoảng 10 trang nội dung: mở đầu 1; liên quan 1; bài toán 0,5; phương pháp/hiện thực 3; thiết lập 1,5; kết quả 2; giới hạn và kết luận 1. Điều chỉnh theo mẫu chính thức trước nộp.

## 6. Bảng, hình và hồ sơ cần bàn giao

1. Hình kiến trúc: target → phân tích tĩnh/Explorer → ứng viên → điều tra → chính sách → báo cáo. Nhánh Court/MCP vẽ riêng nếu không có trong thí nghiệm chính.
2. Hình một hồ sơ điều tra: nguồn đầu vào, lời gọi liên tệp, sink, guard và trích dẫn; chỉ dùng ví dụ thật đã rà.
3. Bảng dữ liệu: repo/commit/ngôn ngữ/CWE/số ca/chia tập/trạng thái hợp lệ.
4. Bảng chính A0–A4: TP, FP, FN, precision, recall, F1 và lỗi.
5. Bảng chi phí: token, tool, thời gian và số ca nâng tầng.
6. Bảng CVE: trước/sau vá, trạng thái khớp, giai đoạn mất lỗi và kết luận người rà.
7. Phụ lục: prompt, model, cấu hình, hash dữ liệu và skill, cách tái lập, license nguồn ngoài.

Bạn viết có thể bắt đầu phần bài toán, phương pháp và khung thí nghiệm ngay. Phần kết quả/tóm tắt định lượng chỉ hoàn tất sau nghiệm thu dữ liệu. Các tác giả tự kiểm tra trích dẫn và chịu trách nhiệm nội dung; ghi nhận việc dùng AI theo yêu cầu nơi nộp.

## 7. Điều kiện chuyển sang bản sẵn sàng nộp

- Mọi tuyên bố chính có hàng tương ứng trong bảng kết quả hoặc được ghi là đề xuất.
- Có ít nhất đối chứng S1/Investigator/cascade hợp lệ và một phép đo đầu cuối trên repo độc lập nếu tiêu đề nhấn mạnh tự trị.
- Đã xác minh rò nhãn, nguồn CVE, danh sách ca lỗi và phạm vi tập giữ kín.
- Mã, luật, prompt, model, ngân sách và dữ liệu được khóa; hồ sơ tái lập không chứa khóa truy cập.
- Hai người rà ca tranh cãi, lưu bất đồng; không dùng nhãn confirmed của LLM làm nhãn chuẩn.
- Bản thảo theo mẫu, ẩn danh, có tài liệu tham khảo kiểm tra được và khai báo AI phù hợp.

Trạng thái hiện tại: có nguyên mẫu và kết quả thí điểm; chưa đủ điều kiện tuyên bố hiệu quả toàn hệ thống mới hoặc khả năng tìm zero-day độc lập.
