# Khảo sát bài báo và lựa chọn đóng góp khoa học

Ngày 14/12/2026. Đây là khảo sát có chọn lọc, không phải tổng quan hệ thống đầy đủ. Đã đọc các đoạn phương pháp, đánh giá và giới hạn truy cập được của IRIS/RepoAudit, phần giới thiệu/phương pháp đầu bài VulAgent/JITVul và tóm tắt VLoc Bench. Một số lần mở tiếp PDF ACL bị lỗi; không xem là đã rà toàn văn mọi bài.

## 1. Bản đồ công trình

| Nguồn | Kết quả liên quan đến quyết định thiết kế |
|---|---|
| [IRIS, ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/file/582d4e27fa24168f3af1f4582655034b-Paper-Conference.pdf), mục 7 và phụ lục C.7 | LLM + phân tích tĩnh đã có; phụ lục nêu cạnh dữ liệu thiếu qua tác dụng phụ và cách dùng thư viện; mô hình taint đơn giản không biểu diễn được mọi lỗi |
| [RepoAudit, ICML 2025](https://proceedings.mlr.press/v267/guo25n.html), đọc [bản preprint v2](https://arxiv.org/html/2501.18160v2), mục 3 và 4.6 | Audit theo nhu cầu, memory và validator đã có; bản v2 ghi giới hạn chuỗi tối đa bốn hàm và chi phí tăng theo số nguồn. Không mặc nhiên gán mọi chi tiết v2 cho bản xuất bản cuối |
| [VulAgent, ACL Findings 2026](https://aclanthology.org/2026.findings-acl.928.pdf), mở đầu | Điều kiện kích hoạt, giả thuyết và xác minh đường đi/guard đã là thành phần phương pháp; Aegis không thể nhận các khái niệm đó làm ý tưởng mới độc lập |
| [JITVul, ACL 2025](https://aclanthology.org/2025.acl-long.1490.pdf), mục 1 | Đánh giá cặp trước/sau vá và ngữ cảnh liên hàm; chỉ số phân loại cao chưa đảm bảo phân biệt đúng hai phiên bản |
| [VLoc Bench, preprint tháng 9/2026](https://arxiv.org/abs/2609.15939), tóm tắt | Khoanh vùng toàn repo là năng lực riêng; tìm được tệp ở bản có lỗi không đảm bảo ngừng báo lỗi ở bản đã vá |

Không so trực tiếp các điểm số của những bài dùng nhiệm vụ và dữ liệu khác nhau. Cần đọc mã/bản cuối để hoàn tất bảng tính năng trước khi tuyên bố khác biệt.

## 2. Khi nhận một kho mã, hệ thống thực sự phải giải quyết gì?

1. **Chọn chỗ đọc:** điểm vào, module quan trọng, dependency và ranh giới quyền. Đọc hết tên tệp không đồng nghĩa hiểu mọi đường thực thi.
2. **Dựng ngữ nghĩa liên tệp:** truyền đối số, trả về, alias, dispatch động, callback, framework và dữ liệu qua trạng thái/file/DB. Đồ thị thiếu cạnh dẫn tới bỏ sót; đồ thị thừa cạnh dẫn tới FP.
3. **Phân biệt đường gọi với đường khai thác:** một lời gọi tồn tại chưa đủ; điều kiện nhánh phải tương thích, input phải tác động đúng đối số và quyền của tác nhân phải cho phép kích hoạt.
4. **Đánh giá phòng vệ:** guard phải kiểm tra đúng đối tượng, đúng giá trị, ở đúng thời điểm và chặn đường nguy hiểm. Tên hàm safe/sanitize không tự chứng minh điều đó.
5. **Tìm ngoài luật:** detector không tạo ứng viên thì triage giỏi cũng không cứu được recall. Cần đo riêng phát hiện ứng viên mới.
6. **Quản lý ngân sách:** phân bổ đọc mã theo thông tin còn thiếu; tránh việc nhiều tác tử đọc cùng tệp và khuếch đại cùng một suy đoán.
7. **Kiểm tra kết quả:** citation, tuyến dữ liệu, điều kiện và tác động là các mức kiểm chứng khác nhau. LLM đồng thuận vẫn có thể sai.
8. **Đánh giá đúng nhiệm vụ:** repo chưa thấy, bản vá, nhiều lượt chạy, ngân sách và nhãn chuẩn độc lập; công khai dữ liệu chưa biết nhãn.

Các điểm trên là phân tích thiết kế của nhóm từ khảo sát, không phải danh sách vấn đề chưa từng ai nghiên cứu.

## 3. Hướng A đề nghị cho bài Aegis: kiểm tra căn cứ bác bỏ cảnh báo

Câu hỏi: có thể giảm FP mà hạn chế loại nhầm lỗi thật bằng cách yêu cầu một hồ sơ blocker được kiểm tra theo đường đi, thay vì chỉ kiểm tra citation hoặc độ tin cậy LLM không?

Hồ sơ blocker đề xuất gồm: vị trí source/sink, chuỗi gọi, guard, nhánh thành công/thất bại, đối tượng và giá trị được kiểm tra, phép biến đổi sau kiểm tra, giả định môi trường và phạm vi các đường đã xét. Verifier trả supported/refuted/unknown kèm phạm vi, không suy “unknown” là an toàn.

Ví dụ path traversal: `resolve()` chỉ chuẩn hóa đường dẫn. Cần kiểm tra containment với thư mục gốc, nhánh từ chối phải thoát trước thao tác mở file, và giá trị được mở phải là giá trị đã kiểm tra. Các vấn đề symlink/race chỉ được kết luận nếu mô hình môi trường hỗ trợ; nếu không phải ghi giả định hoặc unknown.

Phần có thể trở thành đóng góp: biểu diễn blocker có phạm vi liên tệp, bộ kiểm tra độc lập cho một tập guard cụ thể, và đo mức mất recall khi dùng hồ sơ đó. Việc xác minh guard nói chung đã có ở VulAgent và các hệ khác; phải đối chiếu đúng kiểm tra mà chúng thực hiện. Không gọi cơ chế này là hoàn toàn mới trước khi rà đầy đủ.

Phạm vi khả thi đầu tiên: Python CWE-22, hỗ trợ tập nhỏ các phép chuẩn hóa/kiểm tra containment và luồng điều khiển. Không hứa chứng minh mọi guard hoặc mọi framework.

Đối chứng: cùng ứng viên, cùng model, cùng ngân sách; S1, ReAct, citation-only policy, hồ sơ blocker + checker; thêm reviewer chỉ khi cần. Đo TP/FP/FN, false suppression, abstain và chi phí; đánh giá riêng hồ sơ guard trên ca được người rà gán nhãn.

Các phép thử phản thực: bỏ guard, chuyển guard sang nhánh không chi phối sink, kiểm tra biến khác, đổi đầu vào sau guard, sửa nhánh reject để không thoát. Tất cả biến thể phải được kiểm tra tác động thật; đột biến cú pháp không mặc nhiên tạo lỗ hổng. Không cung cấp diff cho tác tử trong bài toán phát hiện mù.

## 4. Hướng B nếu ưu tiên phát hiện lỗi mới: phục hồi cạnh dữ liệu thiếu

Câu hỏi: LLM có thể đề xuất summary có kiểm tra cho wrapper/framework/tác dụng phụ để khôi phục tuyến thật bị SAST bỏ sót mà không làm tăng báo nhầm quá nhiều không?

Đầu ra đề xuất là summary có cấu trúc: input nào ảnh hưởng output/trạng thái/file nào, điều kiện, loại biến đổi và bằng chứng. Summary có phiên bản, phạm vi và trạng thái đã kiểm tra. Có thể dùng phân tích AST hoặc micro-test cô lập để bác summary sai; summary chưa kiểm tra chỉ là giả thuyết.

Đo candidate recall trước/sau thêm summary, độ chính xác summary, FP bổ sung, số CVE trước đây không có ứng viên và chi phí. So với đặc tả viết tay và baseline LLM suy đặc tả, đặc biệt IRIS. Muốn thành bài riêng cần một loại cạnh hoặc cơ chế kiểm chứng cụ thể tốt hơn tiền lệ; chỉ nhờ LLM gán source/sink đã có ở IRIS.

Hướng A phục vụ giảm FP; hướng B phục vụ tăng recall. Hai hướng có thể phối hợp trong sản phẩm nhưng nên chọn một luận điểm chính cho bài đầu.

## 5. Phân biệt ba nhiệm vụ CVE và lỗi mới

| Nhiệm vụ | Thông tin đầu vào | Điều được đo |
|---|---|---|
| Tìm lại CVE mù | Snapshot mã; không advisory/diff/vị trí đáp án | Khả năng phát hiện và khoanh vùng |
| Phân tích CVE/biến thể | Advisory hoặc bản vá được phép đọc, khai báo rõ | Hiểu nguyên nhân gốc và tìm vị trí tương tự; không tính phát hiện lại vị trí vá như thành tích zero-day |
| Tìm lỗi chưa công bố | Phiên bản mục tiêu được đóng băng; không có đáp án đã biết | Finding có xác minh độc lập; ghi nhận thời điểm, trạng thái xác nhận và công bố |

Ranh giới kiến thức mô hình thường không chắc chắn; CVE mới theo năm không tự bảo đảm không có trong dữ liệu huấn luyện. Chia tập theo repo/thời gian, thử cặp trước/sau vá và giữ metadata ra khỏi prompt giúp giảm rò rỉ nhưng không chứng minh hoàn toàn không nhiễm dữ liệu.

Không bắt buộc phải tìm được zero-day để có đóng góp khoa học: một phương pháp hoặc phép đánh giá làm rõ đánh đổi và được kiểm chứng có giá trị riêng. Ngược lại, tìm một lỗi mới là minh chứng năng lực, chưa tự chứng minh phương pháp tổng quát hơn baseline.

## 6. Quyết định cho trạng thái hiện tại

Sổ nghĩa vụ hiện tại của Aegis chủ yếu kiểm tra citation và điều hướng prompt. Nó chưa kiểm tra blocker theo ngữ nghĩa; thử dev 10 ca cũng chưa cho thấy lợi thế. Vì vậy chưa chọn “sổ nghĩa vụ” làm đóng góp đã chứng minh.

Theo người dùng làm rõ trong phiên ngày 14/12: ưu tiên **phát hiện lỗ hổng và hỗ trợ security research**. Vì vậy hướng B là ứng viên đóng góp chính: đề xuất và kiểm chứng summary/cạnh dữ liệu để khám phá tuyến mới trên repo, thay vì chỉ lọc cảnh báo đã có. Phải phân rã lỗi CVE trước để xác nhận cơ chế này giải quyết nút thắt thực tế. Hướng A là lớp kiểm chứng phụ trợ cho phát hiện mới. Multi-agent là hạ tầng điều phối; không xem số vai là luận điểm khoa học.

Thứ tự đầu ra nghiên cứu: (1) ứng viên mới ngoài baseline, (2) tuyến và điều kiện kích hoạt, (3) bằng chứng hoặc phép tái hiện cô lập khi khả thi, (4) cơ chế gây lỗi và ảnh hưởng, (5) phân tích bản vá/biến thể trong nhiệm vụ riêng có khai báo nguồn thông tin. Báo số lỗi thật bổ sung và chi phí cho mỗi lỗi thật; FP là ràng buộc, không phải mục tiêu duy nhất.
