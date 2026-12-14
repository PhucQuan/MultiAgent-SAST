# Kế hoạch hoàn thiện Aegis-SAST thành hệ thống kiểm toán mã tự trị

Ngày lập 13/12/2026. “Multi agent anonymous” trong yêu cầu được hiểu là **multi-agent autonomous**, các tác tử tự lập kế hoạch và điều tra trong phạm vi dự án được cấp. Nếu “anonymous” có nghĩa là ẩn danh người dùng hoặc dữ liệu, phần riêng tư ở mục 6 vẫn là yêu cầu áp dụng.

Đính chính sau khi đọc đầy đủ phần nhiều tác tử. Aegis **đã có hệ thống kiểm toán tự trị chạy được**, gồm điều phối theo mục tiêu, lập kế hoạch bằng LLM có phương án dự phòng, tác tử điều tra song song, tác tử khám phá theo chỉ dẫn, đồ thị tri thức, chia sẻ bằng chứng, sổ độ phủ, lưu phiên, hội thoại để chạy tiếp và tích hợp báo cáo vào kho quét chung. Các mục triển khai dưới đây là nâng cấp chất lượng và kiểm chứng các năng lực có sẵn.

### Bằng chứng triển khai đã đối chiếu

| Năng lực đang có | Vị trí trong mã |
|---|---|
| Mục tiêu, vòng lập kế hoạch theo trạng thái, danh sách hành động có điều kiện và giới hạn bước | `aegis/autonomous/engine.py`, `planner.py` |
| Đọc tệp/hàm, tìm nơi gọi, truy vấn hàng xóm trong đồ thị, tìm trong hồ sơ tác tử khác | `aegis/autonomous/investigator.py` |
| Điều tra song song và cập nhật finding trong đồ thị | `engine.py::_worker_investigate` |
| Đọc mã để đề cử thêm ứng viên, kiểm tra vị trí và bằng chứng | `explorer.py`, `engine.py::_worker_explore` |
| Hợp nhất finding, ghi quan hệ nguồn gốc, sổ độ phủ và báo cáo | `graph.py`, `coverage.py`, `engine.py::_run_reporter_agent` |
| Xuất và khôi phục phiên, tiếp tục theo chỉ dẫn, hỏi đáp qua công cụ | `engine.py::export_session/from_session/resume`, `run_chat.py` |
| API chạy/dừng/chat, lưu kết quả vào kho quét và xuất SARIF | `aegis/web/server.py`, vùng `Autonomous Multi-Agent` |
| Kiểm thử điều phối, điều tra, trích dẫn, chia sẻ bằng chứng, khôi phục và hội thoại | `tests_v3/test_autonomous.py` |

Hồ sơ `nop-bai/minh-chung/tac-tu-dieu-tra/chay-thuc-cross-file-rce.json` ghi một lượt AI hoàn tất ngày 11/12 với một cảnh báo được hệ thống gán trạng thái confirmed. Hồ sơ `danh-gia-can-bang-n100.json` ghi phép đo 100 ca, 0 lỗi dịch vụ, FP của S1 là 11, tác tử riêng là 12 và cấu hình S1 rồi điều tra ca abstain là 9. Đây là bằng chứng đã chạy thử, còn giá trị đánh giá độc lập cần rà giao thức và nguồn dữ liệu.

## 1. Đích cuối và phạm vi

Người dùng đưa vào một kho mã Python hoặc Java. Aegis tự lập bản đồ điểm vào, xác thực, nguồn dữ liệu, điểm nguy hiểm và lời gọi liên tệp. Hệ thống kết hợp ứng viên từ phân tích tĩnh với giả thuyết do tác tử đọc mã sinh ra, điều tra theo nhu cầu, kiểm tra bằng chứng, giảm cảnh báo sai và xuất báo cáo để người kiểm toán xem lại. Với CVE đã công bố, hệ thống quét bản trước và sau vá, giải thích lỗ hổng nằm ở đâu và vì sao còn hoặc hết. Với lỗi mới, chỉ ghi nhận là phát hiện mới sau khi có xác nhận độc lập.

Ba chỉ số đầu cuối luôn báo cùng nhau là **recall lỗ hổng thật**, **số FP còn lại trên mỗi dự án** và **chi phí kiểm toán**. Không tối ưu FP bằng cách bỏ các cảnh báo mà bộ dò chưa kiểm tra được. Báo riêng độ phủ bộ dò, độ phủ trong ngân sách tác tử và lỗi do quyết định triage.

ARTEX là ví dụ về bộ điều phối nhiều tác tử theo mục tiêu và công cụ, có hồ sơ phát hiện. Aegis học cách tổ chức vòng lập kế hoạch–điều tra–kiểm chứng, rồi áp vào **kiểm toán mã nguồn** và hồ sơ đường đi tĩnh. Mã nguồn kho đối chiếu https://github.com/BaaRai/ARTEX.

## 2. Hiện trạng, khoảng trống và đóng góp

| Phần | Đang có | Khoảng trống để hoàn thiện | Đóng góp cần chứng minh |
|---|---|---|---|
| Lõi phát hiện | Semgrep, luật Aegis, Tree-sitter, tuyến taint liên tệp Python, tuyến Java trong phương thức | Kết quả các nhánh chưa cùng một giao thức, Java chưa có liên tệp, nhiều lỗi logic ngoài danh mục nguồn–đích | Tăng độ phủ ứng viên trên dự án chưa thấy |
| Tác tử tự trị | Planner, Explorer, KnowledgeGraph, Investigator, TraceStore, điều tra song song, lưu phiên và chat chạy tiếp; đã nối với quét tĩnh và kho báo cáo chung | Đo toàn bộ vòng điều phối trên CVE, kiểm tra tiêu chí dừng và giới hạn ngân sách; Explorer hiện chạy khi có chỉ dẫn mới | Tìm thêm lỗi thật sau khi bộ dò tĩnh đã quét |
| Giảm FP | LLM triage, gói bằng chứng, chính sách trích dẫn, Court và Cascade | Phân loại nhầm giữa thiếu bằng chứng và chứng minh an toàn, chưa có ablation của hội đồng trên cùng ứng viên | Giảm FP với mức mất recall được đo rõ |
| CVE | 40 CVE Python và 20 CVE Java đã chọn, dữ liệu trước/sau vá, 16 CVE Python hợp lệ trong phép đo cũ | Nhãn advisory có thể sai, một số bản vá không chứa sửa lỗi nguồn, chưa xác nhận độc lập, Java chưa có kết quả | Phân rã nguyên nhân bỏ sót và kiểm chứng trên mã thật |
| Sản phẩm | CLI, JSON, Markdown, SARIF, bảng điều khiển | Cấu hình quét sản phẩm và nghiên cứu khác nhau, cần cài đặt sạch và kiểm tra báo cáo trong CI | Một lệnh quét có hồ sơ tái lập và bằng chứng dễ xem |

Các kết quả OWASP Python cũ đã bị ảnh hưởng bởi rò rỉ nhãn ở bộ chạy. Tập đã dùng để sửa phương pháp là dữ liệu phát triển. Hiệu quả cuối cùng cần một tập giữ kín mới. Nguồn nội bộ là tài liệu 00, 04, 127, 131 và 140.

## 3. Luồng sản phẩm đích

```mermaid
flowchart LR
 A[Kho mã và phạm vi quét] --> B[Recon: AST, điểm vào, xác thực, đồ thị gọi]
 B --> C[Detector: luật, Semgrep, tuyến dữ liệu]
 B --> D[Hypothesis: nghi vấn ngoài luật]
 C --> E[Hàng đợi ứng viên có nguồn gốc và điểm ưu tiên]
 D --> E
 E --> F[Investigator: đọc mã và lần đường đi]
 F --> G[Bộ kiểm tra vị trí, chặng và bằng chứng]
 G --> H[Triage một tác tử]
 H --> I[Hội đồng chọn lọc cho ca chưa chắc]
 I --> J[Chính sách quyết định và người rà soát]
 J --> K[JSON, Markdown, SARIF và hồ sơ CVE]
```

Mỗi ứng viên có định danh ổn định, nguồn tạo, CWE giả định, tệp và dòng, điểm vào, nguồn dữ liệu, điểm nguy hiểm, các chặng, bằng chứng, trạng thái kiểm tra và chi phí. Các tác tử trao đổi qua hồ sơ này. Đồ thị tri thức là chỉ mục để tìm mã liên quan, còn kết luận chỉ dựa trên bằng chứng được thu thập và kiểm tra.

**Recon** tìm điểm vào, ranh giới xác thực, bộ định tuyến, hàm làm sạch và API nguy hiểm. **Hypothesis** đưa ra nghi vấn có cấu trúc và lý do chọn. **Investigator** truy vấn mã theo nhu cầu, ghi từng chặng và tự thử bác bỏ giả thuyết. **Skeptic/Court** đọc độc lập bằng chứng của ca khó để tìm nhánh an toàn, điều kiện chặn và sai sót trong tuyến. **Verifier** kiểm tra trích dẫn, vị trí, liên kết chặng và điều kiện làm sạch có thể chứng minh. **Reporter** giữ nguyên sự khác biệt giữa đã xác nhận, có khả năng, chưa đủ bằng chứng và đã bác bỏ.

## 4. Thứ tự triển khai và điều kiện nghiệm thu

| Giai đoạn | Việc phải làm trong mã | Điều kiện nghiệm thu |
|---|---|---|
| 1. Rà luồng đã tích hợp | Rà ánh xạ finding và evidence giữa pipeline, đồ thị, kho quét và SARIF đã có. Bổ sung cấu hình tái lập cùng phiên bản mã, luật, mô hình, lời nhắc và dữ liệu ở những chỗ còn thiếu | Quét cùng commit hai lần cho danh sách ứng viên tĩnh ổn định; báo cáo đọc được từ CLI và giao diện |
| 2. Tăng độ phủ | Phân loại ca CVE mất ở bộ dò. Sửa phân giải lời gọi, nguồn/đích theo framework và thứ tự lệnh Python. Với Java, thêm liên phương thức trong một dự án nhỏ trước khi mở rộng. Cho Hypothesis đề cử ca ngoài luật | Recall ứng viên và recall@20/40/80 tăng hoặc báo kết quả âm tính trên repo giữ kín; mọi thay đổi có ca hồi quy |
| 3. Nâng điều tra tự trị | Đo Planner và Investigator hiện có trên CVE. Rà giới hạn toàn phiên và khi chạy tiếp, tiêu chí dừng, lỗi công cụ và khả năng chia sẻ bằng chứng. Xem xét kích hoạt Explorer từ mục tiêu ban đầu sau khi đo tác động | Chạy hết ngân sách không treo; mỗi kết luận trỏ tới hồ sơ điều tra; ca thiếu bằng chứng chuyển sang cần xem xét |
| 4. Giảm FP | Triage cùng một tập ứng viên qua ba cấu hình: không lọc, một tác tử, một tác tử cộng hội đồng chọn lọc. Chỉ loại khi có bằng chứng an toàn cụ thể được kiểm tra | Báo TP, FP, FN, abstain, chi phí và FP giảm ở từng cấu hình; không dùng độ tin cậy mô hình làm chứng cứ duy nhất |
| 5. Nghiên cứu CVE | Chấm cặp trước/sau vá, đối chiếu vị trí sửa, rà lại CWE advisory, phân rã lỗi mất ở phát hiện, ngân sách, điều tra hoặc triage. Thêm oracle thực thi cho họ lỗi dựng được trong môi trường cô lập | Mỗi CVE có trạng thái hợp lệ, bằng chứng vá và hai người xác nhận ca tranh cãi; số liệu Python và Java tách riêng |
| 6. Đóng gói | Cài đặt sạch, mẫu quét, SARIF, CI, kiểm tra dữ liệu nhạy cảm trong prompt và log, tài liệu vận hành | Người khác chạy được một dự án mẫu và tái tạo bảng kết quả từ cấu hình khóa |

Hệ thống đã có cơ chế kiểm toán tự trị. Giai đoạn 1–3 tăng độ ổn định và độ phủ của cơ chế hiện tại. Giai đoạn 4–5 kiểm chứng mức giảm FP và khả năng tìm lỗ hổng thật. Giai đoạn 6 giúp người ngoài tái lập.

## 5. Giao thức nghiên cứu

Đánh giá theo **dự án**, tránh để nhiều CVE của cùng kho mã rơi vào cả tập chỉnh sửa và tập thi. Khóa luật, lời nhắc, mô hình, ngân sách và tiêu chí khớp trước lượt chạy giữ kín. Bộ dò không nhận mã CVE, nhãn chuẩn, đường dẫn bản vá hay thông điệp commit. Người chấm nhận các dữ liệu đó sau khi quét xong.

Các phép so sánh cần có: Semgrep cùng luật, Aegis tĩnh, Aegis thêm điều tra tự trị, thêm triage một tác tử, thêm hội đồng chọn lọc. Báo **candidate recall**, **recall@K**, **recall sau triage**, **precision**, **FP trên mỗi 1.000 dòng mã hoặc mỗi dự án**, **abstain**, thời gian, token và lỗi dịch vụ. Đo cả bản trước và sau vá. Kết quả trên OWASP báo riêng với CVE thật. Khoảng tin cậy lấy mẫu theo repo, còn kiểm định cặp chỉ dùng khi hai cấu hình quét đúng cùng tập.

CVE đã công bố là phép thử phát hiện và giải thích lại. Nếu hệ thống tìm nghi vấn chưa công bố, người kiểm toán xác nhận, liên hệ bên duy trì theo quy trình công bố có trách nhiệm và chỉ mô tả công khai sau khi phù hợp. Tình trạng “chưa xác minh” không được tính thành CVE mới.

## 6. Ranh giới vận hành

Mã nguồn quét là dữ liệu không tin cậy. Tác tử đọc mã và dùng các truy vấn được cấp, còn việc chạy mã mục tiêu hoặc thử đầu vào chỉ thực hiện trong môi trường cô lập của dự án được phép kiểm tra. Lưu bản ghi công cụ, giới hạn tài nguyên và tách khóa truy cập khỏi môi trường chạy mã mục tiêu. Khi dùng máy chủ mô hình bên ngoài, cấu hình xác định đoạn mã nào được gửi và log không ghi khóa hay bí mật. Báo cáo giữ các quyết định và trích dẫn để người rà soát kiểm tra lại.

## 7. Hai mốc giao hàng

**Bài EAI RAIDS 2027, hạn 01/01/2027.** Đóng gói nguyên mẫu hiện có thành một bài ngắn về phát hiện, triage có bằng chứng và phân rã mất lỗi trên CVE. Trước hạn phải có lượt ablation hợp lệ, bảng CVE được rà thủ công và bản thảo đúng định dạng. Phạm vi bài chỉ gồm các nhánh đã chạy trong cùng giao thức. Trang yêu cầu nộp bài https://raids.eai-conferences.org/2027/call-for-papers/.

**Hệ thống đầy đủ sau mốc bài.** Triển khai các giai đoạn 1–6, ưu tiên lõi Python và kiểm chứng CVE trước, sau đó nâng độ sâu Java. Hoàn tất khi người khác có thể quét một kho mã, xem đường điều tra, rà kết luận FP, tái lập chỉ số CVE và xác minh một phát hiện mới bằng chứng cứ độc lập.
