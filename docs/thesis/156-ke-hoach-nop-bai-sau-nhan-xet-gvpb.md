# Kế hoạch nộp bài sau bản tóm tắt nhận xét GVPB (20/12/2026)

Hạn nộp các hạng mục còn lại: **31/12/2026**. Báo cáo phản biện: 04/01/2027. Hội đồng: 18/01/2027.

Tài liệu này đối chiếu bản tóm tắt của hệ thống với tình trạng thật của repo (kiểm tra ngày 20/12), rồi liệt kê việc cần làm theo thứ tự ưu tiên.

## 1. Những điểm bản tóm tắt nêu đúng và cần xử lý trước

| # | Vấn đề | Kiểm tra thực tế ngày 20/12 | Cách xử lý |
|---|---|---|---|
| A | Chưa nộp link repo | Kiểm tra lại ngày 20/12: repo `PhucQuan/MultiAgent-SAST` đang **public**, xem được trang Actions khi chưa đăng nhập. Lần kiểm tra trước kết luận private là nhầm, do API trả 404 ở lần gọi đó. Vấn đề thật là chưa gửi link | Gửi link repo trong hồ sơ. Trước khi gửi, xử lý mục B vì repo đã public |
| B | Dữ liệu VCNAPP nằm trong repo | Thư mục minh chứng VCNAPP (job JSON, bảng bản vá, tóm tắt báo cáo) **đã được commit**. Không có mã nguồn, nhưng có đường dẫn tệp và thông điệp quét của hệ thống VCNAPP | Repo đang public nên dữ liệu này **đang lộ**. Cần quyết định ngay: gỡ khỏi lịch sử git (viết lại lịch sử, force push), hoặc tạm chuyển repo về private và mời GVHD/GVPB làm collaborator |
| C | 124/164 commit mang tên tác giả `test` | Git trên máy nhóm trưởng vẫn đặt tên `test`, kể cả các commit tháng 12 | Đặt lại `user.name` và `user.email` ngay. Trong hạng mục repository, ghi rõ commit `test` là của ai (đã ghi một phần) |
| D | Tuần 1 và 2 dùng chung một tệp; tuần 9, 11, 12 mất tệp | Repo có bản Markdown và DOCX của báo cáo tuần 7, 8, 9 trong thư mục nộp bài. Chưa thấy bản tuần 11 và 12 | Nộp lại tệp tuần 9 từ repo. Soạn lại tuần 11 và 12 từ lịch sử commit cùng tài liệu 152–155. Tuần 1–2: tách thành hai tệp, hoặc giải thích rằng hai tuần nộp chung một báo cáo tháng 9 |
| E | Con số "317/317 unit test" | Con số này là của phiên bản cũ (tài liệu 100). Mã phiên bản cũ đã gỡ khỏi `main` và lưu ở thẻ `legacy-truoc-don-dep`. Hiện `tests_v3` có **137 test** | Trong mọi tài liệu nộp, dùng số hiện tại: 137 test và kết quả chạy thật. Nói rõ 317 là của bản cũ |
| F | Báo cáo tuần 7–8 dài, có trích dẫn, nhưng khai không dùng AI | Nhật ký AI hiện chỉ có từ 15/11 đến 28/11 (106 prompt) | Khai trung thực: bổ sung vào AI Usage Log những công cụ đã dùng ở tuần 7–8, kể cả khi không còn prompt gốc. Hội đồng chắc chắn sẽ hỏi câu này; nói thật an toàn hơn giữ nguyên |
| G | Phân công có tên Tuệ, trong khi đề tài trên hệ thống chỉ có 2 thành viên | Lịch sử commit có tài khoản `tuenguyen` và tên Nguyen Le Duc Tue | Bảng phân công chỉ ghi 2 thành viên chính thức. Phần việc của Tuệ, nếu nhắc tới, ghi là cộng tác viên kèm lý do |

## 2. Tình trạng 11 hạng mục chưa nộp

Mỗi hạng mục đã có bản nháp trong thư mục nộp bài (viết ngày 07/12). Sản phẩm đã thay đổi nhiều sau ngày đó, nên phải cập nhật lại.

| Hạng mục | Bản nháp | Còn thiếu thật | Ai làm |
|---|---|---|---|
| Phân công công việc | có | Bỏ tên ngoài nhóm hoặc ghi rõ vai trò cộng tác; thêm link commit/PR cho từng việc | Nhóm |
| Link repository | có | Xử lý A, B, C ở trên; sửa số commit (164) và số test (137) | Nhóm trưởng (quyền repo) |
| AI Usage Log | có (15/11–28/11) | Bổ sung giai đoạn trước 15/11 và từ 28/11 đến nay; xử lý F | Nhóm |
| SRS/SDD | có (129 dòng) | Cập nhật các thành phần mới: đồ thị tiến trình, dashboard, giới hạn upload, chế độ agent tự trị. Dùng lại các sơ đồ đã vẽ lại ngày 18/12 | Có thể soạn tự động từ tài liệu 150 và 155 |
| Phân tích tĩnh, quét secret, coding convention | có, kèm báo cáo ruff/eslint | Chạy lại ruff, eslint, gitleaks trên mã hiện tại; lấy log CI | Chạy được trên máy |
| Kiểm thử | có | Cập nhật số test 137 và độ phủ mới; danh sách defect (D13 "chưa có lịch sử CI" vẫn mở) | Chạy được trên máy |
| Pipeline CI/CD | có tệp `ci.yml` | Lịch sử có 56 lượt chạy, nhưng các lượt gần nhất **đỏ**: lint hỏng do lỗi sắp xếp import (đã sửa trên máy), job test 3.12 hỏng (đang tìm nguyên nhân). Cần làm CI xanh lại rồi mới chụp tab Actions. Môi trường triển khai trực tuyến vẫn chưa có | Nhóm trưởng mở GitHub Actions; quyết định triển khai hay quay video |
| Thực nghiệm người dùng | khung kịch bản | **Chưa có dữ liệu.** Đây là phần không thể soạn thay: cần người thật làm tác vụ và điền phiếu (SUS) | Nhóm, cần ≥ 5 người trong tuần 21–27/12 |
| Kiểm tra trùng lặp | danh mục tham khảo | Báo cáo trùng lặp do khoa cấp; bổ sung ngày truy cập và đánh dấu tài liệu ngoại ngữ | Nhóm, theo quy trình khoa |
| Kết quả nổi bật | có (10 dòng) | Bản thảo bài RAIDS 2027 (tài liệu 140–149) và minh chứng đã gửi, nếu có | Nhóm |
| Báo cáo cuối | tiểu luận v2 (120 trang, cập nhật 18/12) | Thêm hạn chế "API chưa có xác thực" (tài liệu 155) và phần Java (mục 3 dưới đây); xuất PDF | Nhóm duyệt; chỉnh văn bản được |

## 3. Câu hỏi hội đồng dự kiến và hướng trả lời có bằng chứng

1. **"Chạy lại số liệu tuần 10 thế nào?"** Trả lời bằng cách chạy lại trước mặt hội đồng: lệnh trong `CACH-KIEM-TRA.md` và `tai-lap-so-lieu.py` ở thư mục minh chứng. Phải chạy thử trọn bộ trên máy sạch trước buổi bảo vệ.
2. **"Java báo nhầm cao (SQLi 70%, path traversal 74,5%)?"** Thừa nhận đây là giới hạn đã biết: taint Java chỉ chạy trong phạm vi một phương thức, và đã có thêm ngữ cảnh callee. Phạm vi tuyên bố chỉ nên giữ ở mức "Python là trọng tâm, Java là thử nghiệm".
3. **"Aegis-SAST, MultiAgentSAST và Core v2 là một hay nhiều?"** Sản phẩm bàn giao là gói `aegis/` (v3) cùng dashboard. MultiAgentSAST là tên repo. Core v2 là phiên bản trước, lưu ở thẻ `legacy-truoc-don-dep`.
4. **"Chấm CVE theo cách nào?"** Chấm theo vị trí bản vá (tài liệu 132). Phần Java chưa chạy trên CVE vì mỗi dự án quét mất 15–40 phút.
5. **"Có dùng AI khi viết không?"** Trả lời theo AI Usage Log đã bổ sung ở mục F.

## 4. Lịch đề xuất (20/12 → 31/12)

| Ngày | Việc |
|---|---|
| 20–21/12 | Xử lý A, B, C (quyền repo, dữ liệu VCNAPP, tên git). Nộp lại báo cáo tuần 9, 11, 12 |
| 21–23/12 | Chạy lại ruff, eslint, gitleaks, pytest kèm độ phủ; lấy lịch sử CI; cập nhật hạng mục 08, 09, 10 |
| 21–27/12 | Thực nghiệm người dùng (≥ 5 người, kịch bản sẵn trong hạng mục 11) |
| 24–26/12 | Cập nhật SRS/SDD, phân công, AI log, kết quả nổi bật |
| 27–29/12 | Chốt báo cáo cuối; gửi khoa kiểm tra trùng lặp |
| 30–31/12 | Nộp toàn bộ lên hệ thống (mỗi tệp tối đa 5 MB) |
