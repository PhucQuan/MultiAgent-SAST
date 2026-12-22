# Tác tử rà soát bảo mật liên tục trong CI

## Hiện trạng

Aegis đã có bộ lập kế hoạch chọn hành động theo trạng thái, cơ chế lưu và nạp phiên, và mẫu GitHub Actions chạy khi có `push` hoặc pull request. Giao diện cũng lưu quyết định của người duyệt theo mã nhận diện cảnh báo. Mã nhận diện hiện gồm dự án, tệp, dòng và luật, nên thêm dòng phía trên có thể làm một cảnh báo cũ xuất hiện với mã mới. [Bộ lập kế hoạch](../../aegis/autonomous/planner.py#L62) · [Lưu phiên](../../aegis/autonomous/engine.py#L726) · [Mẫu CI](../../aegis/ci/gitbot.py#L171) · [Mã nhận diện hiện tại](../../aegis/web/server.py#L181)

## Luồng đề xuất cho kho mã do nhóm quản lý

1. Khi có pull request, CI tạo một lượt rà soát theo cặp commit gốc và commit mới. Bộ quét tĩnh lấy cảnh báo ở phần mã thay đổi. Tác tử có thể đọc thêm tệp liên quan trong cùng phiên bản để đối chiếu ngữ cảnh. Chạy kiểm tra toàn kho định kỳ để xử lý các phần ngoài phạm vi của từng pull request.
2. Với mỗi cảnh báo được chọn, tác tử ghi một câu hỏi còn bỏ ngỏ và chọn cách kiểm tra tiếp. Các thao tác gồm đọc đoạn mã tại vị trí được báo, đọc hàm được gọi hoặc hàm dùng chung, đối chiếu bằng chứng với cảnh báo ở lần quét trước, và chuyển ca thiếu thông tin cho người duyệt. Mỗi thao tác trả về tệp, dòng và commit. Luồng này phân tích tĩnh trên bản sao mã trong CI với quyền chỉ đọc.
3. Sau lượt rà soát, lưu quyết định và bằng chứng theo phiên bản. Dùng vị trí trong hàm và đặc điểm của biểu thức được báo để đối chiếu cùng một cảnh báo khi số dòng dịch chuyển. Khi việc đối chiếu mơ hồ hoặc đoạn mã làm căn cứ đã thay đổi, giữ ca ở trạng thái cần xem lại. Lần quét bị lỗi hoặc thiếu phạm vi giữ nguyên trạng thái của các ca chưa kiểm tra được.
4. CI trả bản tóm tắt để người duyệt xem lỗi mới, cảnh báo đã có và các ca đang chờ. Mỗi mục cho thấy quyết định của tác tử, đoạn mã dẫn đến quyết định đó và điều còn thiếu. Người duyệt xác nhận kết luận và quyết định xử lý tiếp.

Ví dụ, nếu bộ quét đánh dấu một câu SQL dùng f-string, tác tử cần đặt câu hỏi “giá trị được nội suy nhận từ đâu?”, mở phần khai báo hoặc nơi gán giá trị, rồi đối chiếu với vị trí tạo SQL. Nếu chỉ thấy điểm gọi và chưa xác định được giá trị, tác tử ghi rõ bằng chứng còn thiếu để người duyệt tiếp tục. [Ca báo nhầm SQL từ Langflow](157-case-study-langflow.md)

## Phần nghiên cứu

**Khi mã thay đổi qua nhiều commit, tác tử được chọn bước đọc và dùng kết quả rà soát ở lần trước có phát hiện nhiều lỗi được người duyệt xác nhận hơn trong cùng ngân sách không?**

- Dùng cùng bộ dò, mô hình, phiên bản mã và giới hạn token. So sánh quy trình đọc ngữ cảnh cố định, tác tử chọn bước đọc, và tác tử chọn bước đọc có dùng lịch sử rà soát.
- Đánh giá trên chuỗi commit có nhãn độc lập ở các kho thử của nhóm. Chuỗi cần có thay đổi bình thường, thay đổi đưa lỗi vào, sửa lỗi và thay đổi chỉ dịch vị trí dòng. Các cấu hình chỉ nhận những commit đã xuất hiện đến thời điểm quét.
- Đo tỷ lệ lỗi thật được phát hiện kể từ commit đưa lỗi vào, số commit chậm trước khi báo, số báo nhầm mới, số cảnh báo bị lặp khi dịch dòng và lượng cảnh báo người duyệt cần đọc. Ghi riêng ca chưa đủ bằng chứng và lượt bị lỗi. [Phép đo cơ sở theo cặp trước và sau vá](158-phan-biet-truoc-sau-va.md)

## Mốc trình diễn đầu tiên

Chọn một kho Python của nhóm, vì phân tích liên tệp đã có nền tảng. Chạy lại một chuỗi commit đã gán nhãn và hiển thị kết quả sau từng lần chạy. Màn trình diễn đạt yêu cầu khi thấy tác tử chọn bước đọc phù hợp với câu hỏi còn thiếu, cảnh báo cũ được nhận ra sau khi dịch dòng, ca chưa đủ bằng chứng vẫn hiển thị, và kết luận được rà lại khi phần mã liên quan thay đổi. Dùng cùng chuỗi commit để đo phương án đọc ngữ cảnh cố định trước khi mở rộng sang Java.
