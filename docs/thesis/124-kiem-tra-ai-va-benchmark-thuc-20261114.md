# Kiểm tra AI và benchmark thực ngày 14/11/2026

## Phạm vi

Bộ dữ liệu OWASP Benchmark Python gồm 1.230 tệp, phiên bản `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`. Aegis quét trên bản sao kiểm tra tính toàn vẹn, không thay đổi bộ dữ liệu gốc. Kết quả quét tĩnh có 1.057 cảnh báo. Theo phạm vi các nhóm có nhãn được bộ chấm hỗ trợ: TP 208, FP 201, FN 244, precision 50,86%, recall 46,02%, F1 48,32%. Có 535 cảnh báo ngoài nhóm được chấm; không coi chúng là đúng hoặc sai khi chưa có nhãn tương ứng. Đây là kết quả của Aegis tĩnh có tích hợp Semgrep, chưa phải kết quả kết hợp AI, AgentGG và Shannon.

Lượt quét tĩnh chạy từ phiên bản Aegis `2e52eea`. Graph dùng phần sửa giao tiếp mô hình tương ứng `e734ec2`; việc bổ sung chức năng tiếp tục checkpoint sau đó không thay đổi tiến trình graph đang chạy. Phải giữ thông tin này khi báo cáo để không nhầm phiên bản bộ quét với phiên bản bộ dữ liệu.

## Lỗi AI đã sửa

Máy chủ mô hình từ chối một số yêu cầu vì thông điệp `system` được đưa vào sau hội thoại hoặc kết quả công cụ. Lỗi kéo theo việc thử các mô hình dự phòng mà khóa hiện tại không có quyền truy cập. Đã sửa để hợp nhất chỉ dẫn vào thông điệp `system` đầu tiên, giữ nguyên thứ tự hội thoại và kết quả công cụ; cũng sửa đường yêu cầu JSON dự phòng.

Chạy thực cùng năm cảnh báo trước và sau sửa, mỗi lượt dùng một bộ nhớ đệm mới: trước sửa có 55 lượt gọi lỗi, một cảnh báo không áp dụng kết quả, tổng thời gian 202,5 giây; sau sửa có 0 lượt gọi lỗi, cả năm có kết quả áp dụng, tổng thời gian 120,6 giây. Bộ nhớ đệm mới ngăn dùng lại kết quả từ lượt trước, nhưng vẫn có thể được dùng trong chính lượt đó. Đây là kiểm tra độ ổn định trên mẫu nhỏ, không chứng minh chất lượng phân loại hay chi phí đã cải thiện. Lượng token đầu vào lần lượt 201.739 và 233.301; không có căn cứ nói sửa lỗi giúp giảm token.

Bộ kiểm thử tự động: 567 đạt, 2 bỏ qua, với cấu hình mô hình giả dành riêng cho kiểm thử đơn vị. Kết quả này không thay thế các lượt chạy thật nêu trên.

## Chấm toàn bộ

Graph AI chạy thật trên toàn bộ 1.057 cảnh báo của lần quét nói trên, với checkpoint và thống kê token. AgentGG chạy riêng trên cùng bản sao, sử dụng các tác nhân SAST được chọn. Các lượt này đang chạy khi viết tài liệu; chưa lấy kết quả dở dang làm điểm cuối. Shannon kiểm thử động ứng dụng thử nghiệm nội bộ cần một lượt chạy hoàn tất riêng. Chỉ so sánh điểm sau khi từng lượt hoàn thành, lưu phiên bản mã, dữ liệu, cấu hình, trường hợp lỗi và thời gian; không coi kết quả của AgentGG hoặc Shannon là nhãn chuẩn.

Ngày 15/11, máy khởi động lại và sau đó ổ C thiếu chỗ, nên lượt graph phải tiếp tục từ checkpoint nhiều lần. Trước khi chạy tiếp đã đối chiếu mã băm của cả 1.230 tệp với bản sao ban đầu. Các lần tiếp tục dùng lại phần kết quả thành công, chạy lại ca lỗi và dùng mã graph `e734ec2`; lần tiếp tục thứ hai giảm số luồng từ 4 xuống 3 để hạn chế tài nguyên. Do thay đổi độ song song và có ngắt quãng, không dùng riêng thời gian của lần cuối làm thời gian toàn bộ; cần cộng và mô tả từng lần.

Khi chạy lại graph trên cùng báo cáo và cùng mã nguồn, dùng `--resume <đường-dẫn-checkpoint.jsonl> --retry-failed` cùng các tham số ban đầu. Cờ này giữ kết quả thành công và chạy lại các cảnh báo có `llm_failed`. Checkpoint lưu từng lần thử; báo cáo cuối lấy lần ghi gần nhất cho mỗi cảnh báo. Không trộn checkpoint giữa những bộ dữ liệu, cấu hình hay phiên bản mã khác nhau. Thống kê tài nguyên của một lần tiếp tục chỉ tính các lệnh gọi trong lần đó, cần cộng các lần chạy khi báo chi phí toàn bộ.

## Giới hạn mặc định của AgentGG

AgentGG mặc định giới hạn 300 tệp ứng viên cho mỗi tác nhân và 250 batch cho toàn lượt. Vì vậy, chạy không truyền giới hạn không đồng nghĩa với quét hết. Lần thử ban đầu bị giới hạn này; đã dừng và tiếp tục từ dữ liệu đã xử lý với `--no-max-files-per-agent --no-max-batches`. Hàng đợi mới ghi nhận 926 batch còn lại tại thời điểm tiếp tục; kết quả chưa hoàn tất. Lượt này chọn bốn tác nhân SAST cục bộ, bỏ recon, giới hạn sáu lượt cho mỗi tác nhân và giữ bước kiểm chứng: đây là phạm vi cụ thể của thí nghiệm, không phải toàn bộ kho tác nhân AgentGG.

Để yêu cầu cùng phạm vi qua bộ điều phối, đặt `agentgg_full_coverage=true` và chọn `agentgg_timeout_sec` đủ lớn; với `scripts/self_scan.py` hoặc `scripts/run_enterprise_owasp_full.py`, dùng `--agentgg-full-coverage` cùng `--agentgg-timeout`. Tùy chọn này yêu cầu xét tất cả tệp phù hợp với tác nhân đã chọn, không tự bảo đảm mọi ngôn ngữ hoặc loại lỗ hổng đều được bao phủ. Phải đọc kết quả thực tế, lỗi, tệp đã quét và trạng thái hoàn tất trước khi tính điểm.

Sau khi AgentGG hoàn tất, dùng `scripts/score_agentgg_owasp.py` với `--agentgg-result` trỏ tới `aegis_result.json`, `--baseline-summary` trỏ tới `owasp_score_summary.json` của Aegis, `--expected-results` trỏ tới CSV nhãn và `--output-dir` là thư mục lưu điểm. Công cụ từ chối chấm nếu có batch thất bại, không yêu cầu xét toàn bộ tệp ứng viên hoặc số tệp xác nhận khác đối chứng. Số tệp bằng nhau chưa chứng minh hai tập tệp giống nhau, nên vẫn phải đối chiếu phiên bản dữ liệu. Tên loại lỗ hổng được quy đổi bằng `map_family`; báo cáo thống kê các loại không thuộc phạm vi đối chứng để kiểm tra thủ công. Kết quả AgentGG tự đánh dấu sai vẫn được giữ trong phép chấm `all`, vì nhận định đó không phải nhãn chuẩn. Chỉ so sánh công bằng khi cùng bộ dữ liệu, nhãn và phạm vi; việc quy đổi tên cũng cần được kiểm tra.
