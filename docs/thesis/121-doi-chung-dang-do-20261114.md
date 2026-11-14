# Kết quả đối chứng và trạng thái lượt chạy ngày 14/11/2026

## Kết luận

Chưa hoàn tất phép chấm toàn hệ thống. Lượt multi-agent graph, AgentGG và Shannon bị dừng để tránh làm đầy ổ C: dung lượng trống giảm xuống khoảng 0,25 GB khi Windows tăng tệp nhớ ảo. Sau khi chuyển bộ phụ thuộc dashboard tạm sang ổ D, ổ C còn khoảng 0,8 GB. Đây vẫn là mức không đủ an toàn để tiếp tục một lượt chạy nhiều giờ.

Sau đó đã dọn bộ đệm npm, ba tệp crash WSL cũ và bộ cài cập nhật Docker đã dùng; các mã nguồn và artifact được giữ lại. Graph được tiếp tục từ 32 kết quả thành công với hai worker; năm lượt báo lỗi được đưa vào hàng chạy lại. Các con số tiến độ bên dưới là trạng thái tại lần dừng đầu, không phải kết quả cuối.

Đã phát hiện lượt graph ban đầu ghi nhầm commit `493e09b` của Aegis vào trường commit của dữ liệu. Lượt đó không được dùng làm kết quả cuối. Đã xác minh dữ liệu OWASP có commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`, thư mục mục tiêu sạch và snapshot có integrity `verified`, sau đó khởi động lượt graph mới với commit dữ liệu đúng. Commit Aegis và commit dữ liệu là hai thông tin khác nhau.

Đã chấm được một đối chứng tĩnh Aegis và Semgrep trong **bốn họ lỗi**, không phải điểm của toàn bộ hệ thống. Chưa được dùng đối chứng này để khẳng định Aegis tốt hơn mọi cấu hình Semgrep hoặc AI đã cải thiện độ chính xác.

## Phạm vi đối chứng đã hoàn tất

- Dữ liệu: OWASP Benchmark Python, 1.230 tệp; bốn họ `COMMAND_INJECTION`, `PATH_TRAVERSAL`, `INSECURE_DESERIALIZATION`, `SQL_INJECTION`, với 258 ca có nhãn thuộc bốn họ đó.
- Aegis: dùng báo cáo của lượt ngày 13/11 tại commit `493e09b`; nhánh đang chạy là `79db916`. Không có thay đổi trong `aegis_sast/` và `rules/semgrep-oss-full/` giữa hai commit này. Báo cáo Aegis có dùng Semgrep bridge.
- Semgrep: chạy ngày 14/11, bốn bộ quy tắc cộng đồng được chọn trong script, một worker. Vì Aegis dùng Semgrep bridge và các bộ quy tắc không giống nhau, đây là đối chứng giữa **hai cấu hình cụ thể**, không đo hai công cụ hoàn toàn độc lập.
- Đã đối chiếu SHA-256 từng tệp `.py`: 1.230/1.230 tệp trong snapshot Aegis trùng nội dung với dữ liệu dùng cho Semgrep. Snapshot của lượt Aegis trước đó không atomic.
- Kết quả chỉ tính `within_labeled_category`; 280 cảnh báo Aegis ngoài nhóm chưa có nhãn không được tự coi là FP.

| Cấu hình | TP | FP trong nhóm | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Aegis có Semgrep bridge | 70 | 68 | 31 | 50,72% | 69,31% | 58,58% |
| Semgrep, bốn bộ quy tắc được chọn | 27 | 14 | 74 | 65,85% | 26,73% | 38,03% |

Trong phạm vi này, Aegis tìm được nhiều ca dương tính hơn nhưng có nhiều FP hơn; Semgrep có precision cao hơn. Không suy rộng kết luận ra 14 họ của lượt Aegis cũ hoặc mọi bộ quy tắc Semgrep.

| Họ lỗi | Aegis TP / FP / FN | Semgrep TP / FP / FN |
|---|---:|---:|
| Command injection | 13 / 7 / 0 | 2 / 0 / 11 |
| Path traversal | 34 / 49 / 31 | 2 / 2 / 63 |
| Insecure deserialization | 18 / 12 / 0 | 18 / 12 / 0 |
| SQL injection | 5 / 0 / 0 | 5 / 0 / 0 |

Các giá trị FP trong bảng chỉ thuộc nhóm có nhãn tương ứng; 280 cảnh báo path traversal ngoài nhóm được để riêng.

## Các lượt chưa hoàn tất

- **Multi-agent graph:** đã ghi checkpoint cho 37/1.057 cảnh báo của báo cáo Aegis; trong đó 5 lượt báo lỗi AI. Chạy `active` với bốn worker, có gắn công cụ đọc mã trên snapshot. Chưa có overlay hoặc điểm cuối; phải xử lý lại các lượt lỗi trước khi kết luận. Một kết quả có thể mang trạng thái AI ngay cả khi `llm_failed=true`, vì vậy không được xem các lượt lỗi là phân tích thành công.
- **AgentGG:** quét snapshot OWASP, bốn tác tử SAST, không giới hạn số lô, tối đa sáu lượt mỗi tác tử, hai tác tử đồng thời. Trước khi bị ngắt, thống kê ghi 3.195.654 token đầu vào, 62.566 token đầu ra và 82 lần gọi; chưa biết chi phí thực. Chưa có báo cáo tổng hợp và không có cơ sở chấm độ bao phủ hay điểm.
- **Shannon:** thử nối lại lượt cũ nhưng lượt cũ đã ở trạng thái lỗi; đã mở lượt mới trên bản sao dashboard trong Docker. Lượt mới bị ngắt khi đang ở bước khảo sát đầu, chưa có báo cáo cuối. Không dùng Shannon làm nhãn cho benchmark OWASP chỉ có mã nguồn.

## Artifact cục bộ và khôi phục

Các artifact sau nằm trong thư mục bản làm việc `scratch/bao-cao-de-hieu-worktree/` trên máy chạy; thư mục `reports/` không được đưa lên Git:

- `reports/benchmark/full_graph_20261114/checkpoint.jsonl`: kết quả từng cảnh báo đã chạy. Khi tiếp tục, dùng tùy chọn `--resume` của `scripts/run_ai_multiagent_benchmark.py`; trước hết lọc bỏ các dòng `llm_failed=true` để chạy lại chúng, tránh coi lỗi là thành công.
- `reports/benchmark/full_graph_verified_20261114/`: lượt graph mới với commit dữ liệu đúng; checkpoint của lượt cũ chỉ giữ để điều tra, không gộp vào kết quả chấm chính thức.
- `reports/benchmark/full_agentgg_20261114/state/`: trạng thái và thống kê AgentGG. Kiểm tra khả năng tiếp tục của AgentGG với cùng thư mục đầu ra; không giả định báo cáo đã hoàn chỉnh.
- `reports/benchmark/full_semgrep_20261114/score_raw/`: kết quả Semgrep cho bốn họ.
- `reports/benchmark/core_same_four_20261114/`: điểm Aegis trên cùng bốn họ.
- Shannon lưu workspace `aegis-dashboard-20261114-full` trong môi trường Ubuntu. Trước khi chạy lại, kiểm tra trạng thái workflow và URL ứng dụng; nếu không tiếp tục được, tạo lượt mới và giữ lại log cũ.

Trước khi tiếp tục, cần giải phóng đủ dung lượng ổ C, xác minh Docker và mô hình AI hoạt động, theo dõi token và giữ các công cụ tách trạng thái lỗi. Lượt full graph dự kiến mất nhiều giờ với bốn worker; không thay đổi mã giữa chừng nếu muốn kết quả có thể tái lập.
