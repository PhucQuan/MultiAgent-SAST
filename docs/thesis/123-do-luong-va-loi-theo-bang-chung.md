# Đo lường AI và kiểm tra lỗi trước khi mở rộng nghiên cứu

## Nghiên cứu tham khảo

- [GraphLedger](https://conf.researchr.org/details/ase-2026/ase-2026-research-track/90/GraphLedger-Repository-Level-Vulnerability-Detection-via-Graph-Based-Compression-and) lựa chọn ngữ cảnh theo cấu trúc phụ thuộc và kiểm tra giả thuyết bằng bằng chứng. Đây là hướng liên quan trực tiếp đến việc làm cho một cảnh báo có thể kiểm tra lại; phần đo token ở thay đổi này không phải triển khai lại GraphLedger.
- [Argus](https://arxiv.org/abs/2604.06633) kết hợp các agent, tri thức và công cụ phân tích tĩnh trong quá trình tìm luồng dữ liệu. Bài học cho Aegis là cần đo riêng từng bước và chất lượng kết quả của công cụ, thay vì chỉ đếm số tác tử.
- [VulTrial](https://arxiv.org/abs/2505.10961) nghiên cứu các vai trò và số vòng thảo luận. Trước khi tăng số vòng, Aegis cần đo được lỗi mô hình, token và tác động tới cảnh báo thật trên cùng tập dữ liệu.

Không dùng ba tài liệu này để khẳng định phương pháp của Aegis đã mới, hiệu quả hơn hoặc có precision tuyệt đối.

## Vấn đề trong phiên bản trước

- Kết quả triage có thể ghi `input_tokens=0`, `output_tokens=0`, `api_calls=0` dù đã gọi mô hình; con số 0 không chứng minh miễn phí.
- Số liệu tổng trong client là dùng chung; không đủ để phân biệt chi phí từng cảnh báo khi chạy nhiều worker.
- `GraphState.tokens_used` không được cập nhật theo usage thực, nên điều kiện dừng vòng bổ sung không phản ánh lượng token nhà cung cấp đã báo.
- Lỗi `structured_output_failed` không phân biệt được lỗi provider, JSON không hợp lệ và dữ liệu không khớp schema.

## Thay đổi đã triển khai

1. Thu usage theo từng finding bằng context riêng, có khóa khi cập nhật; không trộn số liệu của các worker.
2. Ghi `api_calls` là số lần thử gọi provider, `failed_calls`, input/output token được provider báo, `cache_hits`, danh sách mô hình và số liệu theo bước graph.
3. Ghi `usage_status`: `complete`, `partial`, `unavailable`, `cache_only` hoặc `not_used`. Khi thiếu usage hoặc có lần gọi thất bại, token là **tổng phần đã biết**, không phải kết luận về toàn bộ chi phí.
4. Ghi các nhóm lỗi cấu trúc theo bước (`provider_error`, `invalid_json`, `schema_invalid`, `truncated`) mà không ghi nguyên prompt, câu trả lời hay khóa API.
5. Đồng bộ token input + output đã được báo vào `GraphState`; sau validator, không mở thêm vòng điều tra khi tổng đã biết chạm ngưỡng cấu hình hoặc usage của các lần gọi không đầy đủ.
6. Gắn thông tin usage vào `triage` của cảnh báo đã hợp nhất để API có thể trả về theo từng cảnh báo. Giao diện web chưa có phần hiển thị riêng cho các số liệu này.

Đây là **trần mềm cho vòng điều tra bổ sung**, không phải giới hạn tiền hoặc token cứng: một yêu cầu có thể vượt ngưỡng trước khi có response, thông tin usage có thể thiếu, và các bước cần thiết khác vẫn có thể gọi model. Chưa tính giá tiền vì chưa có bảng giá đáng tin cậy cho provider. Lỗi AI vẫn không được áp vào đầu ra chính.

## Cách đánh giá sau khi hoàn thiện

Trên cùng tập finding đã gắn nhãn và cùng phiên bản mã, so sánh Aegis gốc, AI không có evidence, AI có evidence và AI có evidence + validator. Ghi FP, lỗi thật bị ẩn, ca cần người xem, lỗi theo từng bước, tổng token đã biết, số response thiếu usage, cache hit và thời gian. Ghi rõ điều kiện cache, ngân sách và model; không tính lượt AI lỗi như verdict hợp lệ. Chạy AgentGG và Shannon theo phạm vi riêng và không mặc định kết quả của chúng là nhãn đúng.

Thay đổi này mới được kiểm thử tự động với provider giả lập; bộ kiểm thử `tests` và `ai/tests` có 566 bài đạt, 2 bài bỏ qua. Chưa chạy lại benchmark hay đưa ra kết luận là phát hiện tốt hơn.
