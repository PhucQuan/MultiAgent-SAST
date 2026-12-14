# Nghĩa vụ bằng chứng: hiện thực và khoảng trống nghiên cứu

Ngày 14/12/2026. Tài liệu này cập nhật phần đề xuất trong 142–144 sau khi thêm mã thực thi. Đây là một cơ chế thử nghiệm có thể bật/tắt; chưa có kết quả xác nhận hiệu quả trên tập giữ kín.

## 1. Công trình gần và điều không được coi là mới

| Nguồn đã đọc trang gốc | Nội dung đã có ở công trình đó | Hệ quả đối với Aegis |
|---|---|---|
| [IRIS](https://arxiv.org/abs/2405.17238), tóm tắt phiên bản 2025 | Kết hợp LLM và phân tích tĩnh cho suy luận toàn kho, suy diễn đặc tả taint và phân tích ngữ cảnh | SAST + LLM hoặc phân tích toàn repo không tự tạo tính mới |
| [VulAgent](https://aclanthology.org/2026.findings-acl.928/), tóm tắt ACL 2026 | Nhiều tác tử tạo giả thuyết với điều kiện kích hoạt và đường đi, xác minh bằng ngữ cảnh dự án | “Tạo rồi kiểm chứng giả thuyết” có tiền lệ rất gần |
| [OWASP Xpsd](https://owasp.org/projects/xpsd), mô tả chính thức | ReAct theo finding, truy vấn mã chỉ đọc, ngân sách, câu hỏi rẻ trước, chặn gọi trùng và phiên phản biện | ReAct + ngân sách + reviewer + tránh trùng đều có tiền lệ |

Mức khảo sát hiện tại là tóm tắt và mô tả dự án; cần đọc toàn bài và đối chiếu mã trước khi kết luận điểm khác biệt thuật toán. Không được suy “nguồn không nhắc tới” thành “nguồn không có”. Các bài này dùng dữ liệu khác nhau nên không so trực tiếp số điểm với Aegis.

## 2. Giả thuyết khác biệt để kiểm chứng

Điều phối câu hỏi bằng chứng còn thiếu dưới ngân sách: lưu từng nghĩa vụ, ưu tiên nghĩa vụ chưa có trích dẫn, luân chuyển khi công cụ không giải được, chọn skill theo trạng thái và đo tiến triển từng công cụ. Đánh giá đồng thời chất lượng phân loại, số câu hỏi còn mở, trích dẫn không hợp lệ và chi phí. Giá trị khoa học phụ thuộc kết quả so với ReAct và các phương pháp gần; đây chưa phải tuyên bố một khoảng trống chưa ai nghiên cứu.

Một hướng hẹp có thể bảo vệ hơn là nghiên cứu thực nghiệm về **mức cải thiện triage và chi phí của điều phối bằng trạng thái nghĩa vụ**, thay vì tuyên bố thuật toán tự tìm zero-day tổng quát. Chặn gọi trùng là đối chứng riêng vì nguồn khác cũng có cơ chế này.

## 3. Mã đã triển khai

`aegis/autonomous/obligations.py` thêm ObligationLedger gồm source, reachability, sink, mitigation và impact. Mỗi nhận định có giải thích và ref; chỉ chấp nhận ref nằm trong gói bằng chứng hiện có. Cập nhật không hợp lệ được ghi lịch sử. Đổi nhận định được giữ dấu vết; nghĩa vụ chưa trả lời không tự chuyển thành an toàn.

`Investigator(evidence_guided=True)` bật cơ chế thử nghiệm; mặc định sản phẩm giữ ReAct cơ sở sau phép đo nhỏ bên dưới. Mỗi lượt đưa sổ nghĩa vụ và công cụ gợi ý vào ngữ cảnh, ưu tiên câu hỏi có ít lần thử nhất trong các câu còn mở. Skill bổ sung được chọn theo CWE và trạng thái câu hỏi; hash skill được giữ trong kết quả. Công cụ giống hệt đã thử trong cùng phiên được bỏ qua, nhưng vẫn tiêu một lượt suy luận để bảo đảm vòng lặp hữu hạn. Số lời gọi tránh được ghi vào hồ sơ.

Trường `investigation.obligations` chứa claims, pending, history, attempts và kiểu kiểm tra. Trạng thái `cited` nghĩa là mô hình có trích dẫn hợp lệ, **không có nghĩa phát biểu đúng ngữ nghĩa**. Chính sách TP/FP vẫn qua `apply_policy`; sổ mới chưa tự loại cảnh báo chỉ vì đã điền đủ năm câu hỏi. Không dùng số nghĩa vụ cited làm số bằng chứng lỗ hổng đã chứng minh.

## 4. Đối chứng có thể chạy

```powershell
python scripts/eval_investigator.py dev 30 --baseline-react
python scripts/eval_investigator.py dev 30
```

Cùng seed và danh sách ứng viên đầu vào. Hai kết quả được ghi riêng với hậu tố `baseline` và `guided`. Bộ chạy này dùng S1 đã lưu làm tham chiếu; phải kiểm tra phiên bản nguồn trước khi so S1 với cấu hình mới. Baseline bật cùng graph/tools/policy/skill nền nhưng tắt sổ nghĩa vụ, skill theo trạng thái và chặn gọi trùng: đây là đối chứng cả gói, không quy tác dụng cho từng thành phần. Sau khi đo cả gói cần thêm cờ độc lập từng thành phần để phân rã tác dụng.

Đầu ra mỗi finding giữ cả sổ nghĩa vụ và số lời gọi trùng tránh được. Cần bổ sung tổng token và thời gian từng finding trước khi tuyên bố hiệu quả chi phí; cùng số bước không đồng nghĩa cùng ngân sách token vì hướng dẫn theo trạng thái làm prompt dài hơn.

## 5. Điều kiện hoàn thiện tiếp

1. Phân nghĩa vụ theo họ lỗi: hardcoded secret hoặc cấu hình không nhất thiết có nguồn taint; nghĩa vụ không áp dụng cần lý do kiểm tra được.
2. Phản biện ngữ nghĩa nhận định cited: kiểm tra điều kiện đường đi và phạm vi guard; chỉ có trích dẫn chưa đủ.
3. Chia sẻ hồ sơ giữa tác tử phải xử lý bằng chứng mới và mâu thuẫn; hiện chặn trùng chỉ trong một phiên có gói bằng chứng tăng dần.
4. Khóa prompt và ngân sách token, đo đối chứng cùng repo và nhiều seed; rà thủ công TP/FP/FN.
5. Đo toàn vòng Planner–Explorer riêng với hội đồng chọn lọc; báo độ phủ mã thực sự đã đọc.
6. MCP và các thuật toán khác không được tính là đóng góp đã kiểm chứng khi chưa có thực nghiệm tương ứng.

Phần người viết cập nhật trong 143: mô tả sổ nghĩa vụ đã có mã thử nghiệm, trình bày trạng thái cited một cách chính xác, và để trống kết luận định lượng cho đến khi hoàn tất đối chứng. Tính mới vẫn cần đối chiếu toàn văn các nguồn gần nhất.

## 6. Lượt dev nhỏ ngày 14/12/2026

Nguồn `D:/aegis_work/investigator_eval_dev_guided.json`, mẫu seed 7 gồm 5 ca thật/5 ca không thật, 0 lỗi, 84 giây. Investigator guided: TP=5, TN=4, FP=1, FN=0, precision=0,833, recall=1, F1=0,909. S1 tham chiếu cũ: TP=5, TN=5, FP=0, FN=0; cascade không nâng ca nào vì S1 không abstain. Không xem đây là bằng chứng cascade cải thiện.

18 nhận định nghĩa vụ có trích dẫn được chấp nhận, 32 nghĩa vụ còn mở, 7 lời gọi trùng được tránh. Có một ca XXE không thật (`BenchmarkTest01122.py`, CWE-611) bị giữ vì Investigator abstain; cần rà thêm ngữ cảnh parser. Các bộ đếm này mô tả hành vi, không chứng minh độ đúng của 18 nhận định.

Đây là kiểm tra nhỏ trên dữ liệu đã tiếp xúc, không phải kết quả cuối hoặc một tập giữ kín. Lượt này chạy trước khi thêm bộ đếm token vào hồ sơ nên chưa so chi phí token với baseline. Không thay thế số liệu bằng mẫu chọn sau khi thấy kết quả.

Đối chứng ReAct trên cùng mẫu hoàn tất: 0 lỗi, 54 giây, TP=5, TN=5, FP=0, FN=0, trung bình 3,4 tool và 4,4 lượt LLM. Guided dùng trung bình 2,6 tool và 4,3 lượt LLM nhưng còn 1 FP do abstain. Thời gian có thể ảnh hưởng cache và độ trễ endpoint. Chưa chứng minh guided tốt hơn; chưa bật mặc định sản phẩm. Giữ mặc định benchmark hội đồng đa tác tử như yêu cầu; cờ evidence_guided là thành phần nghiên cứu khác với việc bật hội đồng.
