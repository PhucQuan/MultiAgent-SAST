# Ý tưởng tiếp theo và nền tảng lõi của Aegis

Ngày 17/11/2026. Viết cho nhóm, dùng để chốt hướng sau tuần 8.

## 1. Lõi hiện tại chắc ở đâu, còn yếu ở đâu

**Đã chắc (có test và có số đo):**
- Một kiểu dữ liệu duy nhất cho cảnh báo, bằng chứng và kết luận.
- Hồ sơ bằng chứng cho mỗi cảnh báo: đoạn code, nơi hàm được gọi, chỗ làm sạch dữ liệu, sổ tay chuyên gia (AgentGG).
- Quy tắc chốt kết quả bằng code: kết luận "cảnh báo sai" phải dẫn đúng dòng nằm trong hồ sơ, đủ tin cậy, và không bao giờ loại nhầm khi LLM lỗi.
- Bộ chấm điểm có chia tập luyện/tập thi, khoảng tin cậy, đo cả chi phí token.
- Năm cách lọc dùng chung một giao diện, so sánh công bằng được.

**Vừa gia cố trong lần này:**
- Đọc được kết luận từ câu trả lời LLM bị cắt cụt (chỉ lấy khi nhãn nằm ngoài phần "suy nghĩ"). Trước đó khoảng 10% câu trả lời bị bỏ phí.
- Thêm bước cắt lùi theo luồng dữ liệu bằng AST: từ dòng nghi ngờ lần ngược các biến, giữ lại chỗ gán giá trị, chỗ nhận dữ liệu từ người dùng và các câu kiểm tra. Đây là bằng chứng cứng, không cần LLM.
- Thêm ba công cụ cho S2 (LLM có công cụ): cắt lùi, tìm nơi hàm được gọi, lấy toàn bộ thân hàm.
- Test tăng từ 26 lên 31, đều qua.

**Còn yếu:**
- Mới đo trên OWASP Python (dữ liệu tổng hợp), mẫu nhỏ, một lần chạy.
- Recall bị chặn ở 0,32 vì Semgrep không báo hết lỗi.
- Thợ viết luật, Thợ săn lỗi, kiểm chứng bằng chạy thử chưa chạy thật.

## 2. Bốn ý tưởng, theo thứ tự làm

### Ý tưởng A. Chốt S5 làm cách lọc chính
- **Vì sao:** S5 (một LLM trước, ca chưa chắc mới sang hội đồng) giảm 76,4% cảnh báo sai, không loại nhầm lỗi thật, tốn 4.700 token. Hội đồng đứng một mình tốn gấp 7 lần mà không hơn (đo trên mẫu thi 121 cảnh báo).
- **Làm gì:** chạy S1, S3, S5 trên toàn bộ tập thi (254 cảnh báo), lặp lại để có độ dao động.
- **Đo bằng:** giảm cảnh báo sai, lỗi thật bị loại nhầm, token, kèm khoảng tin cậy 95%.
- **Dừng khi:** S5 không còn hơn S1 trên toàn tập thi thì nói thẳng và giữ S1 làm cách chính.

### Ý tưởng B. Bằng chứng từ AST thay cho tranh luận
- **Vì sao:** hội đồng cãi nhau trên cùng một hồ sơ nên dễ lặp lại sai lầm. DeepAudit cho agent gọi công cụ để thu thêm bằng chứng thay vì chỉ lập luận. Nền phân tích tĩnh của nhóm làm được việc này.
- **Làm gì:** so sánh S1 có và không có đoạn cắt lùi luồng dữ liệu, rồi thêm S2 (LLM có công cụ).
- **Đo bằng:** cùng bộ chỉ số như trên, cùng 121 cảnh báo, chỉ đổi đúng một thứ.
- **Dừng khi:** không cải thiện quá phạm vi sai số thì bỏ, không thêm công cụ nữa.

### Ý tưởng C. Nâng Recall bằng taint specification
- **Vì sao:** lọc không vượt được trần Recall 0,32. Muốn bắt thêm lỗi thì phải làm cho công cụ quét biết thêm API nguy hiểm. Đây là hướng của SemTaint và IRIS, và là hướng báo cáo của nhóm đã ưu tiên.
- **Làm gì:** LLM đề xuất nguồn, đích, bộ lọc cho API chưa có luật. Mỗi đề xuất phải qua kiểm tra: API có thật không, bắt được ca thử đúng, không bắt ca thử sai. Chỉ luật đạt mới được dùng.
- **Đo bằng:** số lỗi thật mới bắt được, số cảnh báo sai tăng thêm, tỉ lệ luật được nhận. So bốn cấu hình: luật hiện có, luật chuyên gia, luật LLM tạo thẳng, luật LLM có kiểm chứng.
- **Dừng khi:** luật mới làm cảnh báo sai tăng nhiều hơn lỗi thật tìm thêm được.

### Ý tưởng D. Kiểm chứng bằng chạy thử (chỉ làm nếu còn thời gian)
- **Vì sao:** DeepAudit viết đoạn kiểm thử, giả lập các phần phụ thuộc, chạy trong Docker. Kết quả "chạy ra lỗi thật" là bằng chứng mạnh nhất. OWASP Python có sẵn hàm nhận input nên làm được.
- **Làm gì:** thử trên một nhóm lỗi dễ (injection) trong môi trường cô lập.
- **Rủi ro:** cần Docker, cần phân tích an toàn khi chạy code. Timeout hay lỗi khi chạy không được coi là bằng chứng "không có lỗi".
- **Dừng khi:** chi phí dựng môi trường vượt lợi ích đo được.

## 3. Những gì không làm
- Không thêm vai tranh luận mới. Số liệu cho thấy đây là chỗ tốn nhiều nhất mà ít lợi nhất.
- Không chép mã hay lời nhắc (prompt) từ DeepAudit và Shannon. Cả hai dùng giấy phép AGPL-3.0, chỉ học ý tưởng.
- Không tuyên bố hỗ trợ sâu nhiều ngôn ngữ. Python làm trước, ngôn ngữ khác chỉ thêm khi có dữ liệu đo.
- Không dùng lại số liệu F1 cũ của kiến trúc trước, vì luật kiểm tra từng gắn với tên biến của OWASP Benchmark.

## 4. Câu hỏi cần quyết với thầy
1. Đóng góp chính là phần lọc (ý tưởng A và B) hay nâng Recall (ý tưởng C)? Mình đề xuất A và B là phần chắc, C là phần mở rộng.
2. Có cần bộ dữ liệu thứ hai (OWASP Java hoặc lỗ hổng ngoài đời) để kết luận có sức thuyết phục không?
