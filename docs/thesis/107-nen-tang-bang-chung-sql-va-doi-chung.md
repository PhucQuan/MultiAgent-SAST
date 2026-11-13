# Rà soát nền tảng và bước đầu kiểm chứng SQL

Ngày 13/11/2026. Tài liệu này cập nhật trạng thái sau báo cáo 106; các nhận xét trong báo cáo 106 về backend chưa nối enterprise và công cụ dùng chung là hiện trạng trước thay đổi tại đây. Không coi việc kiểm thử tự động đạt là kiểm toán toàn bộ sản phẩm.

## 1. Đường đi hiện tại

```mermaid
flowchart LR
  A[Kho mã cần quét] --> B[Aegis Core: AST và taint]
  A --> C[Semgrep / AgentGG khi được chọn]
  A --> D[Backend công cụ Python riêng cho lượt quét]
  B --> E[Chuẩn hóa và gộp cảnh báo]
  C --> E
  B --> F[AI triage nếu được bật và đủ điều kiện]
  D --> F
  F --> G[Evidence ledger và validator SQL]
  G --> H[Chính sách quyết định có được ẩn không]
  H --> E
  E --> I[API, báo cáo và gate]
  J[Shannon: kiểm thử động tùy cấu hình] --> E
```

Sơ đồ thể hiện các đường kết nối, không có nghĩa mọi engine đã chạy trong một lượt quét. AI triage trong pipeline hiện áp dụng cho kết quả Aegis Core; cảnh báo từ engine ngoài chưa đi qua cùng đồ thị AI. Shannon cần môi trường và mục tiêu chạy thực tế; chưa có kết quả kiểm thử động mới trong lượt này. Đồ thị AI gồm các bước thu thập, điều tra, auditor, skeptic, validator và judge; nó khác nhánh AI đơn giản khác trong codebase. Phải ghi cụ thể đường chạy khi viết bài báo.

## 2. Việc đã hoàn thiện trong phạm vi này

1. Mỗi lượt enterprise tạo `CodeToolsInterface` và backend Python riêng, chuyển qua ngữ cảnh thực thi của graph. Có kiểm thử hai dự án đồng thời và ngữ cảnh trong LangGraph. Nếu chưa tạo được backend, dùng bộ công cụ rỗng của chính lượt đó. Backend giới hạn đường dẫn Python trong thư mục mục tiêu, kể cả symlink. Với mục tiêu là một tệp, phạm vi hiện là thư mục chứa tệp.
2. `EvidenceLedger` giữ riêng bằng chứng có nội dung giống nhau nhưng nguồn hoặc vị trí khác nhau. Một đánh giá có trạng thái `supported`, `refuted`, `unknown` gắn nhận định cụ thể với artifact, tệp, dòng, mã băm nội dung tệp và commit nếu có. Enterprise nay ghi thông tin Git trước và sau lượt quét, truyền commit vào triage và báo thư mục có thay đổi chưa commit. Đây không phải snapshot bất biến: Git có thể bỏ qua tệp bị ignore, còn tệp đã sửa có thể tiếp tục thay đổi trong khi quét. Hash của bằng chứng mô tả nội dung lúc validator đọc, không xác nhận mọi engine đã đọc cùng nội dung. Không có Git hoặc chưa có commit thì ghi trạng thái không lấy được.
3. Validator SQL Python bước đầu quan sát cú pháp lời gọi `execute`/`executemany`, theo dõi phép gán cục bộ tuần tự và hợp nhất một số nhánh đơn giản. Literal SQL kèm đối số riêng được hỗ trợ; f-string động hoặc nối biểu thức động được phản bác về nhận định này; vòng lặp, hàm liên tệp và nhánh không phân giải được giữ trạng thái chưa biết. Không xác nhận an toàn SQL, chưa kiểm chứng driver, placeholder hay taint; không tự ẩn cảnh báo dựa vào quan sát. Có kiểm thử cả khi không chạy được công cụ SQL.
4. Không tự dựng đường dữ liệu từ `unknown:0`; lỗi backend dạng `error` được trả thành thất bại thay vì bằng chứng thành công. Khi engine được chọn lỗi, gate trả `INCOMPLETE`, không báo `PASS`.
5. `scripts/compare_triage_runs.py` so sánh cùng `finding_id` với nhãn có/không có lỗi thật, đếm lỗi thật bị ẩn và cảnh báo sai còn hiển thị. Công cụ từ chối tập cảnh báo không khớp, chỉ cộng thời gian hoặc chi phí khi dữ liệu đủ. Đây là công cụ chấm, chưa phải bộ chạy ba cấu hình AI.
6. Bằng chứng có giới hạn kích thước được đưa vào ngữ cảnh Auditor và Skeptic; Judge được nhận thêm đánh giá validator. Mã nguồn là đầu vào không đáng tin cậy: prompt yêu cầu không thực hiện chỉ dẫn trong dữ liệu, nhưng đây không phải bảo đảm loại bỏ hoàn toàn prompt injection. Nếu bị cắt, ngữ cảnh được ghi rõ. Kết quả gộp mang bằng chứng và trạng thái đánh giá; nếu AI chỉ triage cảnh báo Aegis thì không áp dụng quyết định ẩn lên cảnh báo gộp có thêm engine khác chưa được xét.
7. Validator không còn xác nhận dataflow chỉ vì DFG có nút trước sink: phải có dòng source cùng tệp trong các nút truy ngược. Việc trùng dòng vẫn là bằng chứng tĩnh gần đúng, không chứng minh hai biểu thức cùng dòng là cùng biến hay khẳng định đường thực thi có thật. Citation `unknown:0` và tên tệp khớp một phần không được xem là căn cứ.

## 3. Các điểm kiến trúc chưa hoàn chỉnh

| Điểm | Việc cần làm trước khi khẳng định sẵn sàng |
|---|---|
| Độ sâu SQL | Mở rộng nhánh, vòng lặp, gọi liên tệp, driver và placeholder; tạo bộ ca có nhãn và kiểm thử âm tính, dương tính trên code thật. Không cho phép ẩn khi không chứng minh đủ điều kiện. |
| Phiên bản mã | Dùng snapshot bất biến cho tất cả engine và validator; Git status trước/sau không chứng minh các tệp không thay đổi trong lúc quét. |
| Bằng chứng | Mở rộng trạng thái cho các nhận định khác; đánh giá lỗi tool và phân biệt thật rõ không có đường đi với chưa phân tích được. Kiểm tra hiển thị trên API/web và báo cáo xuất ra. |
| Tác tử ngoài | Kiểm thử cài đặt và chạy thật AgentGG, Semgrep, Shannon theo từng môi trường; xử lý timeout, kết quả dở dang và trạng thái trên giao diện. Đồng thuận giữa engine là heuristic, không phải xác suất đã hiệu chỉnh. |
| Phân tích tĩnh | Cross-file chủ yếu Python; xác minh `--rules` truyền xuyên pipeline và độ bao phủ theo từng ngôn ngữ. AST/call graph không đảm bảo chứng minh được mọi đường chạy. |
| AI và chi phí | Thiết kế chế độ đối chứng thật sự khác nhau, ghi phiên bản prompt/model/policy và tách token đầu vào/đầu ra, số gọi API, giá và thời gian. Số token hiện ghi trong contract chưa đủ làm hóa đơn chi phí đáng tin cậy. |
| Sản phẩm | Kiểm thử tích hợp đầy đủ từ giao diện tới báo cáo, nhiều lượt quét đồng thời, dữ liệu lớn, phân quyền và phục hồi lỗi; kiểm thử hiện tại chưa chứng minh các yêu cầu này. |

## 4. Thí nghiệm cần thực hiện

Chốt trước một tập cảnh báo SQL cố định, vị trí và mã nguồn cùng snapshot, nhãn độc lập đã được rà soát, bao gồm ca an toàn/không an toàn, nhánh, gán lại và liên tệp. Chạy cùng tập qua ba cấu hình: AI không có bằng chứng bổ sung; AI có bằng chứng; AI có bằng chứng và validator. Giữ mô hình, prompt nền, ngân sách và chính sách nhất quán trừ đúng thành phần nghiên cứu; ghi lại lỗi, trường hợp bị bỏ qua và thời gian thực. Chưa có cơ chế cách ly ba cấu hình hoàn chỉnh, do đó chưa có số liệu FP, lỗi thật bị ẩn hay chi phí để báo cáo.

Tệp nhãn JSON mẫu: `[{"finding_id":"id-1","is_vulnerable":true}]`. Mỗi tệp lần chạy là bảng `finding_id` sang kết quả, hoặc một object có trường `results`; trạng thái đầu ra phải là `confirmed`, `likely`, `needs-review` hoặc `suppressed`. Khi đã có đủ dữ liệu, chạy:

```powershell
python scripts/compare_triage_runs.py --labels labels.json --run khong_bang_chung=run1.json --run co_bang_chung=run2.json --run co_validator=run3.json --output so-sanh.json
```

Chỉ số thời gian của chương trình là tổng thời gian trên từng cảnh báo, không phải thời gian thực khi chạy song song. `null` ở chi phí hoặc thời gian nghĩa là thiếu dữ liệu, không phải bằng không. Phân biệt số cảnh báo sai còn hiện với số lỗi thật bị ẩn và giữ riêng các trường hợp cần con người kiểm duyệt; không xem `needs-review` là dự đoán an toàn.

## 5. Kiểm tra

Chạy `python -m pytest tests ai/tests -q` để bao gồm cả kiểm thử AI. Các kiểm thử mới tạo mã Python tạm thật, không thay thế benchmark hay thử AI từ xa. Workspace chưa commit; mọi kết luận về khả năng chia sẻ và triển khai cần dựa trên phiên bản đã commit về sau.
