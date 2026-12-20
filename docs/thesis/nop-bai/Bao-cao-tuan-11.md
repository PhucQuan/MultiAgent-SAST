# BÁO CÁO TUẦN 11: ĐO LẠI SỐ LIỆU, SO SÁNH VỚI AGENT LLM VÀ HOÀN THIỆN GIAO DIỆN

Đề tài Aegis-SAST     Công việc từ 15/12/2026 đến 21/12/2026  
Nhóm: Trần Hoàng Phúc Quân (23110146), Phạm Thị Vân Ánh (23110076)     GVHD: TS. Lê Vĩnh Thịnh

> Ghi chú: báo cáo này được soạn lại ngày 20/12/2026 từ lịch sử commit và các tệp minh chứng trong repo, sau khi tệp nộp ban đầu bị thiếu. Mọi số liệu dưới đây đều trỏ tới tệp kết quả cụ thể trong thư mục minh chứng.

## 1. Mục tiêu của tuần

Buổi báo cáo ngày 11/12 để lại ba yêu cầu chính: (1) trả lời bằng số đo câu hỏi "tại sao không đưa thẳng mã nguồn cho Claude hay một agent LLM", gồm cả độ chính xác và token; (2) cho người xem thấy hệ thống đang làm gì qua đồ thị tiến trình dạng node; (3) sản phẩm phải dùng được với dự án thật, không chỉ với benchmark. Tuần 11 nhóm em tập trung vào ba việc đó, cộng với việc đo lại toàn bộ số liệu trên máy để có bằng chứng mới.

## 2. Bảng so sánh với agent LLM

Nhóm em dựng một phép so sánh có đối chứng: cùng đầu vào, cùng mô hình (Qwen3.8-27B) cho Aegis và một agent ReAct tự đọc mã bằng công cụ, nhãn đúng sai tách khỏi thư mục quét. Như vậy khác biệt chỉ đến từ kiến trúc, không đến từ mô hình.

Trên 20 tệp OWASP, chạy lại hai seed ngày 17/12:

| Seed | Hệ thống | F1 | Tổng token | Số lần gọi LLM |
|---|---|---:|---:|---:|
| 42 | Aegis | 0.857 | 36.920 | 21 |
| 42 | Agent ReAct | 0.952 | 50.255 | 65 |
| 99 | Aegis | 0.900 | 34.022 | 20 |
| 99 | Agent ReAct | 0.900 | 53.913 | 65 |

Trên 10 kho mã có CVE thật, kiểm toán mù cả kho:

| Hệ thống | Trúng dòng ±30 | Chạm đúng tệp vá | Bản đã vá vẫn bị báo | Token |
|---|---:|---:|---:|---:|
| Semgrep | 5/10 | 5/10 | 5/10 | 0 |
| Agent ReAct cùng mô hình | 1/10 | 2/10 | 0/10 | 616.193 |
| Aegis autonomous | 7/10 | 8/10 | 6/10 | ≥ 947.653 |
| Aegis variant (có bản vá đối chiếu) | 7/10 | 7/10 | 5/10 | 0 |

Nhóm em đọc kết quả như sau. Trên một tệp đơn lẻ, Aegis không chính xác hơn agent: F1 ngang hoặc thấp hơn trong phạm vi 1–2 ca, nhưng dùng ít token hơn khoảng 30% và gọi mô hình ít hơn ba lần. Trên cả kho mã, khoảng cách đảo chiều: agent ReAct gần như không tìm ra lỗ hổng (1/10) vì hết ngân sách công cụ trước khi đọc tới đúng chỗ, còn Aegis nhờ SAST và taint khoanh vùng trước nên trúng 7/10. Điểm yếu còn lại của Aegis là bản đã vá vẫn bị báo ở 6/10 kho, tức khả năng phân biệt trước và sau khi vá chưa tốt. Con số token của Aegis là cận dưới vì một lỗi đo làm mất phần token triage; lỗi đã sửa ngày 17/12.

Nguồn: tài liệu 154 và bảng sinh tự động `artifacts/aegis_v3/comparison_table.md`; kết quả CVE ở `artifacts/aegis_v3/real_cve_vs_harness`.

## 3. Đồ thị tiến trình dạng node

Màn hình quét trước đây chỉ có một dòng log chạy liên tục, người xem không biết hệ thống đang ở bước nào. Tuần này nhóm em gắn mỗi sự kiện quét vào một bước của pipeline (nhận mã, định hình kho mã, luật và taint, secret và IaC, gộp kết quả, dựng evidence pack, triage bằng AI, phần bị hoãn vì hết budget, xuất báo cáo) và vẽ thành đồ thị. Node đổi màu khi bước đó xong, bấm vào node thì log được lọc theo bước. Với agent tự trị, đồ thị được dựng từ các bước của lượt chạy: mục tiêu, kế hoạch của planner, các nhánh investigator và kết luận.

## 4. Đưa sản phẩm gần hơn với dự án thật

- Chuyển toàn bộ giao diện, CLI và báo cáo sang tiếng Anh; ngôn ngữ phần giải thích của mô hình chọn được bằng biến môi trường và mặc định tắt khi chấm benchmark, để prompt và cache không đổi.
- Thêm trạng thái sức khỏe của lượt quét (complete hay partial). CLI có cờ chặn CI khi có lỗi từ một mức nghiêm trọng trở lên, và trả mã thoát riêng khi lượt quét không trọn vẹn để CI không coi "0 lỗi" là "sạch".
- Thiết kế lại trang tổng quan: điểm rủi ro, xu hướng theo thời gian, bảng theo từng repository. Thanh điều hướng và logo mới; bỏ các icon trang trí.
- Nâng giới hạn tải mã lên: tệp zip 1 GB, giải nén 4 GB, 200.000 tệp, cấu hình được; các thư mục như `.git`, `node_modules` không bị tính. Nhóm em đã chạy thử một lượt agent trên một kho mã nén 643 MB.
- Sửa lỗi CLI: khi không truyền bộ luật, CLI dùng cấu hình "auto" của Semgrep, nhưng cấu hình này cần bật metrics nên Semgrep từ chối và lượt quét ra 0 kết quả. Nay CLI tự chọn các bộ luật đi kèm theo ngôn ngữ phát hiện được.
- Viết lại README theo hướng tài liệu kỹ thuật: cách hoạt động, kết quả có link nguồn, hướng dẫn chạy, cấu hình và giới hạn hiện tại.

## 5. Đo lại trên máy ngày 18/12

| Hạng mục | Kết quả | Tệp minh chứng |
|---|---|---|
| Kiểm thử | 136 test, 0 lỗi, 1 bỏ qua | `minh-chung/do-lai-2026-12-18/junit.xml` |
| Độ phủ mã | 81,18% (6.321/7.786 dòng) | `coverage-summary.json` |
| Ruff | Không còn cảnh báo | `ruff.txt` |
| TypeScript | Không lỗi | `tsc.txt` |
| Docker | Một lượt quét chạy hết trong container, trạng thái completed | `docker-smoke.log` |

## 6. Khó khăn và việc chưa xong

- CI trên GitHub Actions đang đỏ ở các lượt gần nhất. Một phần do lỗi sắp xếp import nhóm em đưa vào ngày 18/12 (đã sửa trên máy, chưa đẩy lên), phần còn lại ở job kiểm thử đang được tìm nguyên nhân.
- Máy phát triển hết RAM khi chạy song song Docker, Semgrep và giao diện, làm Semgrep thoát lỗi và hỏng cache của Next.js. Cách xử lý tạm là giới hạn bộ nhớ cho WSL và xóa cache.
- Hàng Claude Code trong bảng so sánh chưa chạy.
- Chưa có thực nghiệm người dùng.

## 7. Kế hoạch tuần 12

- Sửa CI cho xanh lại và lưu lịch sử chạy làm minh chứng.
- Làm thực nghiệm người dùng với ít nhất 5 người: kịch bản tác vụ, phiếu SUS, ghi thời gian hoàn thành.
- Xử lý các điểm GVPB nêu: quyền truy cập repo, cập nhật số test trong tài liệu (137 test hiện tại thay cho con số 317 của phiên bản cũ), bổ sung nhật ký dùng AI cho tuần 7–8.
- Đóng gói hồ sơ nộp trước 31/12.
