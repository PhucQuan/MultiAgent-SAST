# Phạm vi thực hiện (hạn 27/11)

## Làm
- **Đối tượng:** mã nguồn phía máy chủ, tập trung điểm nhận dữ liệu đầu vào.
- **Ngôn ngữ:** Python (phân tích liên tệp) và Java (trong phạm vi một phương thức).
- **Phương pháp:** AST, call graph, taint analysis, LLM sinh đặc tả taint theo dự án, triage dựa trên bằng chứng, multi-agent debate (prosecutor, defender, judge) ở mức tùy chọn.
- **Loại lỗi có đánh giá số liệu:** 14 loại (xem mục tiêu 2).
- **Đầu ra:** CLI, báo cáo JSON, Markdown, SARIF, bảng điều khiển web.
- **Dữ liệu đánh giá:** OWASP Benchmark Python (887 ca test) và Java (1.931 ca test); tập thí điểm CVE thật (Python 40, Java 20). Tập dev dùng chỉnh cấu hình, tập test chạy một lần.
- **Đối chứng:** Semgrep không lọc, Semgrep kèm LLM triage, taint không lọc.

## Không làm
- PHP, JavaScript và các ngôn ngữ khác (bản đề cương đầu có nêu, nhưng phiên bản cuối chỉ làm Python và Java).
- Các loại lỗi chưa có đánh giá số liệu: SSRF, hardcoded secret, broken authentication, broken access control, CORS, CSRF, race condition, prompt injection (có tri thức hỗ trợ nhưng không cam kết kết quả).
- Kiểm thử xâm nhập trên hệ thống đang chạy; DAST, IAST.
- Huấn luyện LLM từ đầu; thay thế chuyên gia bảo mật.
- Tự động sửa mã đưa vào sản phẩm (chỉ có gợi ý sửa).

## Giới hạn đã biết
- OWASP Benchmark là mã sinh tự động, điểm cao không suy ra được cho dự án thật; trên 16 CVE Python thật, Aegis phát hiện 2/16 sau triage.
- Phân tích Java chỉ trong một phương thức nên false positive còn cao ở các loại cần luồng dữ liệu (56% đến 75%).
- Kết quả phụ thuộc LLM và không hoàn toàn tất định (chạy lại chênh tối đa 2 ca).
