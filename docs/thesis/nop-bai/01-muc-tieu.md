# Mục tiêu của đề tài (hạn 30/11)

Mỗi mục tiêu là một việc cụ thể, kiểm tra được.

1. Xây dựng công cụ Aegis-SAST quét mã nguồn **Python và Java**, xuất báo cáo JSON, Markdown và SARIF.
2. Phát hiện 14 loại lỗ hổng (SQL injection, command injection, code injection, path traversal, insecure deserialization, XSS, XXE, LDAP injection, XPath injection, open redirect, trust boundary, weak crypto, weak random, secure cookie) với **F1 ≥ 0,90 (Python) và ≥ 0,80 (Java)** trên tập test của OWASP Benchmark.
3. Giảm **≥ 50% cảnh báo sai (false positive)** so với Semgrep không lọc trên cùng tập test Python, và recall giảm không quá 2 điểm.
4. Mỗi lần LLM loại một cảnh báo phải **trích dẫn vị trí mã có thật**; thiếu căn cứ thì giữ lại cảnh báo (kiểm tra được trong báo cáo JSON).
5. Tự sinh đặc tả taint theo từng dự án bằng LLM (hàm nào là nguồn dữ liệu, làm sạch hay điểm nguy hiểm) và **kiểm chứng trong mã nguồn** trước khi dùng.
6. Xây dựng bảng điều khiển web hiển thị cảnh báo, đường đi dữ liệu, mã nguồn và gợi ý sửa; xuất được SARIF và Markdown.
7. Đánh giá trên lỗ hổng thật: **40 CVE Python và 20 CVE Java**, báo cáo tỷ lệ phát hiện so với Semgrep (hiện mới chạy 16 CVE Python: Aegis 2/16, Semgrep 1/16).
8. Có **≥ 70 test tự động, độ phủ mã ≥ 80%** và pipeline CI chạy test, quét secret, quét tĩnh trên GitHub.
9. Thực nghiệm với **5 người dùng**: đo thời gian triage một cảnh báo khi có và không có Aegis.
