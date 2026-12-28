# Chấm lại OWASP Benchmark Python, phần test 887 ca

Số ca: 887 (322 có lỗ hổng, 565 an toàn). Số cảnh báo trong tệp gốc: 4211.

## Tổng hợp bốn cấu hình

| Cấu hình | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Semgrep chạy riêng | 104 | 150 | 218 | 415 | 0,409 | 0,323 | 0,361 |
| Semgrep + S1 | 104 | 27 | 218 | 538 | 0,794 | 0,323 | 0,459 |
| Semgrep + truy vết, chưa lọc | 316 | 326 | 6 | 239 | 0,492 | 0,981 | 0,656 |
| Cấu hình đầy đủ (truy vết + đặc tả + S1) | 316 | 52 | 6 | 513 | 0,859 | 0,981 | 0,916 |
| Semgrep chạy độc lập (semgrep-owasp-python.sarif.gz, 4177 cảnh báo) | 104 | 150 | 218 | 415 | 0,409 | 0,323 | 0,361 |

## Theo nhóm lỗi: Semgrep chạy riêng so với cấu hình đầy đủ

| Nhóm lỗi | CWE | Số ca (lỗi/an toàn) | Semgrep TP/FP/FN | Semgrep F1 | Đầy đủ TP/FP/FN | Đầy đủ F1 |
|---|---|---|---|---:|---|---:|
| Băm yếu | CWE-328 | 50/53 | 0/0/50 | 0,000 | 50/0/0 | 1,000 |
| Chuyển hướng mở | CWE-601 | 6/16 | 3/4/3 | 0,462 | 6/1/0 | 0,923 |
| Chèn LDAP | CWE-90 | 10/10 | 2/2/8 | 0,286 | 10/0/0 | 1,000 |
| Chèn SQL | CWE-89 | 3/6 | 3/0/0 | 1,000 | 3/0/0 | 1,000 |
| Chèn XPath | CWE-643 | 43/102 | 10/28/33 | 0,247 | 37/12/6 | 0,804 |
| Chèn lệnh hệ điều hành | CWE-78 | 9/5 | 9/5/0 | 0,783 | 9/0/0 | 1,000 |
| Chèn mã | CWE-94 | 14/25 | 14/25/0 | 0,528 | 14/4/0 | 0,875 |
| Cookie thiếu cờ an toàn | CWE-614 | 15/12 | 15/12/0 | 0,714 | 15/0/0 | 1,000 |
| Duyệt đường dẫn | CWE-22 | 48/76 | 25/36/23 | 0,459 | 48/19/0 | 0,835 |
| Giải tuần tự không an toàn | CWE-502 | 12/27 | 12/10/0 | 0,706 | 12/2/0 | 0,923 |
| Số ngẫu nhiên yếu | CWE-330 | 73/165 | 0/0/73 | 0,000 | 73/0/0 | 1,000 |
| Vi phạm ranh giới tin cậy | CWE-501 | 14/16 | 0/0/14 | 0,000 | 14/3/0 | 0,903 |
| XSS | CWE-79 | 19/40 | 5/16/14 | 0,250 | 19/9/0 | 0,809 |
| XXE | CWE-611 | 6/12 | 6/12/0 | 0,500 | 6/2/0 | 0,857 |
