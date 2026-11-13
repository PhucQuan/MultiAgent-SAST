# Benchmark OWASP Python đầy đủ và cải thiện ánh xạ CWE

Ngày 13/11/2026. Báo cáo này tiếp nối [110](110-kien-truc-va-benchmark-thuc-te.md), lần này chấm cả 1.230 ca có nhãn trong bản dữ liệu trên máy, theo 14 nhóm thực sự có ca. Kết quả không thay thế đánh giá trên dự án thực hoặc thí nghiệm AI.

## 1. Cách chạy

- Dữ liệu: `D:\BenchmarkPython\testcode`, nhãn `D:\BenchmarkPython\expectedresults-0.1.csv`. Scorer đọc 1.230 ca, gồm 452 ca dương tính và 778 ca âm tính.
- Công cụ: Semgrep OSS 1.168.0, `rules/semgrep-oss-full`; scan mới mất **74,02 giây** cho riêng bước Semgrep. Dữ liệu JSON chứa 4.177 kết quả, 0 lỗi và 1.230 tệp đã quét. Script mới kiểm tra mã thoát và lỗi trước khi chấm; phiên chạy thành công, nhưng artifact chưa lưu giá trị mã thoát cụ thể.
- Semgrep JSON dùng chung cho mọi so sánh: `reports/benchmark/owasp_day_du_20261113/owasp_run_20261113_144610/semgrep_raw.json`, SHA-256 `75bbb255fc5b506fcc243c68f002b1c6d5f956aae08fb3c2a48bdc06cdea9d0a`.
- Không gọi LLM, AgentGG hay Shannon; không dùng kết quả lần này để nhận xét khả năng AI. Không có snapshot bất biến được bật cho bước quét bên ngoài.

Trước đây, bộ chấm chưa ánh xạ `weakrand`, `hash`, `securecookie` và `trustbound`, nên chỉ tính 677 ca. Đã thêm các nhóm vào scorer, chuẩn hóa thêm CWE tương ứng ở bridge và thay so khớp chuỗi con CWE bằng mã đầy đủ: ví dụ `CWE-798` không còn bị hiểu thành `CWE-79`. `CWE-327` chỉ được xếp vào nhóm hash khi tên rule biểu thị hash/MD5/SHA-1, không gom mọi thuật toán mật mã vào hash.

## 2. Kết quả cùng 1.230 ca và cùng Semgrep JSON

| Cấu hình | TP | FP theo cách chấm cũ | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Bridge trước bổ sung nhóm CWE, chấm lại với 14 nhóm | 130 | 640 | 322 | 0,1688 | 0,2876 | 0,2128 |
| Bridge sau bổ sung nhóm CWE | 208 | 736 | 244 | 0,2203 | 0,4602 | 0,2980 |
| Semgrep trực tiếp, dùng cùng ánh xạ CWE mới | 208 | 736 | 244 | 0,2203 | 0,4602 | 0,2980 |

Tăng 78 TP và giảm 78 FN xuất phát từ **giữ và phân loại các kết quả Semgrep đã có**, chủ yếu cookie và hash; nó không chứng minh đã phát hiện thêm nhờ DFG hoặc model. Cách chấm cũ đồng thời tăng 96 FP. Đối chứng Semgrep trực tiếp lấy cùng output gốc, dùng cùng hàm ánh xạ CWE, không chạy bridge DFG hay AI. Theo phép chấm cấp ca này, bridge hiện **chưa cải thiện** so với Semgrep trực tiếp. Không coi các cấu hình là hai detector độc lập vì chúng cùng dựa trên output Semgrep.

## 3. Hai cách tính FP cần phân biệt

Scorer cũ tính cảnh báo trên ca thuộc nhóm khác là FP, dù ca đó chưa chắc có nhãn cho họ cảnh báo. Đã giữ số cũ để so sánh lịch sử và bổ sung phép thống kê trong đúng nhóm ca có nhãn, đồng thời đếm riêng cảnh báo ngoài nhóm **chưa có nhãn tương ứng**:

| Cấu hình | TP | FP trong nhóm có nhãn | FN | Precision trong nhóm | Recall | F1 trong nhóm | Ngoài nhóm chưa có nhãn |
|---|---:|---:|---:|---:|---:|---:|---:|
| Bridge trước sửa | 130 | 186 | 322 | 0,4114 | 0,2876 | 0,3385 | 454 |
| Bridge sau sửa | 208 | 201 | 244 | 0,5086 | 0,4602 | 0,4832 | 535 |
| Semgrep trực tiếp | 208 | 201 | 244 | 0,5086 | 0,4602 | 0,4832 | 535 |

Chỉ số trong nhóm có nhãn **không phải precision tổng thể**, vì loại khỏi mẫu các cặp ca–họ chưa có nhãn. Những cảnh báo ngoài nhóm không tự động là đúng hoặc sai; phải rà nhãn độc lập trước khi kết luận. Một tệp có thể có cảnh báo thuộc nhiều họ.

Một số kết quả trong nhóm có nhãn sau sửa:

| Nhóm | TP | FP trong nhóm | FN | Giới hạn và việc cần làm |
|---|---:|---:|---:|---|
| `INSECURE_COOKIE` | 24 | 15 | 0 | Có thêm 81 cảnh báo ngoài nhóm chưa có nhãn. Cần kiểm tra ngữ cảnh sử dụng cookie. |
| `WEAK_HASH` | 54 | 0 | 17 | Phân biệt hash bảo mật với checksum hoặc mục đích không bảo mật. |
| `WEAK_RANDOMNESS` | 0 | 0 | 99 | Quy tắc hiện dùng chưa bắt các ca dương tính; không thêm rule dựa riêng vào tên hoặc cấu trúc của tập benchmark. |
| `TRUST_BOUNDARY` | 0 | 0 | 18 | Cần phân tích nguồn và điểm sử dụng; chưa kết luận chỉ từ tên API. |
| `PATH_TRAVERSAL` | 34 | 49 | 31 | Còn 280 cảnh báo ngoài nhóm chưa có nhãn; rà rule và đường dữ liệu. |
| `SQL_INJECTION` | 5 | 0 | 0 | Nhóm chỉ có 16 ca, gồm 5 dương tính; không suy ra độ chính xác chung. |

## 4. Artifact và tái lập

- [Bảng đầy đủ trước sửa](../../reports/benchmark/owasp_14_truoc_cham_tach_nhan_20261113/owasp_score_summary.md).
- [Bảng đầy đủ sau sửa](../../reports/benchmark/owasp_14_cham_tach_nhan_20261113/owasp_score_summary.md).
- [Semgrep trực tiếp](../../reports/benchmark/owasp_semgrep_truc_tiep_20261113/owasp_score_summary.md).
- Bộ đo Semgrep trực tiếp: `scripts/score_semgrep_raw_owasp.py`; không gọi DFG hoặc AI và sử dụng cùng ánh xạ họ lỗi. Các artifact trong `reports/` bị Git bỏ qua.

Cảnh báo: việc phân tích ca benchmark trong quá trình phát triển có thể gây overfit. Các cải tiến tiếp theo phải được kiểm trên tập dự án tách biệt và có nhãn, không chỉ tối ưu trên bộ này.

## 5. Ưu tiên tiếp tục

1. Kiểm thử độc lập các rule randomness, trust boundary và cookie trên dữ liệu ngoài OWASP, rồi mới bổ sung detection theo ngữ cảnh bảo mật.
2. Giảm cảnh báo sai bằng validator có bằng chứng, giữ nguyên `needs-review` khi không chứng minh được; đo cả lỗi thật bị ẩn.
3. Chạy đối chứng AI A/B/C trên cùng finding có nhãn, ghi model, chi phí và lỗi. Hiện chưa có số liệu AI, AgentGG hay Shannon từ phép đo này.
4. Mở rộng kiểm thử dự án thực, đối chiếu khả năng liên tệp và benchmark độc lập thay vì dựa vào một bộ tổng hợp.
