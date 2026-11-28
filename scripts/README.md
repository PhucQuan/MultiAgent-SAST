# Scripts

| Tệp | Dùng để |
|---|---|
| `chay_web.cmd` | Mở giao diện web: máy chủ Aegis (cổng 8000) và bảng điều khiển (cổng 3000) |
| `chay_aegis.cmd` | Chạy test, quét một thư mục, hoặc chấm OWASP Benchmark Python bằng một lệnh |
| `run_trace_e2e.py` | Chấm OWASP Benchmark Python (tập `dev` hoặc `test`) |
| `run_java_benchmark.py` | Chấm OWASP Benchmark Java 1.2 (tập `dev` hoặc `test`) |
| `run_semgrep_s1_test.py` | Đối chứng: Semgrep + bộ lọc có bằng chứng |
| `run_aegis_v3_json.py` | Cầu nối JSON cho route quét của Next.js |
| `analyze_bench.py` | Hàm dùng chung cho phân tích kết quả benchmark |
| `docs_v3/` | Dựng sơ đồ và tệp Word cho tài liệu khóa luận |

Quy tắc khi chấm: chỉ chỉnh trên tập `dev`; tập `test` chạy một lần sau khi đã khóa cấu hình. Lượt chạy có lỗi gọi API bị đánh dấu không hợp lệ.
