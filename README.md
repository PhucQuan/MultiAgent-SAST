# Aegis-SAST

Aegis-SAST là công cụ phân tích tĩnh bảo mật có kết hợp mô hình ngôn ngữ. Hệ thống tìm cảnh báo bằng luật và phân tích mã, đóng gói bằng chứng, triage cảnh báo, kiểm tra một phần hồ sơ đường đi và xuất báo cáo để con người rà soát.

## Kiến trúc

```mermaid
flowchart LR
    A[Mã nguồn] --> B[Phân tích cú pháp và luật]
    B --> C[Đồ thị lời gọi và luồng dữ liệu]
    B --> D[Máy quét bổ sung]
    C --> E[Chuẩn hóa cảnh báo]
    D --> E
    E --> F[Đóng gói bằng chứng]
    F --> G[Triage bằng LLM]
    G --> H[Kiểm tra đường đi và chính sách]
    H --> I[Báo cáo JSON, Markdown, SARIF]
    I --> J[Người rà soát và bộ chấm]
```

## Hiện trạng và giới hạn

- Có khung phân tích nhiều ngôn ngữ; Python là phạm vi nghiên cứu sâu nhất. Đề cử tuyến và xác minh đường đi hiện tập trung vào Python.
- Có luồng quét kết hợp Aegis và Semgrep, mô hình finding/bằng chứng/kết luận, báo cáo JSON/Markdown/SARIF và giao diện xem báo cáo.
- Pipeline nghiên cứu có thể bật đề cử tuyến nguồn–điểm nguy hiểm, triage một lượt bằng LLM, hội đồng nhiều vai chọn lọc và kiểm tra đường đi bằng mã. Các bước dùng LLM không phải lúc nào cũng tất định.
- Bộ kiểm tra đường đi chưa chứng minh hiệu lực của mọi sanitizer. Khi không đủ bằng chứng, kết quả cần được con người rà soát.
- Các nhánh sinh luật, truy vấn CodeQL, phân tích phụ thuộc và kiểm chứng động là tùy chọn; không được gộp vào số benchmark nếu chưa chạy trong cùng phép đo.

## Cài đặt nhanh

Yêu cầu Python 3.12 được khuyến nghị. Trên Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-aegis.txt
python -m pip install -r requirements-dev.txt
```

Kiểm tra gói và lệnh:

```powershell
python -m pytest tests_v3 -q
python -m aegis --help
```

## Quét một dự án Python

Tạo cấu hình LLM cục bộ trong `.env.local` nếu muốn triage bằng mô hình. Không đưa khóa truy cập vào kho mã. Địa chỉ dịch vụ tương thích OpenAI cần kết thúc bằng `/v1`.

```text
OPENAI_COMPATIBLE_BASE_URL=https://<may-chu>/v1
OPENAI_COMPATIBLE_API_KEY=<khoa-cua-ban>
OPENAI_COMPATIBLE_MODEL=<ten-mo-hinh>
AEGIS_WORK=D:/aegis_work
```

Quét với phân tích tuyến, triage và kiểm tra đường đi:

```powershell
python -m aegis --mode research --workers 4 scan "D:\duong-dan\du-an" --strategy S1 --trace-routes --verify-paths --config rules/semgrep-oss-full -o "D:\aegis_work\ket-qua-quet"
```

Kết quả gồm báo cáo đầy đủ dạng JSON, báo cáo Markdown và SARIF. Nếu chỉ muốn quét tĩnh không gọi mô hình, dùng `--strategy S0` và bỏ `--verify-paths`.

## Chấm OWASP Benchmark Python

Tải bộ OWASP Benchmark Python riêng và giải nén; thư mục gốc cần có `testcode/` cùng tệp kết quả chuẩn. Để hiệu chỉnh, chỉ dùng tập phát triển:

```powershell
python scripts/run_trace_e2e.py dev --benchmark-root "D:\BenchmarkPython" --output-dir "D:\aegis_work\owasp-dev" --workers 4
```

Chỉ sau khi khóa mã, lời nhắc, ngưỡng và cấu hình mới chạy tập thi đúng một lần:

```powershell
python scripts/run_trace_e2e.py test --benchmark-root "D:\BenchmarkPython" --output-dir "D:\aegis_work\owasp-test-final" --workers 4
```

Không dùng tập thi để điều chỉnh hệ thống. Chỉ tin số liệu cổng đường đi khi log xác nhận **0 lỗi gọi dịch vụ**. Chi tiết về cách đọc TP, FP, FN, TN, Precision, Recall, F1 và điểm OWASP được ghi trong tài liệu kết quả benchmark.

## Cấu trúc kho mã

- `aegis/`: pipeline nghiên cứu v3, CLI, phân tích tuyến, triage, báo cáo và đánh giá.
- `aegis_sast/`: lõi quét và các thành phần sản phẩm đa ngôn ngữ.
- `tests_v3/`, `tests/`: kiểm thử cho hai vùng triển khai.
- `docs/thesis/`: tài liệu khóa luận, kiến trúc, kết quả và kế hoạch nghiên cứu.
- `scripts/`: lệnh quét, chấm, xuất và kiểm tra môi trường.

## Tài liệu nên đọc

- [Tổng quan hiện trạng](docs/thesis/00-tong-hop-da-lam.md)
- [Kiến trúc hiện tại và hướng hoàn thiện](docs/thesis/04-kien-truc-muc-tieu.md)
- [Kết quả OWASP và hướng cải thiện](docs/thesis/127-ket-qua-tap-thi-va-huong-cai-thien.md)
- [Thiết kế nghiên cứu trên CVE](docs/thesis/126-thiet-ke-agent-lan-theo-ma-tim-cve.md)
- [Hướng dẫn chạy v3](HUONG_DAN_AEGIS_V3.md)

## Tình trạng hoàn thiện

Đây là nguyên mẫu nghiên cứu có thể cài đặt, chạy và đánh giá theo quy trình đã nêu. Dự án chưa đạt mức tuyên bố bao phủ mọi lỗ hổng hay sẵn sàng thay thế một nền tảng SAST vận hành thực tế. Các giới hạn chính là chênh lệch độ sâu giữa ngôn ngữ, bỏ sót của bước phát hiện/đề cử, biến thiên từ dịch vụ mô hình và quy mô nhỏ của đánh giá CVE thực.
