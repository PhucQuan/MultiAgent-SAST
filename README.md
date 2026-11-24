# Aegis-SAST

Aegis-SAST là công cụ phân tích tĩnh bảo mật có kết hợp mô hình ngôn ngữ. Hệ thống tìm cảnh báo bằng luật và phân tích mã, đóng gói bằng chứng, triage cảnh báo, kiểm tra một phần hồ sơ đường đi và xuất báo cáo để con người rà soát.

## Kiến trúc

```mermaid
flowchart LR
    A[Python Source Repository] --> B[AST Parsing and Call Graph]
    A --> C[Aegis and Semgrep Static Rules]
    B --> D[Source-to-Sink Route Candidates]
    C --> E[Finding Normalization and Evidence]
    D --> E
    E --> F[Evidence-Grounded LLM Triage]
    F --> G[Static Path Consistency Check]
    G --> H[JSON, Markdown, SARIF Reports]
    H --> I[OWASP Evaluation and Analyst Review]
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

Quét một dự án Python bằng bộ phân tích và S1:

```powershell
python -m aegis --mode research --workers 1 scan "D:\duong-dan\du-an" --strategy S1 --trace-routes --config rules/semgrep-oss-full -o "D:\aegis_work\ket-qua-quet"
```

Kết quả gồm JSON, Markdown và SARIF. Khi chưa đủ bằng chứng, cảnh báo được giữ để rà soát; bộ kiểm tra đường đi thử nghiệm không được dùng để loại cảnh báo trong cấu hình benchmark chuẩn.

## Giao diện web

Một lệnh mở cả máy chủ quét và bảng điều khiển (cần Node.js; lần đầu chạy `npm.cmd install` trong `apps/findings-dashboard`):

```powershell
scripts\chay_web.cmd
```

Mở `http://localhost:3000`, bấm **New scan**, nhập thư mục dự án Python rồi bật "Enable AI triage overlay" để dùng bộ lọc có bằng chứng bằng mô hình (không bật thì chạy không cần mô hình). Bảng điều khiển hiện cảnh báo, đường đi dữ liệu từ nguồn tới điểm nguy hiểm, mã nguồn, lập luận và gợi ý sửa. Máy chủ quét luôn chạy Aegis v3 (phân tích tuyến cộng bộ lọc có bằng chứng).

Nếu không có Node.js, `python -m aegis serve` mở một trang gọn (cổng 8000) chỉ gồm quét, xem kết quả và bảng so sánh với SAST truyền thống.

## Chấm OWASP Benchmark Python

Tải OWASP Benchmark Python 0.1 và giải nén; thư mục gốc cần có `testcode/` và đúng tệp `expectedresults-0.1.csv`. Lệnh dưới đây chạy cấu hình cố định và sinh bảng theo nhóm CWE cùng TP, FP, FN, TN, Precision, Recall và F1:

```powershell
scripts\chay_aegis.cmd bench "D:\BenchmarkPython"
```

Kết quả ở `D:\aegis_work\owasp_benchmark_standard\summary.json`. Hồ sơ ghi mã phiên bản, dấu vân tay dữ liệu, lời nhắc, tên mô hình và máy chủ đã bỏ thông tin nhạy cảm. Cấu hình cố định gồm bộ dò Aegis và Semgrep, đề cử tuyến Python và S1; giữ cảnh báo khi thiếu bằng chứng; không bật cổng hay hội đồng nhiều vai.

Nếu lệnh kết thúc với lỗi gọi API, bảng được đánh dấu không hợp lệ và không dùng để báo cáo. Mô hình bên ngoài có thể thay đổi cách trả lời giữa các lần chạy; dùng đúng phiên bản, máy chủ và dấu vân tay trong tệp kết quả khi so sánh hai máy. Không chỉnh lời nhắc dựa trên tập thi.

**Lưu ý về bằng chứng hiện có:** các điểm triage trước đây trên tập thi 887 ca đã bị rút khỏi kết luận sau khi phát hiện bộ chạy cũ dùng nhãn CWE để chọn tuyến trước khâu triage. Tập thi này đã được dùng để dò lỗi phương pháp, nên kết quả chạy lại không còn là đánh giá giữ kín độc lập. Cần bộ dữ liệu kiểm chứng mới để đưa ra điểm tích hợp có thể trích dẫn trong nghiên cứu. Đường cơ sở lịch sử Aegis + Semgrep không triage đạt 14,91/100 theo scorecard OWASP trên 1.230 ca; đây không phải điểm của toàn pipeline.

## Cấu trúc kho mã

- `aegis/`: pipeline nghiên cứu v3, CLI, phân tích tuyến, triage, báo cáo và đánh giá.
- `aegis_sast/`: lõi quét và các thành phần sản phẩm đa ngôn ngữ.
- `tests_v3/`, `tests/`: kiểm thử cho hai vùng triển khai.
- `docs/thesis/`: tài liệu khóa luận, kiến trúc, kết quả và kế hoạch nghiên cứu.
- `scripts/`: lệnh quét, chấm, xuất và kiểm tra môi trường.

## Tài liệu nên đọc

- [Tổng quan hiện trạng](docs/thesis/00-tong-hop-da-lam.md)
- [Kiến trúc hiện tại và hướng hoàn thiện](docs/thesis/04-kien-truc-muc-tieu.md)
- [Tổng kết nghiệm thu: giảm báo nhầm so với SAST truyền thống](docs/thesis/129-tong-ket-nghiem-thu-giam-false-positive.md)
- [Kết quả OWASP và hướng cải thiện](docs/thesis/127-ket-qua-tap-thi-va-huong-cai-thien.md)
- [Thiết kế nghiên cứu trên CVE](docs/thesis/126-thiet-ke-agent-lan-theo-ma-tim-cve.md)
- [Hướng dẫn chạy v3](HUONG_DAN_AEGIS_V3.md)

## Tình trạng hoàn thiện

Đây là nguyên mẫu nghiên cứu có thể cài đặt, chạy và đánh giá theo một cấu hình benchmark chuẩn. Dự án chưa đạt mức tuyên bố bao phủ mọi lỗ hổng hay sẵn sàng thay thế một nền tảng SAST vận hành thực tế. Các giới hạn chính là chênh lệch độ sâu giữa ngôn ngữ, bỏ sót của bước phát hiện/đề cử, biến thiên từ dịch vụ mô hình và quy mô nhỏ của đánh giá CVE thực.
