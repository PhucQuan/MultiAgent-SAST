# Aegis-SAST

Aegis-SAST là nền tảng phân tích mã nguồn tĩnh (SAST) đa ngôn ngữ kết hợp **AI giảm báo nhầm có bằng chứng**, **Đa tác tử tự trị (Autonomous Multi-Agent)** và **Tự động vá lỗi có kiểm chứng (AI Auto-Fix + Git Auto-PR)**. Lõi phân tích chuyên sâu nhất cho **Python và Java** (có số đo OWASP Benchmark), đồng thời mở rộng **12 ngôn ngữ & hạ tầng** (`Python, Java, TypeScript/JS, Go, PHP, C, C++, C#, Ruby, Rust, Dockerfile/K8s/Terraform` + Secrets) qua **378 luật Semgrep AST/Taint**.

## Cách hoạt động

Tài liệu bảo vệ khóa luận gồm [thiết kế hệ thống và danh mục chức năng](docs/thesis/150-thiet-ke-he-thong-va-chuc-nang-aegis-sast.md) và [kịch bản trình bày, demo và nghiệm thu](docs/thesis/151-kich-ban-bao-cao-va-nghiem-thu.md).

```mermaid
flowchart LR
    A[Mã nguồn dự án] --> B[Bộ dò Semgrep]
    A --> C[Đề cử tuyến: nguồn dữ liệu người dùng tới điểm nguy hiểm]
    A --> S[Tự sinh kỹ năng theo dự án: vai trò bảo mật của hàm tiện ích]
    B --> D[Gộp cảnh báo và đóng gói bằng chứng]
    C --> D
    S --> D
    D --> E{Loại lỗi cần theo dõi luồng dữ liệu?}
    E -- Không --> F[Luật kiểm tra thuật toán, cờ bảo mật]
    E -- Có --> G[Bộ lọc có bằng chứng bằng mô hình ngôn ngữ]
    F --> H[Báo cáo JSON, Markdown, SARIF và bảng điều khiển web]
    G --> H
```

1. **Đề cử tuyến bằng phân tích cấu trúc mã.** Python: đồ thị lời gọi giữa các hàm và tệp. Java: cây cú pháp, theo dõi dữ liệu trong phương thức, kể cả qua bộ sưu tập và lớp bọc yêu cầu, và đọc cấu hình `.properties` của dự án.
2. **Tự sinh kỹ năng theo dự án.** Trước khi lọc, mô hình đọc mã thật của các hàm tiện ích dùng chung và các tệp chúng dùng, rồi ghi lại vai trò bảo mật của từng hàm (nguồn, làm sạch, chuyển tiếp, điểm nguy hiểm, trung tính). Mỗi mục được kiểm chứng bằng mã; mục không qua bị hạ mức. Bước này không đọc nhãn benchmark.
3. **Phân loại có bằng chứng.** Mô hình chỉ được loại một cảnh báo khi trích dẫn được vị trí có thật trong gói bằng chứng. Thiếu căn cứ thì cảnh báo vẫn được giữ để người xem.
4. **Luật cho loại lỗi không cần luồng dữ liệu** (băm yếu, mã hóa yếu, số ngẫu nhiên yếu, cookie thiếu cờ secure).

## Cài đặt

Python 3.10 trở lên; Node.js nếu muốn dùng bảng điều khiển web.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest tests_v3 -q
```

Sao chép `.env.example` thành `.env.local` và điền máy chủ mô hình (địa chỉ kết thúc bằng `/v1`), khóa và tên mô hình. Không có mô hình vẫn quét được, chỉ không có bước lọc.

## Dùng

**Giao diện web** (lần đầu chạy `npm.cmd install` trong `apps/findings-dashboard`):

```powershell
scripts\chay_web.cmd
```

Mở `http://localhost:3000`, bấm **New scan**, nhập thư mục dự án và bật "Enable AI triage overlay" để dùng bộ lọc có bằng chứng. Bảng điều khiển hiện cảnh báo, đường đi dữ liệu, mã nguồn, lập luận và gợi ý sửa; xuất được SARIF và Markdown. Không có Node.js thì `python -m aegis serve` mở trang gọn ở `http://localhost:8000`.

**Dòng lệnh:**

```powershell
python -m aegis scan "D:\du-an" --strategy S1 --trace-routes --config rules/semgrep-oss-full -o "D:\aegis_work\ket-qua"
```

## Chấm OWASP Benchmark

Chạy một lệnh để chấm cả Python và Java rồi in bảng scorecard: `scripts\cham_benchmark.cmd test D:\BenchmarkPython D:\BenchmarkJava`. Hướng dẫn từng bước cho người chấm: [docs/HUONG-DAN-CHAM-BENCHMARK.md](docs/HUONG-DAN-CHAM-BENCHMARK.md).

```powershell
python scripts/run_trace_e2e.py dev --benchmark-root "D:\BenchmarkPython" --routes-per-cwe --project-skills
python scripts/run_java_benchmark.py dev --benchmark-root "D:\BenchmarkJava" --project-skills
```

Mỗi bộ benchmark được chia cố định thành tập phát triển (`dev`) và tập thi (`test`) theo băm tên ca. Chỉ chỉnh trên `dev`; `test` chạy một lần sau khi khóa cấu hình. Việc chọn tuyến không đọc nhãn chuẩn; nhãn chỉ dùng để chấm sau cùng. Lượt chạy có lỗi gọi API bị đánh dấu không hợp lệ.

Kết quả trên hai tập thử nghiệm (0 lỗi gọi dịch vụ) đạt F1 0,916 trên 887 ca Python và 0,840 trên 1.931 ca Java. Score OWASP (TPR − FPR) là +88,9% cho Python và +60,2% cho Java. Lượt đo Python dùng bộ chạy đã sửa trên tập ca từng được dùng để dò lỗi phương pháp, nên tập này thiếu tính độc lập. Kết quả trên mẫu cân bằng 20 ca riêng được lưu theo hồ sơ `seed=99`. [Hồ sơ OWASP](docs/thesis/129-tong-ket-nghiem-thu-giam-false-positive.md), [kết quả mẫu 20 ca](artifacts/aegis_v3/owasp_heldout_seed99/summary.md)

## Cấu trúc kho mã

| Thư mục | Nội dung |
|---|---|
| `aegis/` | Lõi v3: bộ dò Semgrep + Polyglot (`detect/`), đề cử tuyến Python/Java (`trace/`), 208 kỹ năng bảo mật (`skills/`), lọc có bằng chứng (`triage/`), tự động vá lỗi & Verification Gate (`remediate/`), đa tác tử tự trị ARTEN (`autonomous/`), tích hợp Git/CI (`ci/`), CSDL SQLAlchemy (`db/`), máy chủ web FastAPI (`web/`) |
| `apps/findings-dashboard/` | Bảng điều khiển Web Enterprise (Next.js 16, Light/Dark mode, 9 phân hệ vận hành) |
| `rules/semgrep-oss-full/` | 335 luật Semgrep AST cho Python (dùng cho cả OWASP Benchmark & quét thực tế) |
| `rules/polyglot-semgrep/` | 9 bộ luật Semgrep AST & Taint-mode (43 luật) cho Java, JS/TS, Go, PHP, C/C++, C#, Ruby, Rust và IaC |
| `docker-compose.yml` | Cấu hình FastAPI, Next.js, PostgreSQL 15 và Redis 7. Lượt quét web hiện chạy bằng luồng nền trong FastAPI. |
| `scripts/` | Lệnh chạy web, quét, chấm benchmark |
| `tests_v3/` | Kiểm thử đơn vị & tích hợp (backend, remediation, CI HMAC, autonomous, polyglot) |
| `examples/` | Mã có lỗ hổng để thử nhanh |
| `datasets_manifest/`, `scripts/datasets/` | Danh sách và script tải tập CVE thật (Python, CWE-Bench-Java) dùng để kiểm chứng |
| `docs/thesis/` | Tài liệu khóa luận, kịch bản bảo vệ và bản nộp trong thư mục `nop-bai/` |

Mã của các phiên bản cũ (`aegis_sast`, `backend`, `ai`, tích hợp AgentGG...) đã được gỡ khỏi nhánh chính; bản lưu ở thẻ Git `legacy-truoc-don-dep`.

## Giới hạn

- Kết quả benchmark là trên OWASP Benchmark, bộ mã sinh tự động có cấu trúc lặp lại; thí điểm sơ bộ trên 16 CVE Python cho thấy hiệu quả thấp hơn nhiều (xem [docs/thesis/132-du-lieu-kiem-chung-cve.md](docs/thesis/132-du-lieu-kiem-chung-cve.md)), nên kết quả benchmark không nên suy ra cho dự án thật.
- Phân tích Java hiện theo dõi dữ liệu trong phạm vi một phương thức; Python có phân tích liên tệp.
- Đề cử tuyến Java đã gắn vào `aegis scan` (dùng `--language java --trace-routes`), nhưng điểm Java F1 0,840 là kết quả của `scripts/run_java_benchmark.py`. Đường `aegis scan` giữ mọi tuyến trong mỗi ca thay vì tuyến điểm cao nhất cho từng loại lỗi, nên chưa được đo đầy đủ; thử trên 100 ca dev cho F1 0,717 (mẫu nhỏ, độ tin cậy thấp).
- Kết quả phụ thuộc mô hình ngôn ngữ và không hoàn toàn tất định; hồ sơ chạy ghi tên mô hình và dấu vân tay lời nhắc.
