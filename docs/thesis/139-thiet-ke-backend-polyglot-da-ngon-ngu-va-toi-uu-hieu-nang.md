# Thiết kế Chi tiết Backend Đa ngôn ngữ (Polyglot SAST) & Tối ưu Hiệu năng Aegis-SAST

> **Bối cảnh thực tế (từ lượt quét `VCNAPP_1796353501_3316b3`):** Khi quét một dự án thực tế gồm 1.874 tệp (`134 .py`, `60 .tsx`, `20 .ts`, `37 .yaml`, `30 .html`), backend hiện tại bộc lộ 3 điểm nghẽn cốt lõi khiến trải nghiệm chậm và thiếu độ phủ ngôn ngữ. Tài liệu này chẩn đoán chính xác nguyên nhân và thiết kế lại kiến trúc Backend **Polyglot (mọi ngôn ngữ) + High-Throughput + Real-time Streaming**.

---

## 1. Chẩn đoán 4 nguyên nhân khiến Backend hiện tại "chạy chậm & thiếu ngôn ngữ"

| # | Nguyên nhân gốc rễ (Root Cause) | Biểu hiện thực tế khi quét `VCNAPP` | Mức độ |
|---|---|---|---|
| 1 | **Hardcode chỉ 2 ngôn ngữ (`python` / `java`)** trong `aegis/web/scan_service.py` và `server.py` (`detect_language` chỉ đếm `.py` và `.java`). | Bỏ qua hoàn toàn `60 .tsx`, `20 .ts`, `37 .yaml` (Kubernetes/CI), `30 .html`, cũng như Go, PHP, C/C++, C#, Rust, Dockerfile, Terraform. | **Rất cao** |
| 2 | **Không lọc thư mục `tests/` & `labs/` trước bước AI Triage** + chạy chỉ `workers=2`. | Phát hiện `373` ứng viên (rất nhiều nằm trong `backend/tests/test_*.py`), gọi LLM 373 lần với 2 luồng → mất >15 phút và tốn token vô ích. | **Rất cao** |
| 3 | **Cắt log tiến độ ở ca thứ 150** (`if n > 150 and n != total: return` trong `scan_service.py`). | Từ ca `151/373` đến `372/373` không có event mới → người dùng nhìn vào tưởng backend bị treo/chết. | **Cao** |
| 4 | **Chưa có Content-Hash Caching & Batch Triage**: mỗi lần quét lại gọi LLM lại từ đầu cho cùng đoạn mã; mỗi finding gọi 1 request riêng lẻ. | Không tái sử dụng được kết quả triage của file không đổi; thời gian quét tăng tuyến tính theo số cảnh báo. | **Cao** |

---

## 2. Phân tách 4 trụ cột (Theo chuẩn khóa luận & sản phẩm)

- **Hiện trạng triển khai:** Đã có Semgrep runner, Python Call Graph + Taint Routes, Java intraprocedural routes, Evidence-Grounded AI Triage (S1), SQLAlchemy DB, SSE streaming, Remediation Agent và 208 Security Skills.
- **Khoảng trống kỹ thuật:** Chưa có bộ phân tích đa ngôn ngữ (Polyglot Orchestrator), chưa lọc test/vendor thông minh, concurrency LLM thấp (`workers=2`), chưa có cache theo hash nội dung và chưa tách Worker Queue riêng khỏi tiến trình FastAPI.
- **Đóng góp nghiên cứu:** Kiến trúc **Tiered Polyglot Neuro-Symbolic SAST** — kết hợp phân tích sâu (Call Graph + Taint Routes cho ngôn ngữ có grammar đầy đủ) với phân tích rộng (Semgrep Polyglot + Tree-sitter Universal AST + Secrets/IaC/SCA) và **Budgeted Batch AI Triage** (lọc theo mức ưu tiên, bắt buộc trích dẫn mã thật, cache theo fingerprint nội dung).
- **Giá trị trình diễn:** Quét 1 dự án full-stack thực tế (Python + TypeScript/React + Go + Java + YAML/Docker) trong **< 60–90 giây**, tìm được lỗi xuyên suốt cả Backend, Frontend, Config/IaC và Dependencies mà không bị treo hay tốn token vào unit tests.

---

## 3. Kiến trúc Backend Đa ngôn ngữ (Polyglot SAST Architecture)

```mermaid
flowchart TB
    IN["Target Codebase\n(ZIP · Git · Snippet · CI Webhook)"] --> PROF["1. Polyglot Repo Profiler\n(Detect ALL languages, exclude tests/vendor/minified)"]

    PROF -->|"Python · Java · JS/TS · Go · PHP · C/C++ · Rust · C# · Ruby"| ENG1["2A. Semgrep Polyglot Engine\n(Auto-select language rulesets + OWASP rules)"]
    PROF -->|"Python · Java · JS/TS · Go"| ENG2["2B. Tree-sitter Universal AST & Taint Engine\n(Call Graph · Sources/Sinks · Cross-file Routes)"]
    PROF -->|"All files"| ENG3["2C. Secrets & IaC Scanner\n(API Keys · Tokens · Dockerfile · K8s YAML · Terraform)"]
    PROF -->|"Manifests"| ENG4["2D. SCA Dependency Scanner\n(requirements.txt · package.json · go.mod · pom.xml · Cargo.toml)"]

    ENG1 & ENG2 & ENG3 & ENG4 --> NORM["3. Unified Finding Normalizer & Dedup\n(Canonical IR · Stable Fingerprint · Exclude/Tag Test Files)"]

    NORM --> CACHE{"4. Content-Hash\nVerdict Cache?"}
    CACHE -->|"Cache Hit"| REPORT
    CACHE -->|"Cache Miss"| PRIO["5. Smart Priority Queue\n(Skip/Defer test files · Sort Critical/High first · Token Budget)"]

    PRIO --> TRIAGE["6. Parallel Evidence-Grounded AI Triage\n(6-8 async workers · File-grouped batching · Citation Gate)"]
    TRIAGE --> VERIFY["7. Static Path & Verification Gate\n(Fail-open on API errors · Never drop without cited code)"]
    VERIFY --> REPORT["8. DB Persistence + SARIF / Markdown / Patch\n(Real-time SSE Heartbeat every 2s)"]
```

---

## 4. Ma trận Hỗ trợ Đa ngôn ngữ (All-Language Coverage Matrix)

| Nhóm ngôn ngữ | Đuôi tệp | Layer 1: Semgrep / Rules | Layer 2: AST / Taint | Layer 3: Secrets / IaC / SCA |
|---|---|---|---|---|
| **Python** | `.py` | Semgrep Python + Custom Aegis | Tree-sitter AST + Inter-procedural Call Graph + Taint Routes | `requirements.txt`, `pyproject.toml`, Secrets |
| **Java / Kotlin** | `.java`, `.kt` | Semgrep Java/Kotlin | Tree-sitter AST + Method/Controller Taint Routes | `pom.xml`, `build.gradle`, Secrets |
| **JavaScript / TypeScript / React** | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs` | Semgrep JS/TS/React/Node (XSS, Prototype Pollution, SSRF, SQLi, Command Inj) | Tree-sitter TS/JS AST + Express/Next.js Route & Sink Mapper | `package.json`, `package-lock.json`, Secrets |
| **Go** | `.go` | Semgrep Go (SQLi, CmdInj, Path Traversal, SSRF, TLS) | Tree-sitter Go AST + HTTP Handler Mapper | `go.mod`, Secrets |
| **PHP** | `.php` | Semgrep PHP (RCE, SQLi, LFI/RFI, Deserialization, XSS) | Pattern & Sink Mapper | `composer.json`, Secrets |
| **C / C++ / Rust / C# / Ruby** | `.c`, `.cpp`, `.h`, `.rs`, `.cs`, `.rb` | Semgrep Multi-lang OWASP & Memory/Injection rules | Universal Pattern Hunter | `Cargo.toml`, `.csproj`, `Gemfile`, Secrets |
| **IaC & Cloud Config** | `.yaml`, `.yml`, `.tf`, `Dockerfile`, `.json` | Semgrep Dockerfile / Kubernetes / Terraform rules | Privileged container, root user, open CIDR, plaintext secret checks | Hardcoded credentials & misconfigs |

---

## 5. Thiết kế Tối ưu Hiệu năng (Giảm thời gian quét từ 15 phút → < 60 giây)

1. **Smart Exclusion & Test-File Separation:**
   - Mặc định bỏ qua thư mục không phải mã nguồn sản xuất khi chạy AI triage: `tests/`, `test/`, `__tests__/`, `spec/`, `mocks/`, `fixtures/`, `labs/`, `docs/`, `*.min.js`, `*.svg`, `*.png` (vẫn có tùy chọn checkbox `Include test files` nếu người dùng muốn quét cả test).
   - Ở `VCNAPP`, chỉ riêng bước này đã cắt giảm ngay ~60% ứng viên nhiễu (không đốt 200+ call LLM vào file unit test!).
2. **Parallel Async LLM Triage + Rate-Limited Concurrency:**
   - Tăng từ `workers=2` lên `workers=6` (cấu hình được qua `AEGIS_TRIAGE_WORKERS`), kèm `timeout=45s` và `max_findings_ai=100` (ưu tiên Critical/High trước; phần dư Low/Info giữ trạng thái `needs-review` thay vì treo hàng chục phút).
3. **Content-Hash Verdict Cache (trong SQLite/PostgreSQL):**
   - Khóa cache = `sha256(file_content_window + rule_id + cwe + model_name)`. Quét lại repo chỉ triage những file thực sự thay đổi → lượt quét thứ 2 nhanh gấp **10x–20x**.
4. **Progress Heartbeat không bao giờ bị im lặng:**
   - Bỏ điều kiện cắt log `if n > 150: return`. Luôn emit sự kiện `triage` mỗi 5 ca (hoặc mỗi 2 giây) kèm `triaged / total`, `kept`, `dismissed`, `eta_seconds` qua SSE!

---

## 6. Lộ trình Triển khai Code (3 bước gọn, thấy kết quả ngay)

1. **Bước 1 (Polyglot Profiler + Multi-Language Scan Service):**
   - Bỏ giới hạn chỉ `python`/`java` trong `server.py` và `scan_service.py` → chấp nhận `auto` (quét **tất cả ngôn ngữ có trong repo**), thêm `javascript`, `typescript`, `go`, `php`, `c`, `cpp`, `csharp`, `rust`, `ruby`, `iac`.
   - Bổ sung bộ **Polyglot Pattern & Secrets & IaC Engine** (JS/TS/React, Go, PHP, Dockerfile, Kubernetes YAML, Secrets) chạy song song với Semgrep và Python/Java AST Taint.
2. **Bước 2 (Tối ưu Tốc độ & Không bao giờ treo log):**
   - Mặc định bỏ qua file test (`tests/`, `test_*.py`, `*.spec.ts`) khỏi AI triage nặng (tránh đốt 15 phút trên `VCNAPP`).
   - Nâng `workers=6`, thêm `max_ai_findings` budget (ưu tiên Critical/High trước), và bỏ giới hạn cắt log 150 event để SSE luôn báo tiến độ sống liên tục.
3. **Bước 3 (Kết nối lên UI):**
   - Cập nhật dropdown Language trên `Scans` & `Settings` thành **All Languages (Auto)** + danh sách đầy đủ (Python, Java, JS/TS, Go, PHP, C/C++, Rust, IaC/Docker/K8s), hiển thị phân bố ngôn ngữ ngay trên kết quả quét.
