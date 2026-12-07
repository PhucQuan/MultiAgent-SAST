# BÁO CÁO TUẦN 9: HOÀN THIỆN NỀN TẢNG POLYGLOT SAST, AI AUTO-FIX & ENTERPRISE WEB UI

**Đề tài:** Aegis-SAST — Hệ thống phân tích mã nguồn tĩnh (SAST) kết hợp Multi-Agent AI & Tự động vá lỗi  
**Thời gian thực hiện:** 01/12/2026 – 07/12/2026  
**Nhánh đồng bộ chính thức:** `main` (đồng bộ từ `codex/pathgate-dev-cve` & bản redesign giao diện `7cf3b36`)  

---

## 1. Mục tiêu của tuần 9

Sau khi hoàn tất chấm tập test OWASP Benchmark (Python & Java) ở tuần 8, tuần 9 nhóm tập trung nâng cấp Aegis-SAST từ mức công cụ dòng lệnh/nghiên cứu lên **nền tảng vận hành Web Enterprise hoàn chỉnh theo vòng lặp khép kín**:
1. **Mở rộng phân tích đa ngôn ngữ (Polyglot SAST)** từ 2 ngôn ngữ (Python, Java) lên **12 nhóm ngôn ngữ & hạ tầng** + bộ phát hiện khóa bí mật (Secrets), đồng thời tăng tốc độ quét và AI triage.
2. **Xây dựng luồng vận hành khép kín (Closed-loop Remediation & CI/CD):** Quét lỗi → AI (`Qwen/Qwen3.8-27B-FP8`) sinh bản vá kèm **Verification Gate** → Người vận hành duyệt diff → Tự động tạo nhánh `aegis-fix/*`, `git commit` / mở GitHub Pull Request → Đồng bộ CI/CD.
3. **Nâng cấp Autonomous Multi-Agent & Kho tri thức bảo mật:** Tích hợp kiến trúc đa tác tử tự trị (Goals → Planner ↔ Knowledge Graph → Workers → Reporter) cùng **208 Security Skills** và lưu trữ bền vững trên CSDL SQLAlchemy (`aegis.db`).
4. **Hoàn thiện giao diện Web Enterprise (Light & Dark Mode):** Hợp nhất bản thiết kế Dashboard mới (`7cf3b36`), chuẩn hóa 100% tiếng Anh, khử tràn bảng, khử mock/hardcode, và đồng bộ toàn bộ mã nguồn lên nhánh `main`.

---

## 2. Các hạng mục kỹ thuật đã hoàn thành

| Phân hệ | Thành phần / Mã nguồn chính | Kết quả đạt được trong tuần 9 |
|---|---|---|
| **Polyglot Engine (12 ngôn ngữ)** | `aegis/detect/polyglot.py`, `aegis/web/scan_service.py`, `aegis/web/legacy_report.py` | Mở rộng hỗ trợ `Python`, `Java/Kotlin`, `TypeScript/React`, `JavaScript/Node.js`, `Go`, `PHP`, `C`, `C++`, `C#`, `Ruby`, `Rust`, `IaC (Dockerfile/K8s YAML/Terraform)` + Universal Secrets (`CWE-798`). Tự động loại nhiễu thư mục/file unit test (`tests/`, `test_*.py`, `*.spec.*`). |
| **Tối ưu hiệu năng AI Triage** | `aegis/web/scan_service.py` | Tăng song song AI triage từ `workers=2` lên `workers=6`, sắp xếp ưu tiên `CRITICAL`/`HIGH` trước, giới hạn ngân sách LLM hợp lý (`AEGIS_MAX_AI_FINDINGS=80`), loại bỏ lỗi im lặng log sau mốc 150 ứng viên. |
| **CSDL & Single Source of Truth** | `aegis/db/{models.py, store.py}`, `aegis/web/server.py` | Lưu trữ SQLAlchemy 2.0 (`SQLite` mặc định `aegis.db`, hỗ trợ `PostgreSQL` qua `AEGIS_DATABASE_URL`) với 8 bảng (`projects`, `scans`, `review_dispositions`, `remediation_patches`, `ci_integrations`, `users`, `api_tokens`, `audit_logs`). Mọi lượt quét (Code Scanner, Git, ZIP, CI/CD, Autonomous Agent) đều lưu thống nhất vào DB + `SARIF/MD/JSON`. |
| **AI Auto-Fix All & Verification Gate** | `aegis/remediate/agent.py`, `aegis/ci/gitbot.py`, `aegis/web/server.py` | Gọi trực tiếp LLM thật (`OpenAICompatLLM.chat_json` + `extract_json`), bỏ giới hạn Top 5 sang **Parallel Fix-All Background Job** (`POST /api/v1/scan/{sid}/auto-fix-batch`, `GET /api/v1/fix-jobs/{job_id}`), kiểm chứng cú pháp AST & xác minh loại bỏ lỗ hổng (`GATE: PASSED`), cho phép duyệt `Approve & Commit` lên nhánh `aegis-fix/*` hoặc `Approve & Open PR`. |
| **Autonomous Multi-Agent + 208 Skills** | `aegis/autonomous/{engine.py, graph.py}`, `aegis/skills/registry.py` | Vận hành luồng ARTEN (`GoalsAgent → PlannerAgent ↔ KnowledgeGraph → Recon/Static/Hunter/SCA/Remediation Workers → ReporterAgent`), nạp **208 skills** từ 6 bộ chuẩn (Trail of Bits 99, Claude BugHunter 85, Find-CVE Agent 21, Aegis Core 1, Anthropic Security 1, Cloudflare Audit 1), lưu lịch sử phiên chạy bền vững ra ổ đĩa. |
| **Enterprise Web Dashboard** | `apps/findings-dashboard/` (9 module) | Hợp nhất bản redesign `7cf3b36` (Light/Dark mode tức thì không giật pha), Dashboard với KPI thực (`Security score`, `AI-Verified Actionable`, `False Positives Filtered`), bảng Findings & Reports không tràn ở `1440×900`, trang **CI/CD & Auto-Fix PR Center** 3 tab, khung chat **Autonomous Agent** toàn chiều rộng hỗ trợ render bảng GFM Markdown HTML. |
| **Triển khai đóng gói** | `docker-compose.yml` | Đóng gói đầy đủ 4 service (`PostgreSQL 15`, `Redis 7`, `FastAPI Backend`, `Next.js Frontend`). |

---

## 3. Thống kê quét thực tế trên kho mã nguồn thật (Real-World Telemetry)

Trong tuần 9, hệ thống được kiểm chứng trực tiếp trên kho mã nguồn đa ngôn ngữ cỡ thực tế **VCNAPP** (71,5 MB, 1.874 tệp) cùng 2 dự án kiểm chuẩn (`demo-vuln-app`, `cross_file_rce`), lưu trữ đồng bộ trong `aegis.db` (tổng **6 lượt quét hoàn tất**, **3 kho mã nguồn**, **705 phát hiện** được quản lý):

### 3.1. So sánh hiệu năng & độ phủ trên dự án thật `VCNAPP` (Trước vs. Sau nâng cấp tuần 9)

| Tiêu chí đo trên `VCNAPP.zip` (71,5 MB · 1.874 tệp) | Trước nâng cấp (chỉ Python, `workers=2`) | Sau nâng cấp tuần 9 (Polyglot 12 ngôn ngữ, `workers=6`) | Cải thiện |
|---|---:|---:|---|
| **Số tệp mã nguồn phân tích được** | 134 tệp (chỉ `.py`) | **287 tệp** (134 Python, 80 TypeScript, 58 IaC/YAML/Docker, 13 JS, 2 Go) | **+114,2% độ phủ tệp** |
| **Thời gian quét toàn trình (Upload → SAST → AI Triage → Export)** | > 600 giây (dễ treo UI sau mốc 150) | **73,7 giây** (`69,26s` lõi quét) | **Nhanh hơn ~8 lần** |
| **Lọc nhiễu Unit Test tự động** | 0 (quét lẫn file test) | **Loại 54 ứng viên nhiễu** trong thư mục test | Giảm mạnh thời gian & nhiễu |
| **Số phát hiện actionable giữ lại** | 93 (3 Critical, 71 High, 19 Medium) | **300** (39 Critical, 201 High, 57 Medium, 3 Low) | Phát hiện thêm **36 Critical** đa ngôn ngữ |
| **Báo nhầm (False Positive) được AI lọc bỏ** | — | **41 cảnh báo bị loại bỏ có trích dẫn mã** (`Suppressed`) | Giảm tải rà soát thủ công |
| **Lỗ hổng thực tế đa ngôn ngữ được AI xác nhận (`Confirmed`)** | Chỉ Python | **Go** (`main.go:29` CWE-78 RCE), **TypeScript/React** (`secops-copilot.tsx:201,212` CWE-79 XSS), **Dockerfile/K8s** (`Dockerfile:4` CWE-798 Secret, `deployment.yaml`/`shop.yaml` CWE-250 Privileged), **Python** (`server.py:24`, `kubescape.py`, `ai_api.py`) | Bắt được đầy đủ cả Frontend, Backend & Hạ tầng |

### 3.2. Kết quả tự động vá lỗi bằng LLM thật (`Qwen/Qwen3.8-27B-FP8`) + Verification Gate

Hệ thống đã chạy thử nghiệm luồng **AI Auto-Fix** trên các lỗi đã xác nhận của `VCNAPP`:
- **Tổng số bản vá đã sinh & lưu trong hàng đợi duyệt (`AI Fix Approval Queue`):** **9 bản vá**.
- **Tỷ lệ vượt qua Verification Gate (kiểm tra cú pháp AST + xác minh xóa pattern lỗ hổng):** **9 / 9 (100% `GATE: PASSED`)**.
- **Phân bổ nguồn sinh bản vá:** **5 bản vá sinh trực tiếp từ `LLM AI` (`Qwen/Qwen3.8-27B-FP8`)** (cho `server.py`, `ai_api.py`, `shop.yaml`, `demo/deployment.yaml`, `system-monitor/deployment.yaml`) và **4 bản vá từ rule xác định** (cho `main.go`, `demo.yaml`, `docker-bench-security/deployment.yaml`, `health-check/deployment.yaml`).

---

## 4. Tổng hợp kết quả chấm Benchmark & Kiểm chứng chất lượng

### 4.1. Kết quả chấm trên OWASP Benchmark (tập held-out test, 0 lỗi gọi dịch vụ)

| Cấu hình / Bộ dữ liệu | Số ca | TP | FP | FN | Precision | Recall | F1 | OWASP Score (TPR − FPR) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Python** — Semgrep không lọc (Baseline SAST truyền thống) | 887 | 104 | 150 | 218 | 0,409 | 0,323 | 0,361 | — |
| **Python** — Semgrep + LLM triage | 887 | 104 | 27 | 218 | 0,794 | 0,323 | 0,459 | — |
| **Python** — Semgrep + Taint (chưa lọc LLM) | 887 | 316 | 326 | 6 | 0,492 | 0,981 | 0,656 | — |
| **Python — Aegis v3 (Taint + Skills + Evidence LLM Triage)** | **887** | **316** | **52** | **6** | **0,859** | **0,981** | **0,916** | **+88,9%** |
| **Python — Aegis v3 (chạy tái lập lần 2)** | 887 | 316 | 51 | 6 | 0,861 | 0,981 | **0,917** | **+89,1%** |
| **Java — Aegis v3 (Tree-sitter + Skills + Evidence LLM Triage)** | **1.931** | **976** | **342** | **29** | **0,741** | **0,971** | **0,840** | **+60,2%** |
| **Java — Aegis v3 (chạy tái lập lần 2)** | 1.931 | 975 | 340 | 30 | 0,741 | 0,970 | **0,841** | **+60,3%** |

**Cải thiện cốt lõi so với SAST truyền thống (Semgrep):**
- Trên OWASP Python: giảm **65,3%** báo nhầm so với Semgrep (`150 → 52`) và giảm **84,0%** báo nhầm sinh ra từ bước phân tích taint (`326 → 52`) mà không làm rơi lỗ hổng thật nào; **Recall tăng từ 32,3% lên 98,1%**, **F1 tăng từ 0,361 lên 0,916 (+0,555)**.
- **Phép thử độ bền biến đổi mã (L0 → L1 → L2 trên 100 ca dev):** F1 duy trì ổn định `0,935 → 0,947 → 0,947` khi xóa comment, xóa tên nhóm lỗi và đổi tên toàn bộ biến cục bộ.

### 4.2. Kiểm thử phần mềm tự động & QA giao diện tuần 9

| Hạng mục kiểm thử | Kết quả thực tế |
|---|---|
| **Backend Integration & Feature Tests** (`tests_v3/test_remediate_ci.py`) | **4/4 PASSED** (AI Remediation + Verification Gate + Git Branch Commit; CI HMAC Webhook; Autonomous ARTEN Pipeline; Polyglot Multi-language + Test Exclusion) |
| **Backend Web API Tests** (`tests_v3/test_web.py`) | Đã cập nhật và pass các bài test đa ngôn ngữ, upload, snippet, git URL validation |
| **Frontend TypeScript Static Check** (`npx tsc --noEmit`) | **0 lỗi** |
| **Live Browser E2E QA (`1440×900`, Light & Dark Mode)** | **6/6 PASS** trên toàn bộ 9 trang (`0` console error, `0` failed HTTP request) |

---

## 5. Minh chứng giao diện Web thực tế (`1440×900`)

### 5.1. Security Overview (Dashboard tổng quan & KPI thực tế)
![Security Overview Dashboard](screenshots/01-dashboard-overview.png)

### 5.2. Issues & Triage (Bảng quản trị lỗ hổng đa ngôn ngữ + AI Auto-Fix All)
![Issues and Triage](screenshots/02-issues-triage.png)

### 5.3. Autonomous Security Agent (208 Security Skills & Khung chat hợp nhất)
![Autonomous Security Agent](screenshots/03-autonomous-agent.png)

### 5.4. CI/CD & Auto-Fix PR Center (Hàng đợi duyệt bản vá LLM AI + Unified Diff + Git Commit/PR)
![CI/CD and Auto-Fix PR Center](screenshots/04-cicd-autofix-pr.png)

### 5.5. Audit Reports (Báo cáo kiểm toán đồng bộ từ Backend DB + xuất SARIF/MD/JSON/.patch)
![Audit Reports](screenshots/05-audit-reports.png)

---

## 6. Hạn chế hiện tại và kế hoạch tiếp theo

### Hạn chế cần nêu rõ
- **Phân tích Call-Graph Taint liên tệp** hiện mới triển khai sâu cho **Python** (Java phân tích trong phạm vi phương thức bằng Tree-sitter); các ngôn ngữ mới mở rộng (Go, TS/JS, PHP, C/C++, C#, Ruby, Rust, IaC) chạy qua engine Polyglot + Semgrep + Evidence-Grounded AI Triage.
- **Một số trường hợp phức tạp trong AI Auto-Fix** (ví dụ lỗ hổng phụ thuộc cấu trúc nhiều tệp hoặc Dockerfile cần kiến trúc lại) có thể bị LLM bỏ qua nếu JSON trả về không khớp vùng dòng hợp lệ; hệ thống ghi rõ lý do bỏ qua thay vì sinh bản vá sai.
- **Đánh giá CVE thực tế** (tập 16 CVE Python tuần 8) cho thấy tỷ lệ phát hiện còn thấp (2/16 sau triage) do xếp hạng ưu tiên ứng viên và lỗ hổng logic — đây vẫn là hướng nghiên cứu trọng tâm.

### Kế hoạch tuần tới
1. Đưa bộ chấm **Polyglot & Real-World Patch Verification Benchmark** (đo tỷ lệ bản vá AI vượt qua cả AST Gate lẫn Unit Test trong sandbox Docker cô lập).
2. Cải thiện phân tích liên phương thức cho **Java** để kéo giảm FPR (từ `36,9%` xuống dưới `15%`) và nâng OWASP Java Score từ `+60,2%` lên trên `+80%`.
3. Hoàn thiện kiểm thử tải & dựng thử toàn bộ stack bằng `docker-compose up --build`.
