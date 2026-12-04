# Master Plan: Kiến trúc Aegis-SAST v4 (Hợp nhất DeepAudit · Shannon · ARTEN · Nghiên cứu SOTA & Enterprise UI Refactor)

> **Mục tiêu:** Nâng cấp toàn diện Aegis-SAST từ nguyên mẫu SAST lai sang một **nền tảng AI Code Security chuẩn nghiên cứu & vận hành**, vừa **tăng độ phủ (Recall)**, vừa **giữ độ chính xác cao (Precision)**, có **kiểm chứng thực chứng (Shannon/Witness + Patch Gate)** và **giao diện Enterprise phẳng, dễ vận hành, sạch 100% AI slop**.

---

## 1. Phân tách 4 trụ cột (Theo chuẩn khóa luận & sản phẩm)

| Trụ cột | Nội dung |
|---|---|
| **Hiện trạng triển khai** | Aegis v3 đã có lõi Tree-sitter AST, Call Graph Python, Semgrep, Evidence-Grounded AI Triage (S1), SQLAlchemy DB (`aegis.db`/PostgreSQL), SSE streaming, AI Remediation Agent + AST/Pattern Verification Gate, Git Auto-Branch/Commit/PR, 208 Security Skills (Trail of Bits, Anthropic, Cloudflare, Find-CVE, BugHunter) và ARTEN Autonomous Multi-Agent console. |
| **Khoảng trống kỹ thuật** | (1) Chưa có **RAG Code Chunker (Tree-sitter AST + Vector Index)** để agent truy hồi ngữ cảnh liên tệp quy mô lớn như DeepAudit; (2) Security Tool Suite chưa gộp đủ 3 lớp **SAST + Secrets (Gitleaks/TruffleHog) + SCA/Deps (pip-audit/OSV)**; (3) **Shannon/Docker Sandbox Witness Verifier** (`aegis/witness/shannon.py`) chưa nối tự động vào vòng lặp xác minh lỗ hổng & test bản vá; (4) Giao diện còn quá nhiều tab trùng lặp (`Issues`/`Triage`/`Workbench`), còn tàn dư pill `rounded-full` & `border-t-[3px]` màu mè, và trang **CI/CD & Git** mới là snippet copy-paste chứ chưa phải bảng điều khiển vận hành thật. |
| **Đóng góp nghiên cứu (SOTA-grounded)** | Kiến trúc **Neuro-Symbolic Autonomous Auditing** kết hợp 4 hướng nghiên cứu hàng đầu: **(1) IRIS (ICLR 2025)** — LLM suy luận đặc tả nguồn/đích cho phân tích tĩnh; **(2) RepoAudit (ICML 2025)** — kiểm toán tự trị hướng nhu cầu nhạy đường đi có Agent Memory & Validator; **(3) ARTEMIS** — điều phối `Goals → Planner ⇄ Knowledge Graph → Workers → Stop → Reporter`; **(4) Shannon Witness Verification** — kiểm chứng tái hiện trong sandbox cô lập trước khi kết luận hoặc mở PR vá lỗi. |
| **Giá trị trình diễn (Demo)** | Một nền tảng quản trị bảo mật mã nguồn gọn gàng như Wiz / Palo Alto Prisma Cloud / Datadog Security: upload `.zip` hoặc kết nối Git repo → ra lệnh cho Multi-Agent → theo dõi trực quan Tool Calls, Skills, Knowledge Graph → xem Taint Flow phẳng sắc nét → kiểm chứng Witness/Patch → tự động tạo PR trên GitHub/GitLab. |

---

## 2. Cơ sở Nghiên cứu Khoa học & Tham chiếu Công cụ SOTA

| Công trình / Hệ thống | Ý tưởng cốt lõi | Cách tích hợp vào Aegis-SAST v4 |
|---|---|---|
| **IRIS** (*ICLR 2025*, Li et al.) | Dùng LLM suy luận tự động đặc tả `Source / Sink / Sanitizer` theo ngữ cảnh repo rồi đẩy vào bộ phân tích tĩnh (CodeQL/Semgrep/Taint) → tăng mạnh Recall so với luật tĩnh cố định. | Kết hợp `aegis/spec/` (taint labeler + emitter) với `ReconWorker` để tự sinh đặc tả nguồn/đích cho framework lạ (FastAPI custom auth, internal SDK) trước khi chạy taint. |
| **RepoAudit** (*ICML 2025*, Guo et al.) | Agent duyệt mã theo nhu cầu (*demand-driven*) dựa trên đồ thị phụ thuộc, dùng **Agent Memory** tránh đọc lại và **Validator Agent** kiểm tra tính khả thi của đường đi (*path-sensitivity*). | Nâng cấp `KnowledgeGraph` thành **Agent Memory** lưu `call_edges`, `sanitizers`, `summary_cache` cho từng hàm; bổ sung bước **Path-Feasibility Validator** (điều kiện nhánh `if/else`, kiểu dữ liệu, kiểm tra ranh giới). |
| **DeepAudit** (`refs/DeepAudit`) | 4 trụ cột: Multi-Agent (Orchestrator/Recon/Analysis/Verification) + **RAG Pipeline (Tree-sitter AST Chunker + Embedding + Vector DB)** + **Security Tool Suite (SAST/Secrets/Deps)** + **Docker Isolated Sandbox** + PostgreSQL. | Chuẩn hóa 4 trụ cột này trên nền Aegis v3: bổ sung AST Code Chunker + hybrid search, gộp thêm Secrets & SCA scanner (`aegis/context/sca.py`), và cấu hình PostgreSQL + Redis cho production. |
| **Shannon / Witness** (`aegis/witness/shannon.py`) | Nguyên tắc *Evidence / Witness before Verdict*: với lỗi Critical (RCE, SQLi, Path Traversal), chạy kiểm chứng độc lập trong container cô lập (không mạng, timeout chặt) để chứng minh khả năng kích hoạt hoặc chứng minh bản vá hoạt động. | Bật tùy chọn **Sandbox Witness Verification** cho các lỗi `CRITICAL` và chạy **Regression Test Gate** khi `RemediationWorker` tạo bản vá trước khi mở PR. |
| **Trail of Bits / Anthropic / Cloudflare Skills** (`refs/external_skills/`) | Chuyên môn hóa quy trình audit: `audit-context-building` → `static-analysis` / `sharp-edges` / `insecure-defaults` → `fp-check` (6 cổng loại trừ báo động giả). | Nạp trực tiếp nội dung checklist của các skill được chọn vào system prompt của từng Worker Agent (không chỉ gắn nhãn) để ép Agent tuân thủ quy trình kiểm toán chuẩn. |

---

## 3. Kiến trúc Hệ thống Hợp nhất (Aegis-SAST v4 Target Architecture)

```mermaid
flowchart TB
    USER["Security Engineer / Developer\n(Upload ZIP · Git Repo · Chat Objective · CI Webhook)"] --> GW["API Gateway (FastAPI REST + SSE + Auth)"]

    subgraph ORCH["Autonomous Multi-Agent Core (ARTEN + RepoAudit)"]
        GOALS["Goals Agent\n(Decompose Objectives & CWE Focus)"]
        PLAN["Planner Agent\n(Reads Knowledge Graph, Issues Intents)"]
        RECON["Recon & Context Worker\n(AST Chunker · Entrypoints · Framework Map)"]
        HUNTER["Analysis & Hunter Workers\n(Semgrep · Taint Routes · IRIS Spec · Deep Hunt)"]
        VERIFY["Verification & FP-Check Worker\n(6-Gate FP Check · Path Feasibility · Citations)"]
        FIX["Remediation & GitBot Worker\n(Diff Gen · AST/Rescan/Test Gate · Branch & PR)"]
        REPORT["Reporter Agent\n(Executive MD · SARIF v2.1 · JSON · Patch)"]
    end

    subgraph MEM["Knowledge & RAG Layer"]
        KG[("Knowledge Graph & Agent Memory\n(Assets · Call Edges · Facts · Intents · Findings)")]
        RAG["AST Code Chunker + Hybrid Index\n(Tree-sitter Symbols · Embeddings · CWE/CVE KB)"]
        SKILLS["Skill Registry (208+ Skills)\n(Trail of Bits · Anthropic · Cloudflare · BugHunter)"]
    end

    subgraph TOOLS["Security Tool Suite & Sandbox"]
        SAST["SAST Engines\n(Semgrep · Tree-sitter Taint · Custom Rules)"]
        SEC["Secrets & SCA\n(Secret Patterns · OSV / pip-audit / npm audit)"]
        SANDBOX["Isolated Docker Sandbox (Shannon)\n(Witness Validation · Patch Unit-Test Gate)"]
    end

    DB[("Persistent Storage\nSQLite (Local) / PostgreSQL (Prod)")]

    GW --> GOALS --> PLAN
    PLAN <--> KG
    PLAN --> RECON & HUNTER & VERIFY & FIX
    RECON & HUNTER & VERIFY & FIX --> KG
    RECON & HUNTER <--> RAG
    PLAN & VERIFY <--> SKILLS
    HUNTER --> SAST & SEC
    VERIFY & FIX -. optional isolated verify .-> SANDBOX
    KG --> REPORT --> DB
    GW <--> DB
```

---

## 4. Tái cấu trúc Giao diện & Vận hành (Anti-AI-Slop Enterprise Refactor)

### 4.1. Các lỗi UI/UX đã nhận diện cần dọn triệt để
1. **Loại bỏ hoàn toàn chi tiết "nhìn rất AI":**
   - Bỏ các thẻ KPI có viền màu trên đầu (`border-t-[2px]` / `border-t-[3px]`) — thay bằng dải metric liền khối hoặc viền trung tính `1px`.
   - Bỏ các pill tròn vo (`rounded-full`) màu pastel rải rác (`CWE-78`, `A03:2021`, `Confidence 100%`) — thay bằng **metadata key-value phẳng** hoặc tag vuông bo `3px` đơn sắc, chỉ dùng chấm màu `6px` cho Severity.
   - Bỏ nút nổi `Copilot ASK` che góc dưới phải (đã có nút `Assistant` trên TopBar + `Ctrl+J`).
   - Bỏ nút đổi Dark/Light theme bị lặp ở header các trang con.
2. **Gom gọn Navigation từ 10 mục trùng lặp xuống 6 module vận hành mạch lạc:**

| Module (Sidebar mới) | Thay thế các mục cũ | Chức năng vận hành rõ ràng |
|---|---|---|
| **1. Overview** | `Posture Overview` | Security Score, Severity Donut SVG, Trend 8 lần quét, bảng quản lý Projects (Inspect / Re-scan / Delete). |
| **2. Agent Audit** | `Autonomous Agent` + `Code Scanner` | 2 chế độ trên cùng 1 trung tâm quét: **Autonomous Chat** (Upload `.zip` / chọn project → ra lệnh → xem Tool Calls, Skills & Knowledge Graph) và **Quick Scan** (ZIP / Git / Paste Code). |
| **3. Findings** | `Issues` + `Triage` + `Workbench` | Một trung tâm xử lý lỗ hổng duy nhất: lọc đa chiều, duyệt hàng loạt Confirm/FP, mở chi tiết **Taint Flow phẳng + Source Code + AI Auto-Fix Diff + Commit PR**. |
| **4. Source & Rules** | `Source Explorer` + Rules/Skills | Duyệt cây mã nguồn có highlight lỗi + quản lý 208 Skills & Custom Semgrep YAML Rules. |
| **5. CI/CD & Automation** | `CI/CD & Git` (nâng cấp hoàn toàn) | **Trang vận hành thật**: bảng kết nối Repository (GitHub/GitLab), bật/tắt Auto-Scan on PR, cấu hình chính sách Auto-Fix PR (ngưỡng `Critical`/`High`), quản lý Webhook URL + nút **Test Webhook** + tải file `.github/workflows/aegis-sast.yml` tự sinh theo đúng config. |
| **6. Reports & Settings** | `Reports` + `Settings` | Xuất báo cáo SARIF / Markdown / `.patch` và cấu hình LLM, Database, Sandbox status. |

---

## 5. Lộ trình Triển khai Chi tiết (4 Sprint)

| Sprint | Trọng tâm | Hạng mục cụ thể | Tiêu chí nghiệm thu |
|---|---|---|---|
| **Sprint 1: UI Clean-up & Navigation Consolidation** | Sạch 100% AI slop, dễ thao tác ngay | Dọn sạch `rounded-full` pill màu & `border-t-[3px]` ở `Finding Details`, xóa nút Copilot nổi che màn hình, gom Sidebar còn 6 module rõ ràng, đồng bộ Dark/Light mode toàn app. | Không còn nút trùng/che nhau; mọi trang dùng chung 1 ngôn ngữ phẳng Wiz/Datadog. |
| **Sprint 2: Trang CI/CD & Automation Vận hành Thật** | Sửa triệt để trang CI/CD khó vận hành | Thêm API `GET/POST/DELETE /api/v1/ci/integrations` lưu vào bảng `ci_integrations` (DB đã có sẵn); làm form kết nối GitHub/GitLab Repo, bật Auto-Fix Policy, nút Test Webhook & tải Workflow YAML cá nhân hóa. | Thêm/xóa/bật/tắt repo CI ngay trên Web, lưu bền vững vào SQLite/PostgreSQL. |
| **Sprint 3: Nâng cấp Lõi Coverage & Precision (DeepAudit + IRIS + RepoAudit)** | Tăng cả Recall lẫn Precision | (1) Nạp nội dung thực của các Skill được chọn (Trail of Bits `audit-context-building`, `fp-check`, `sharp-edges`) vào prompt của Worker Agent; (2) Gộp Secrets + SCA (`aegis/context/sca.py`) vào Security Tool Suite; (3) Thêm AST Code Chunker + Hybrid Symbol Search cho RAG ngữ cảnh liên tệp. | Đo trên bộ benchmark nội bộ & OWASP dev set: tăng Recall mà không làm vỡ Precision. |
| **Sprint 4: Shannon Sandbox Witness & Docker Production** | Khép kín kiểm chứng & đóng gói | Nối Docker Sandbox cô lập cho bước kiểm chứng Witness (lỗi Critical) và chạy unit test của repo trong Patch Verification Gate; hoàn thiện `docker-compose.yml` (Backend + Frontend + PostgreSQL + Redis). | `docker compose up -d` chạy trọn bộ; bản vá Auto-PR chỉ mở khi qua cả AST + Re-scan + Test Gate. |
