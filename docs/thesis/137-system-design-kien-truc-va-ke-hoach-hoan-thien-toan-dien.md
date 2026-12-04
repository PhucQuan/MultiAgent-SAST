# System Design: Kiến trúc Tổng thể, Giao diện & Lộ trình Hoàn thiện Aegis-SAST (Tích hợp AI Auto-Fix & CI/CD)

> **Mục tiêu tài liệu:** Thiết kế kiến trúc hệ thống (System Design), đánh giá thẳng thắn điểm yếu hiện tại, đối chiếu với mã nguồn tham khảo `refs/DeepAudit`, thiết kế cơ sở dữ liệu, chức năng giao diện web và cơ chế **AI Remediation Agent + CI/CD Auto-PR/Commit** để đưa Aegis-SAST lên mức nền tảng hoàn chỉnh.

---

## 1. Phân tách 4 góc nhìn (Theo chuẩn khóa luận & sản phẩm)

| Góc nhìn | Nội dung cụ thể |
|---|---|
| **Hiện trạng triển khai** | Đã có lõi Aegis v3 (Tree-sitter AST, Call Graph Python, Semgrep, Evidence Pack, Evidence-Grounded LLM Triage S1, Static Path Check, SARIF/Markdown), Backend FastAPI (`aegis/web/server.py`) hỗ trợ ZIP/Git/Snippet/Local + AI Copilot, và Dashboard Next.js 16 (`apps/findings-dashboard`) với Dark/Light mode. |
| **Khoảng trống kỹ thuật (Điểm yếu)** | (1) Lưu trữ bằng file JSON cục bộ (chưa có DB quan hệ); (2) Chạy job bằng `threading.Thread` trong tiến trình web (mất trạng thái khi restart, không cancel/queue được); (3) Realtime dùng polling 1.5s thay vì SSE; (4) Chưa có **AI Remediation Agent** sinh bản vá kiểm chứng được (`export/patch` còn placeholder); (5) Chưa có Webhook/GitHub App/CI Gate & Auto-PR; (6) Chưa có Auth/RBAC & quản lý Rules/Prompts trên UI; (7) Phân tích liên tệp mới sâu ở Python, Java mới nội phương thức. |
| **Đóng góp nghiên cứu** | Quy trình lai **Static Route Proposal + Evidence-Grounded LLM Triage (bắt buộc trích dẫn mã thật trước khi bác bỏ) + Static Path Consistency Check + Verified Auto-Patching** (chỉ đề xuất bản vá khi qua bước tái quét SAST & kiểm thử hồi quy). |
| **Giá trị trình diễn (Demo)** | Một nền tảng AI Code Security hoàn chỉnh giống DeepAudit: nạp mã đa nguồn (ZIP/Git/Paste/CI), theo dõi AI Agent phân tích real-time, xem biểu đồ Taint Flow, hỏi đáp AI Copilot, bấm **Auto-Fix** để AI sinh patch + kiểm chứng + tự động tạo branch & Pull Request trên GitHub/GitLab. |

---

## 2. Đối chiếu nhanh với `refs/DeepAudit` (Có sẵn trong repo)

Repo đã có sẵn mã nguồn tham khảo tại `refs/DeepAudit/`. Điểm nên học và điểm Aegis-SAST cần giữ làm thế mạnh riêng:

| Khía cạnh | `refs/DeepAudit` | Aegis-SAST hiện tại | Hướng hợp nhất cho Aegis-SAST v4 |
|---|---|---|---|
| **Database** | PostgreSQL 15 + SQLAlchemy + Alembic | File JSON (`job.json`, `report.json`) | **Nâng cấp DB**: SQLite (mặc định chạy 1 lệnh cho dev/demo) + PostgreSQL (production/Docker) qua **SQLAlchemy 2.0 + Alembic** |
| **Task Queue & Realtime** | Redis + Async Worker + SSE | `threading.Thread` + Polling 1.5s | **Nâng cấp**: SSE stream tiến độ + Worker tách tiến trình (SQLite/Memory queue cho local, Redis + ARQ/Celery cho Docker/Prod) |
| **Lõi phát hiện SAST** | Agent LLM + RAG + Sandbox | Semgrep + Tree-sitter AST + Call Graph + Taint Route + Evidence-Grounded Triage | **Giữ làm lõi khác biệt**: SAST tĩnh định hướng cho AI giảm hallucination và tiết kiệm token |
| **Auto-Fix & CI/CD** | Gợi ý sửa lỗi trong báo cáo | Chưa sinh patch tự động | **Vượt trội hơn**: AI Remediation Agent + Verification Gate + GitHub/GitLab Auto-PR & Commit |
| **UI Modules** | Dashboard, Projects, InstantAnalysis, AgentAudit, Rules, PromptManager, RecycleBin | Dashboard, Audit Studio, Findings, AI Triage, Deep Dive, Code Browser, Reports, Settings | **Hoàn thiện thêm**: Project Detail, Remediation/PR Center, Rules & Prompts Manager, CI/CD & Webhooks |

---

## 3. Trả lời thẳng 2 câu hỏi kiến trúc quan trọng

### 3.1. Có cần thêm Database không?
**CÓ — rất cần**, nếu bạn muốn quản lý nhiều dự án, theo dõi lịch sử quét theo commit, lưu nhận xét reviewer, quản lý cấu hình CI/CD và trạng thái bản vá Auto-Fix.

- **Khuyến nghị thực dụng (Zero-friction):** Dùng **SQLAlchemy 2.0 (async) + Alembic** với:
  - **Môi trường local / bảo vệ khóa luận:** mặc định **SQLite (`aegis.db`)** — không cần cài thêm service ngoài, chạy `python -m aegis serve` là lên ngay.
  - **Môi trường triển khai / Docker Compose:** đổi 1 biến `DATABASE_URL=postgresql+asyncpg://...` sang **PostgreSQL 15** (y hệt DeepAudit) mà không đổi dòng code nghiệp vụ nào.
- **File lớn (SARIF, mã nguồn giải nén, log đầy đủ):** giữ ở Object Storage / thư mục `artifacts/`, DB chỉ lưu metadata, đường dẫn và các bảng có cấu trúc để query nhanh.

### 3.2. Cơ chế CI/CD phát hiện xong → AI tự sửa lỗi → Commit luôn có an toàn không?
**Cần thiết kế có "Cổng Kiểm Chứng" (Verification Gate) — TUYỆT ĐỐI không để AI push trực tiếp đè lên nhánh `main`!**

Cơ chế chuẩn DevSecOps vừa tự động hoàn toàn vừa an toàn tuyệt đối:
1. Developer push code hoặc mở PR → **CI/CD (GitHub Actions / GitLab CI)** gọi Aegis CLI hoặc Webhook.
2. Aegis quét diff / repo → **AI Evidence Triage** lọc cảnh báo nhầm, giữ lại các lỗ hổng thật (`confirmed` / `likely`).
3. Với các lỗ hổng đủ điều kiện auto-fix (ví dụ SQLi, Command Injection, Path Traversal, Deserialization):
   - **AI Remediation Agent** đọc ngữ cảnh file + taint path → sinh **Unified Diff Patch** tối thiểu.
   - **Patch Verification Gate** (bắt buộc):
     1. Apply patch trên bản sao cô lập (`git worktree` / sandbox container).
     2. Chạy kiểm tra cú pháp (AST parse / `py_compile` / `javac`).
     3. **Tái quét chính file đó bằng Aegis** để xác nhận lỗ hổng đã biến mất và không sinh lỗ hổng mới.
     4. Chạy bộ unit test hiện có của repo (nếu có) để đảm bảo không vỡ nghiệp vụ.
4. Nếu Gate **PASS**:
   - Agent tự động tạo nhánh `aegis-fix/<scan-id>-<cwe>`, `git commit` kèm mô tả CWE + bằng chứng, push lên remote và mở **Pull Request / Merge Request** (hoặc commit vào nhánh fix riêng của PR đang mở).
   - Bình luận tóm tắt vào PR gốc (kèm link về Dashboard Aegis).
   - Nếu tổ chức bật policy `auto_merge_verified_fixes = true` và toàn bộ CI checks đều xanh, PR có thể tự động merge; mặc định **Human-in-the-loop duyệt 1 click**.

---

## 4. Kiến trúc Hệ thống Mục tiêu (System Design)

### 4.1. Sơ đồ Kiến trúc Tổng thể

```mermaid
flowchart TB
    subgraph Clients["Client Layer"]
        WEB["Next.js Web Dashboard\n(Dashboard · Audit Studio · Findings · AI Fix · CI/CD)"]
        CLI["Aegis CLI / GitHub Action\n(PR Gate · SARIF Upload)"]
        HOOK["Git Webhooks\n(GitHub / GitLab Push & PR)"]
    end

    subgraph Gateway["API & Orchestration Layer (FastAPI)"]
        API["REST API v1 + Auth/RBAC\n(JWT / CI API Keys)"]
        SSE["SSE Event Stream\n(Live Scan & Agent Progress)"]
        COPILOT["AI Security Copilot\n(Grounded Q&A on Findings)"]
    end

    subgraph Queue["Job & Event Backbone"]
        BROKER["Task Queue\n(Local Async Worker / Redis + ARQ)"]
    end

    subgraph Workers["Analysis & AI Agent Workers"]
        INGEST["Safe Ingestion\n(ZIP / Git Shallow Clone / Snippet / Diff)"]
        STATIC["Hybrid Static Engine\n(Tree-sitter AST · Call Graph · Taint Routes · Semgrep)"]
        TRIAGE["Evidence-Grounded AI Triage\n(Citation Check · Fail-Open Policy · Path Verify)"]
        FIXER["AI Remediation Agent\n(Patch Gen · AST/Test/Re-scan Gate)"]
        GITBOT["Git Automation Bot\n(Branch · Commit · Open PR · PR Comment)"]
    end

    subgraph Storage["Persistence Layer"]
        DB[("SQLite / PostgreSQL\n(Projects · Scans · Findings · Patches · Policies)")]
        FS[("Artifact Store\n(Workspaces · SARIF · Markdown · Diffs)")]
    end

    WEB --> API
    WEB <--> SSE
    WEB --> COPILOT
    CLI --> API
    HOOK --> API

    API --> DB
    API --> BROKER
    SSE <--> BROKER

    BROKER --> INGEST
    INGEST --> STATIC
    STATIC --> TRIAGE
    TRIAGE --> DB
    TRIAGE --> FS
    TRIAGE -. "Auto-Fix Trigger / Policy" .-> FIXER
    FIXER --> GITBOT
    FIXER --> DB
    GITBOT --> DB
```

### 4.2. Sơ đồ Cơ sở dữ liệu (ER Diagram)

```mermaid
erDiagram
    USERS ||--o{ PROJECTS : owns
    USERS ||--o{ API_TOKENS : creates
    PROJECTS ||--o{ SCANS : has
    PROJECTS ||--o| REPO_INTEGRATIONS : configures
    SCANS ||--o{ SCAN_EVENTS : streams
    SCANS ||--o{ FINDINGS : produces
    FINDINGS ||--o{ REVIEW_DISPOSITIONS : tracks
    FINDINGS ||--o{ REMEDIATION_PATCHES : fixes
    PROJECTS ||--o{ CUSTOM_RULES : enables

    USERS {
        uuid id PK
        string email UK
        string password_hash
        string role "admin | analyst | viewer"
        datetime created_at
    }
    API_TOKENS {
        uuid id PK
        uuid user_id FK
        string name
        string token_hash
        string scopes "scan:write,pr:write"
        datetime expires_at
    }
    PROJECTS {
        uuid id PK
        uuid owner_id FK
        string name
        string source_type "zip | git | snippet | local"
        string source_uri
        string default_branch
        json languages
        int security_score
        datetime deleted_at "soft delete / Recycle Bin"
    }
    REPO_INTEGRATIONS {
        uuid id PK
        uuid project_id FK
        string provider "github | gitlab"
        string repo_full_name
        string encrypted_token
        string webhook_secret_hash
        boolean auto_fix_enabled
        string auto_fix_min_severity "critical | high"
        boolean auto_open_pr
    }
    SCANS {
        uuid id PK
        uuid project_id FK
        string trigger "web | cli | webhook | schedule"
        string commit_sha
        string branch
        string pr_number
        string strategy "S0 | S1"
        string status "queued | running | completed | failed | cancelled"
        int files_scanned
        int findings_total
        int findings_suppressed
        float duration_seconds
        json summary_json
        datetime started_at
        datetime finished_at
    }
    FINDINGS {
        uuid id PK
        uuid scan_id FK
        string fingerprint "stable cross-scan hash"
        string rule_id
        string cwe_id
        string family
        string severity "critical | high | medium | low | info"
        string file_path
        int line
        string triage_status "confirmed | likely | needs-review | suppressed"
        float confidence
        json evidence_json "source, steps, sink, sanitizers, snippets"
        text ai_explanation
        text recommendation
    }
    REVIEW_DISPOSITIONS {
        uuid id PK
        string finding_fingerprint
        uuid reviewer_id FK
        string disposition "confirmed | false_positive | needs_review | suppressed"
        text note
        datetime updated_at
    }
    REMEDIATION_PATCHES {
        uuid id PK
        uuid finding_id FK
        text unified_diff
        text explanation
        string verification_status "pending | passed | failed"
        json verification_log "syntax_ok, rescan_clean, tests_ok"
        string git_branch
        string commit_sha
        string pr_url
        string status "draft | verified | pr_opened | merged | rejected"
        datetime created_at
    }
    CUSTOM_RULES {
        uuid id PK
        uuid project_id FK
        string name
        string language
        text yaml_content
        boolean enabled
    }
```

### 4.3. Luồng CI/CD Tự động Phát hiện → AI Sửa lỗi → Tạo Commit & PR

```mermaid
sequenceDiagram
    actor Dev as Developer
    participant Git as GitHub / GitLab
    participant CI as CI Runner / Webhook
    participant API as Aegis API + Queue
    participant SAST as SAST + AI Triage Worker
    participant Fixer as AI Remediation Agent
    participant Gate as Patch Verification Gate

    Dev->>Git: Push code / Open Pull Request
    Git->>CI: Trigger Workflow (or Webhook)
    CI->>API: POST /api/v1/ci/scan (repo, commit_sha, diff)
    API->>SAST: Enqueue Audit Job
    SAST->>SAST: AST + Call Graph + Semgrep + Route Proposal
    SAST->>SAST: Evidence-Grounded AI Triage (S1)
    SAST-->>API: Save Findings + SARIF + Security Score

    alt Critical / High confirmed & Auto-Fix enabled
        API->>Fixer: Enqueue Remediation Job for Finding
        Fixer->>Fixer: Generate minimal Unified Diff Patch
        Fixer->>Gate: Apply patch in isolated worktree/sandbox
        Gate->>Gate: 1. Syntax/AST Check · 2. Aegis Re-scan · 3. Unit Tests
        alt Verification PASSED
            Gate-->>Fixer: Verified Clean
            Fixer->>Git: Create branch aegis-fix/<id>, commit & open PR
            Fixer-->>API: Record pr_url + verified diff
            API->>Git: Post PR Summary Comment (Findings + Fix PR link)
        else Verification FAILED (max 2 retries)
            Gate-->>Fixer: Error feedback -> Retry or mark Needs Human Fix
            API->>Git: Post PR Warning Comment (Manual remediation guide)
        end
    else No Critical/High Issues
        API->>Git: Set Commit Status = PASSED
    end
```

---

## 5. Thiết kế Chức năng & Giao diện Web (UI/UX Blueprint)

Thiết kế theo ngôn ngữ thị giác **AI Security Workbench** (tương phản rõ nét, hỗ trợ đầy đủ Dark/Light mode, mật độ thông tin hợp lý):

| Màn hình / Module | Chức năng chính | Trạng thái hiện tại | Nâng cấp cần làm |
|---|---|---|---|
| **1. Dashboard Command** | Security Score (A–F), AI Noise Filter %, biểu đồ trend 8 lần quét, phân bố Severity, bảng quản lý Projects (Inspect / Re-scan / Delete) | Đã nâng cấp nền tảng | Thêm bộ lọc theo thời gian/repo, trạng thái PR Auto-Fix gần nhất, so sánh delta giữa 2 lượt quét |
| **2. Audit Studio (New Scan)** | Nạp mã 4 nguồn: **Upload ZIP**, **Git Repo**, **Paste Code** (có sample 1-click), **Local Folder**; chọn ngôn ngữ, AI S1/S0, Live Console | Đã hoàn thiện 4 nguồn | Chuyển Polling → **SSE streaming** thật; thêm nút **Cancel Scan** và tùy chọn bật **Auto-Fix after scan** |
| **3. Project Detail & History** | Xem lịch sử quét theo từng commit/branch của 1 dự án, biểu đồ cải thiện điểm bảo mật theo thời gian, cài đặt CI/CD riêng cho dự án | Mới có selector ở Findings | Tách trang `/projects/[id]` riêng với tab: Overview, Scans, Auto-Fix PRs, CI/CD Config |
| **4. Findings & Investigation** | Lọc đa chiều (Severity, CWE, File, Status), bảng lỗ hổng, trang chi tiết **Taint Flow Graph** (`@xyflow/react`) + code context + bằng chứng AI trích dẫn | Đã có nền tảng tốt | Bổ sung nút **Generate AI Fix** ngay trong trang chi tiết lỗi + xem **Side-by-Side Diff Viewer** |
| **5. AI Auto-Fix & PR Center** | Danh sách bản vá do AI sinh, trạng thái Verification Gate (Syntax / Re-scan / Tests), nút **Apply & Create PR** hoặc **Download .patch** | Chưa có (mới placeholder) | Xây dựng mới hoàn toàn (Backend Remediation Agent + Frontend Diff & PR Manager) |
| **6. AI Triage & Review Queue** | Duyệt nhanh Confirm / False Positive / Suppress, đồng bộ DB, ghi chú reviewer, so sánh kết luận AI vs Human | Đã có | Thêm Bulk Actions (chọn nhiều lỗi), lọc theo AI Confidence, xuất audit log cho compliance |
| **7. Rules & Prompt Manager** | Bật/tắt bộ luật Semgrep, thêm custom YAML rule, kiểm thử rule trên đoạn code mẫu, xem/chỉnh Prompt Template (có kiểm soát) | Chưa có UI | Xây dựng trang quản lý luật & prompt tương tự DeepAudit `AuditRules` & `PromptManager` |
| **8. CI/CD & Integrations** | Sinh GitHub Actions / GitLab CI YAML 1-click, quản lý API Keys, cấu hình GitHub/GitLab Token & Webhook Secret, test kết nối | Mới là trang tĩnh | Nối API thật, lưu cấu hình mã hóa (Fernet/AES) trong DB, test webhook trực tiếp |
| **9. AI Security Copilot** | Drawer chat hỏi đáp ngữ cảnh theo lượt quét / lỗ hổng đang mở, trích dẫn `[F1]` bấm nhảy tới dòng code | Đã có hoạt động tốt | Thêm quick action từ chat: *"Tạo patch sửa lỗi này"*, *"Giải thích chuỗi taint"* |

---

## 6. Rà soát Toàn bộ Điểm yếu Hệ thống Hiện tại (Gap Audit)

1. **Backend & Data Layer:**
   - Lưu bằng file JSON trong `.aegis_cache/web_scans/`: khó mở rộng, không có query tổng hợp/phân trang, không có lịch sử commit/diff, dễ gặp lock file trên Windows.
   - Chạy quét bằng `threading.Thread`: không có giới hạn hàng đợi, không hủy job đang chạy (`POST /api/v1/scan/{sid}/cancel`), restart server là mất trạng thái tiến trình.
   - Chưa có cơ chế **dọn dẹp định kỳ (TTL cleanup)** cho thư mục `_uploads/` (ZIP/Git clone lâu ngày sẽ đầy ổ đĩa).
2. **AI Remediation & Verification:**
   - `GET /api/v1/scan/{sid}/export/patch` hiện chỉ trả về comment placeholder.
   - Chưa có vòng lặp kiểm chứng bản vá (AST parse → tái quét Aegis → chạy pytest/junit) trước khi đề xuất commit.
3. **Bảo mật bản thân hệ thống (Self-Security):**
   - API hiện chưa có xác thực (Auth/JWT hoặc API Key) — chấp nhận được ở `127.0.0.1`, nhưng bắt buộc phải có trước khi deploy lên server chung hoặc nhận Webhook CI/CD.
   - CORS và Secret Encryption (mã hóa GitHub Token / LLM API Key khi lưu DB) cần được chuẩn hóa.
4. **Độ sâu phân tích SAST (Core Engine):**
   - Phân tích liên tệp mới hỗ trợ sâu cho **Python**; **Java** mới ở mức nội phương thức; các ngôn ngữ web phổ biến khác (JS/TS) chưa có route proposal.
   - Truyền tham số `--rules` tùy biến vào pipeline detector cần siết chặt end-to-end.

---

## 7. Kế hoạch Thực hiện theo Giai đoạn (Roadmap 5 Phase)

| Phase | Mục tiêu & Hạng mục chính | Đầu ra cụ thể (Deliverables) | Ưu tiên |
|---|---|---|---|
| **Phase 1: Backend Foundation & Database** | Tích hợp **SQLAlchemy 2.0 + Alembic** (SQLite mặc định, sẵn sàng PostgreSQL); chuẩn hóa bảng `projects`, `scans`, `findings`, `review_dispositions`, `remediation_patches`; thêm `SSE /api/v1/scan/{sid}/stream`, `POST /api/v1/scan/{sid}/cancel`, và TTL cleanup cho `_uploads/`. | `aegis/db/` (models, session, migrations), API v1 đọc/ghi qua DB, SSE hoạt động, giữ 100% backward-compatible tests. | **P0 (Làm ngay)** |
| **Phase 2: AI Remediation Agent & Verification Gate** | Xây dựng `aegis/remediate/` sinh Unified Diff Patch có ràng buộc ngữ cảnh; xây **Verification Gate** (AST check + Aegis re-scan xác nhận hết lỗi + chạy test nếu có); nâng cấp `POST /api/v1/findings/{id}/fix` và `GET /api/v1/scan/{sid}/export/patch` trả patch thật. | Patch thật có kiểm chứng, UI Side-by-Side Diff Viewer ngay trong trang chi tiết lỗ hổng & AI Fix Center. | **P0 (Làm ngay)** |
| **Phase 3: CI/CD Integration & Auto-PR Bot** | Xây `aegis/ci/` (GitHub Actions workflow mẫu, PR diff-only scan, SARIF upload lên GitHub Code Scanning); xây `aegis/gitbot/` (tạo branch `aegis-fix/*`, commit, mở PR qua GitHub/GitLab API, comment tóm tắt); thêm Webhook endpoint có verify HMAC signature. | Quét tự động trên PR, AI tự tạo PR sửa lỗi đã qua Verification Gate, trang CI/CD & Integrations nối API thật. | **P1** |
| **Phase 4: UI/UX Hoàn thiện (DeepAudit-grade)** | Hoàn thiện trang **Project Detail (`/projects/[id]`)**, **AI Fix & PR Center**, **Rules & Prompt Manager**, **Recycle Bin** (soft delete), chuyển toàn bộ Scan Console sang SSE, tối ưu Responsive & Tiếng Việt/Anh nhất quán. | Giao diện trọn vẹn mọi nghiệp vụ quản trị, mượt mà ở cả Dark và Light mode. | **P1** |
| **Phase 5: Security, Auth & Docker Packaging** | Thêm JWT Auth + CI API Tokens (tùy chọn tắt ở chế độ local single-user), mã hóa secret lưu DB, đóng gói `docker-compose.yml` (Backend + Frontend + PostgreSQL + Redis), kiểm thử end-to-end trên môi trường sạch. | `docker compose up -d` chạy trọn bộ, tài liệu triển khai và kịch bản demo khóa luận/doanh nghiệp. | **P2** |

---

## 8. Đề xuất thứ tự bắt tay vào code

Để hệ thống nhanh chóng có giá trị sử dụng thực tế cao nhất mà không bị quá tải, nên triển khai lần lượt:
1. **Bước 1 (Phase 1):** Dựng tầng Database (**SQLite/PostgreSQL qua SQLAlchemy**) + **SSE Streaming** + **Cancel Scan** để backend vững chắc trước.
2. **Bước 2 (Phase 2):** Làm **AI Remediation Agent + Verification Gate + Diff Viewer trên Web** — để bạn bấm 1 nút trên trang Finding là AI tự sinh patch, tự kiểm chứng hết lỗi và cho xem diff đẹp mắt.
3. **Bước 3 (Phase 3):** Nối **GitHub/GitLab CI + Auto-PR Bot** để hoàn thiện vòng khép kín: *Push code → Quét SAST + AI Triage → AI tạo Patch + Kiểm chứng → Tự động Commit & Mở Pull Request*.
