# Tài liệu đặc tả yêu cầu và thiết kế (SRS/SDD)

Sản phẩm: MultiAgent-SAST (lõi phân tích Aegis-SAST)
Phiên bản tài liệu: 26/12/2026, khớp mã trên nhánh `main` tại commit `6d3ad07`
Sơ đồ: thư mục `docs/thesis/nop-bai/diagrams/` (cũng là các hình ở Chương 3 và 4 của báo cáo cuối)

---

# PHẦN A. SRS: ĐẶC TẢ YÊU CẦU

## A1. Bài toán

Công cụ phân tích tĩnh (SAST) báo rất nhiều cảnh báo, trong đó nhiều cảnh báo là false positive. Người rà soát mất thời gian và dần bỏ qua cảnh báo. MultiAgent-SAST kết hợp các bộ phân tích tĩnh, truy vết luồng dữ liệu (taint analysis) và mô hình ngôn ngữ lớn (LLM) để thẩm định cảnh báo. Ràng buộc chính: LLM chỉ được đề nghị loại một cảnh báo khi trích dẫn được vị trí mã có thật trong gói bằng chứng. Quyết định loại còn có thể bị kiểm tra lại bằng cách chạy mã trong container cách ly.

## A2. Đối tượng sử dụng

| Đối tượng | Nhu cầu chính |
|---|---|
| Lập trình viên | Quét mã, xem vị trí lỗ hổng, đọc đề xuất sửa, duyệt nhánh sửa lỗi |
| Chuyên viên bảo mật ứng dụng (AppSec) | Xem bằng chứng và luồng dữ liệu, phân biệt đề nghị của mô hình với quyết định của người rà soát, xuất báo cáo |
| Người vận hành | Quản lý dự án, phiên quét, tích hợp CI, người dùng và quyền |
| Người nghiên cứu | Chạy lại thực nghiệm với cấu hình cố định, tách nhãn chấm khỏi bộ phát hiện |

Sơ đồ quy trình nghiệp vụ: `diagrams/hinh-3-1-quy-trinh-nghiep-vu.png`.

## A3. Quy tắc nghiệp vụ

| Mã | Quy tắc |
|---|---|
| BR-01 | LLM chỉ được kết luận false positive khi trích dẫn ít nhất một vị trí dòng có thật trong gói bằng chứng. Thiếu trích dẫn hợp lệ thì cảnh báo được giữ lại chờ người duyệt. |
| BR-02 | Khi gọi LLM lỗi, cảnh báo được giữ lại (fail-open). Lỗi đầu vào hoặc cấu hình phải báo ở cấp phiên quét. |
| BR-03 | Ở chế độ sản phẩm, kết luận false positive cho cảnh báo mức High hoặc Critical được chuyển về chờ duyệt. |
| BR-04 | Bộ phát hiện và bộ chọn luồng dữ liệu không được đọc nhãn chấm. Nhãn chỉ dùng ở bước đối sánh sau khi phát hiện. |
| BR-05 | Kiểm chứng bằng thực thi chỉ được xác nhận hoặc khôi phục cảnh báo, không bao giờ dùng để loại cảnh báo. |
| BR-06 | Bản vá phải qua kiểm tra cú pháp và cấu trúc trước khi được duyệt. Bản vá được duyệt chỉ đưa vào một nhánh riêng, không ghi đè nhánh chính. |
| BR-07 | Quyết định của người rà soát luôn được ưu tiên hơn kết luận của máy. |

## A4. Yêu cầu chức năng

| Mã | Yêu cầu | Kiểm tra bằng |
|---|---|---|
| FR-01 | Nhận mã nguồn từ thư mục, tệp zip, kho Git hoặc đoạn mã; báo lỗi rõ khi đầu vào không hợp lệ | `test_scan_reports_missing_directory_clearly`, `test_upload_rejects_unsafe_or_invalid_archives`, `test_rejects_bad_input` |
| FR-02 | Quét đa ngôn ngữ bằng Semgrep (447 luật: 404 luật chung và 43 luật đa ngôn ngữ), Bandit cho Python, và bộ dò secret, IaC bổ sung; bỏ qua tệp kiểm thử theo cấu hình | `test_polyglot_all_languages_and_test_exclusion`, `test_parse_maps_cwe_severity_and_relativises_path`, `test_semgrep_empty_output_gives_actionable_error` |
| FR-03 | Gộp các cảnh báo trùng sink từ nhiều bộ phát hiện thành một | `test_same_sink_from_three_engines_becomes_one_finding`, `test_different_weaknesses_on_one_line_stay_separate` |
| FR-04 | Truy vết luồng dữ liệu: Python qua nhiều hàm và tệp; Java trong một phương thức | `test_taint_crosses_files_through_parameters`, `test_java_routes_find_sources_sinks_and_weak_algorithms` |
| FR-05 | Tự sinh vai trò bảo mật cho hàm tiện ích của dự án (source, sanitizer, sink) và đối chiếu với cây cú pháp | `test_synthesize_grounds_ids_and_verifies_roles` |
| FR-06 | Đóng gói bằng chứng cho mỗi cảnh báo: đoạn mã, đường gọi, hàm làm sạch, nơi gọi | `test_evidence_has_slice_sanitizer_callers` |
| FR-07 | LLM thẩm định cảnh báo với nhãn true positive, false positive hoặc abstain | `test_s0_s1_and_policy_downgrades` |
| FR-08 | Áp chính sách BR-01, BR-02, BR-03 lên kết luận của LLM | `test_ref_grounding_accepts_subrange_rejects_outside`, `test_pipeline_fail_open_and_fp_suppression_in_sarif` |
| FR-09 | Ý kiến thứ hai độc lập: người duyệt thứ hai không thấy câu trả lời của người thứ nhất; tác tử thứ ba phân xử khi bất đồng | `test_second_reviewer_never_sees_the_first_answer_but_sees_callers`, `test_third_agent_settles_a_disagreement` |
| FR-10 | Kiểm chứng bằng thực thi: chạy hàm điểm vào với payload trong container cách ly; khôi phục cảnh báo bị loại khi payload tới sink nguyên vẹn | `test_sql_injection_confirmed_and_bound_parameter_not`, `test_insufficient_and_name_only_dismissals_are_overturned`, `test_handler_reading_the_request` |
| FR-11 | Xuất báo cáo SARIF, JSON, Markdown | `test_pipeline_end_to_end_with_reports` |
| FR-12 | Giao diện web: tạo phiên quét, theo dõi tiến độ, xem cảnh báo, luồng dữ liệu, bằng chứng, lịch sử dự án | `test_dashboard_contract_scan_without_llm`, `test_project_history_keeps_each_scan_after_reloading_api` |
| FR-13 | Người rà soát đánh dấu cảnh báo; quyết định được lưu lịch sử và dùng cho cổng chất lượng (quality gate) | `test_reviewer_decision_wins_over_machine`, `test_reviewer_decision_reaches_counts_gate_sarif_and_history` |
| FR-14 | Quality gate không bao giờ coi lượt quét dở dang hoặc còn cảnh báo chưa quyết định là đạt | `test_gate_never_calls_undecided_or_partial_a_pass` |
| FR-15 | Đề xuất sửa, kiểm tra bản vá, tạo nhánh Git sau khi người dùng duyệt | `test_commit_on_uploaded_copy_without_git_and_refuse_push_without_remote` |
| FR-16 | Tích hợp CI: webhook GitHub có kiểm tra chữ ký HMAC, mẫu workflow | `test_ci_workflow_template_and_webhook_hmac`, `test_webhook_needs_a_secret_and_ignores_irrelevant_events` |
| FR-17 | Đăng nhập và phân quyền; mỗi đường dẫn API có vai trò tối thiểu | `test_sign_in_and_roles`, `test_every_route_has_a_minimum_role` |
| FR-18 | Chấm benchmark có tách dev/test, tính Precision, Recall, F1, khoảng tin cậy | `test_metrics_and_split`, `test_cohen_kappa_and_wilson_known_values` |

## A5. Yêu cầu phi chức năng

| Mã | Yêu cầu | Cách đạt hoặc đo |
|---|---|---|
| NFR-01 | An toàn: không đọc tệp ngoài thư mục dự án; không nhận tệp nén nguy hiểm | `test_snippet_blocks_path_escape`, `test_sast_tool_refuses_paths_outside_root`, `test_upload_rejects_unsafe_or_invalid_archives` |
| NFR-02 | Không lộ khóa API trong thông báo lỗi, log và kho mã | `test_llm_errors_redact_api_keys`; gitleaks trong CI |
| NFR-03 | Mã được chạy thử chỉ chạy trong container không có mạng, hệ tệp chỉ đọc, người dùng không phải root | Cấu hình bộ chạy trong `aegis/poc/` |
| NFR-04 | Chịu lỗi: LLM lỗi hoặc trả lời bị cắt không làm hỏng lượt quét và không bị lưu vào cache | `test_llm_client_does_not_cache_truncated_answers`, `test_salvage_label_from_truncated_answer_but_not_from_thinking` |
| NFR-05 | Không rò rỉ nhãn khi chấm | `test_benchmark_route_selection_does_not_read_expected_cwe` |
| NFR-06 | Định danh cảnh báo ổn định khi mã dịch dòng, để giữ quyết định của người rà soát qua các lượt quét | `test_fingerprint_survives_line_shifts_and_separates_identical_lines` |
| NFR-07 | Độ chính xác: OWASP Python F1 ≥ 0,90; Java F1 ≥ 0,80 (bản cam kết) | Đạt 0,916 và 0,840 (Chương 6 báo cáo cuối) |
| NFR-08 | Chất lượng mã: Ruff 0 lỗi; kiểm thử tự động ≥ 70 ca, độ phủ ≥ 80% | Hạng mục phân tích tĩnh và kiểm thử |
| NFR-09 | Chạy trên Windows và Linux, Python 3.10 trở lên | CI chạy Python 3.10 và 3.12 trên Ubuntu; phát triển trên Windows |

## A6. Giới hạn đã biết

- Truy vết Java chỉ trong một phương thức; truy vết liên tệp chỉ có cho Python. Các ngôn ngữ khác chỉ quét theo bộ luật.
- Kiểm chứng bằng thực thi cần Docker. Trên dự án thật, các phụ thuộc bị thay bằng đối tượng giả nên nhiều hàm xử lý dừng trước sink; khi đó kết quả là không xác nhận được, không phải an toàn.
- Môi trường cam kết là chạy cục bộ, không có URL công khai.

---

# PHẦN B. SDD: THIẾT KẾ

## B1. Sơ đồ ngữ cảnh

`diagrams/hinh-4-1-so-do-ngu-canh.png`. Hệ thống trao đổi với: người dùng qua trình duyệt; máy chủ LLM tương thích OpenAI; Docker (chạy thử mã); GitHub (webhook, tạo nhánh và pull request).

## B2. Kiến trúc và luồng xử lý

Sơ đồ thành phần: `diagrams/hinh-4-2-so-do-thanh-phan.png`.

```mermaid
flowchart LR
    A[Mã nguồn] --> B[Phát hiện: Semgrep, rồi Bandit, rồi bộ dò secret và IaC]
    A --> C[Truy vết luồng dữ liệu Python và Java]
    A --> D[Sinh vai trò hàm tiện ích]
    B --> E[Gộp cảnh báo trùng sink]
    C --> E
    E --> F[Đóng gói bằng chứng]
    D --> F
    F --> G[Thẩm định bằng LLM, các cảnh báo chạy song song]
    G --> H[Chính sách: trích dẫn, fail-open, bảo vệ High và Critical]
    H --> I[PoC witness trên các tuyến đã truy vết]
    I --> J[Ý kiến thứ hai độc lập]
    J --> K[Kiểm chứng quyết định loại bằng thực thi]
    K --> L[Lưu PostgreSQL, xuất SARIF, JSON, Markdown]
    L --> M[Giao diện Next.js]
```

Các bộ phát hiện chạy lần lượt; chỉ bước thẩm định chạy song song nhiều cảnh báo cùng lúc. Bước kiểm chứng bằng thực thi chạy mặc định khi dịch vụ gọi được Docker, nếu không thì được bỏ qua và ghi rõ lý do trong nhật ký phiên quét.

## B3. Các mô-đun (thư mục `aegis/`)

| Mô-đun | Việc làm |
|---|---|
| `detect/` | Chạy Semgrep (kể cả bộ luật đa ngôn ngữ), Bandit, bộ dò secret và IaC; đọc SARIF; gộp cảnh báo |
| `trace/` | Đồ thị lời gọi và truy vết Python liên tệp; đề cử tuyến Java; kiểm tra đường đi |
| `skills/`, `spec/` | Sinh và kiểm chứng vai trò bảo mật của hàm tiện ích |
| `evidence/` | Cắt đoạn mã liên quan, tìm hàm làm sạch và nơi gọi |
| `triage/` | Chiến lược thẩm định (S0 đến S5), chính sách, ý kiến thứ hai |
| `poc/` | Harness chạy thử, bộ chạy Docker, kiểm chứng quyết định loại |
| `llm/` | Gọi LLM, cache, che khóa API |
| `autonomous/` | Điều tra đa tác tử theo phiên |
| `remediate/`, `ci/` | Đề xuất sửa, kiểm tra bản vá, tạo nhánh; tích hợp CI |
| `db/` | Mô hình dữ liệu và lưu trữ PostgreSQL |
| `web/` | Máy chủ FastAPI, đăng nhập, vòng đời cảnh báo, xuất báo cáo |
| `eval/` | Chấm OWASP Benchmark, thống kê |
| `pipeline.py` | Nối các bước của lõi phân tích |

## B4. Thiết kế dữ liệu

Sơ đồ ERD: `diagrams/hinh-4-3-erd.png`.

Cơ sở dữ liệu PostgreSQL (10 bảng):

| Bảng | Nội dung |
|---|---|
| `projects` | Dự án được quét |
| `scans` | Phiên quét: trạng thái, cấu hình, phiên bản bộ phát hiện, tóm tắt kết quả |
| `review_dispositions` | Quyết định hiện tại của người rà soát cho mỗi cảnh báo (theo fingerprint) |
| `review_events` | Lịch sử thay đổi quyết định |
| `gate_policies` | Chính sách quality gate của từng dự án |
| `remediation_patches` | Bản vá được đề xuất và trạng thái duyệt |
| `ci_integrations` | Cấu hình tích hợp CI |
| `users`, `api_tokens` | Người dùng, vai trò, khóa truy cập |
| `audit_logs` | Nhật ký thao tác quản trị |

Dữ liệu trung gian của lõi (`aegis/ir/models.py`):

| Đối tượng | Trường chính |
|---|---|
| `Finding` | `id`, `engine`, `rule_id`, `cwe`, `severity`, `file`, `line`, `message` |
| `Evidence` | `kind` (đoạn mã, đường gọi, hàm làm sạch…), `ref` (ví dụ `app.py:12-20`), `content` |
| `EvidencePack` | `finding_id`, danh sách `Evidence` |
| `Verdict` | `finding_id`, `label` (true_positive, false_positive, abstain), `confidence`, `reasoning`, `cited_refs`, `strategy`, `policy_events`, số token |

## B5. Sơ đồ tuần tự của một lượt quét

Hình đầy đủ: `diagrams/hinh-4-4-so-do-tuan-tu.png`.

```mermaid
sequenceDiagram
    participant U as Người dùng
    participant W as Giao diện web
    participant S as Dịch vụ phân tích
    participant L as LLM
    participant D as Docker
    participant DB as PostgreSQL
    U->>W: Tải mã nguồn, chọn chế độ quét
    W->>S: POST /api/v1/scan/upload
    S->>S: Phát hiện, truy vết, gộp, đóng gói bằng chứng
    loop Mỗi cảnh báo trong ngân sách
        S->>L: Thẩm định kèm gói bằng chứng
        L-->>S: Nhãn, lý do, vị trí trích dẫn
        S->>S: Áp chính sách
    end
    S->>D: Chạy thử các quyết định loại có tuyến truy vết
    D-->>S: Payload có tới sink nguyên vẹn hay không
    S->>DB: Lưu phiên quét và cảnh báo
    W->>S: GET /api/v1/scan/{sid}/stream (theo dõi tiến độ)
    S-->>W: Kết quả, bằng chứng, trạng thái
    U->>W: Đánh dấu cảnh báo, duyệt bản vá
```

## B6. Sơ đồ triển khai

`diagrams/hinh-4-5-so-do-trien-khai.png`. Docker Compose gồm 3 dịch vụ: `frontend` (Next.js, cổng 3000), `backend` (FastAPI), `db` (PostgreSQL 15). Bộ chạy thử mã dùng Docker của máy chủ, ảnh `python:3.12-slim`, không có mạng. Khóa LLM đặt trong `.env.local`; thiếu tệp này thì hệ thống chạy ở chế độ chỉ quét tĩnh.

## B7. Giao diện lập trình (API)

Máy chủ FastAPI có 68 đường dẫn. Các nhóm chính:

| Nhóm | Ví dụ đường dẫn |
|---|---|
| Quét | `POST /api/v1/scan`, `/scan/upload`, `/scan/git`, `/scan/snippet`; `GET /api/v1/scan/{sid}/status`, `/results`, `/stream`; `POST /scan/{sid}/cancel` |
| Xuất báo cáo | `GET /api/v1/scan/{sid}/export/sarif`, `/json`, `/markdown`, `/patch` |
| Rà soát | `POST /api/v1/findings/{fingerprint}/disposition`, `/findings/bulk-disposition`; `GET /findings/{fingerprint}/history`; `GET /scan/{sid}/gate` |
| Dự án | `GET/DELETE /api/v1/projects/{project_id}`; `PUT /projects/{project_id}/gate` |
| Bản vá | `POST /api/v1/scan/{sid}/findings/{finding_id}/fix`, `/scan/{sid}/auto-fix-batch`, `/patches/{patch_id}/apply` |
| Điều tra đa tác tử | `POST /api/v1/autonomous/runs`, `/runs/{run_id}/messages`, `/runs/{run_id}/stop` |
| CI | `POST /api/v1/ci/webhook/github`; `GET /api/v1/ci/workflow-template` |
| Đăng nhập, quản trị | `POST /api/v1/auth/login`, `/auth/logout`; `/api/v1/admin/users`, `/admin/tokens`, `/admin/audit-logs` |

## B8. Quyết định thiết kế chính

| Quyết định | Lý do | Đánh đổi |
|---|---|---|
| Tách bước phát hiện và bước thẩm định | Đo được riêng tác dụng của từng bước; kiểm thử chính sách bằng LLM giả lập | Thêm một tầng dữ liệu trung gian |
| Fail-open khi LLM lỗi | Không để mất lỗ hổng thật vì lỗi dịch vụ | Còn nhiều cảnh báo cần người xem |
| Thực thi chỉ được khôi phục, không được loại | Harness có thể không tới được sink; "không tới" không có nghĩa là an toàn | Không giảm thêm false positive nhờ thực thi |
| Ý kiến thứ hai không thấy câu trả lời đầu | Tránh người duyệt thứ hai chỉ đồng ý theo | Tốn thêm lượt gọi LLM |
| Định danh cảnh báo không phụ thuộc số dòng | Giữ quyết định của người rà soát khi mã dịch dòng | Hai dòng giống hệt nhau cần thêm ngữ cảnh để phân biệt |
| Chạy cục bộ | Mã nguồn của người dùng không rời máy | Không có URL công khai |
