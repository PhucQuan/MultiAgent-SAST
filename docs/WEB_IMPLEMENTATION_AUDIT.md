# Aegis-SAST — Web Implementation Audit

Ngày kiểm tra: 2026-11-01. Baseline Git: `ca50cf0`.

## 1. Phạm vi và kết luận

Đây là báo cáo **Giai đoạn 1**, trước khi sửa mã ứng dụng. Chỉ bổ sung tài liệu này; chưa thay đổi frontend, backend, engine, rules hoặc schema lưu trữ.

**Dự án có detection engine thật và luồng Web Scan gọi engine thật.** Không có căn cứ để gọi toàn bộ website là mock. P0 đã khôi phục được môi trường Python 3.12 riêng (`.venv-p0-312`) và chạy Semgrep thật; `.venv` vẫn không phù hợp vì thiếu pytest. Backend độc lập chưa được chạy tại cổng 8000 trong phiên này, nhưng API contracts đã được kiểm tra bằng FastAPI `TestClient`. Frontend đọc được báo cáo thực tế từ filesystem và API, với các lỗi định danh/export và xử lý lỗi engine của audit đã được sửa.

Rủi ro ưu tiên cao nhất:

1. Evidence ledger ở trang Vulnerabilities tự điền kết luận xác nhận exploit khi không có evidence. Đây là nội dung hiển thị không có chứng cứ, không phải kết quả detection mới.
2. SemgrepRunner không kiểm tra mã thoát hoặc `errors` khi stdout là JSON hợp lệ; scan lỗi có thể bị trình bày như scan thành công/rỗng. Lỗi cross-file còn bị nuốt.
3. ID báo cáo `api:<uuid>` bị dùng như scan UUID trong xuất SARIF; Reports tải API report qua đường dẫn filesystem nên trả 404 và vẫn có thể thông báo tải thành công.
4. Dashboard đếm danh sách report đang nạp, không phải toàn bộ scan/repository; gộp nguồn report có thể đếm trùng.
5. Settings, integration status và AI re-evaluation chưa có nghiệp vụ tương ứng.

### Cách đọc trạng thái

- **IMPLEMENTED**: đã thực thi và kiểm chứng hành vi được ghi cụ thể trong lần audit này.
- **PARTIAL**: có mã xử lý thật, nhưng còn thiếu nghiệp vụ/tích hợp hoặc chưa kiểm chứng được runtime. Cột bằng chứng phân biệt rõ hai trường hợp.
- **MOCK**: giá trị/kết luận mẫu được dùng thay dữ liệu quan sát.
- **UI_ONLY**: giao diện có nhưng thao tác không thực hiện nghiệp vụ.
- **MISSING**: chưa tìm thấy implementation trong đường chạy đã kiểm tra.
- **BROKEN**: có implementation nhưng hợp đồng dữ liệu hoặc hành vi sai được chỉ ra; phân biệt lỗi xác nhận HTTP với lỗi suy ra từ mã.

Không dùng test mock, tài liệu cũ, số liệu benchmark sẵn có hoặc việc trang trả HTTP 200 để xác nhận một scan mới chạy thành công.

## 2. Cấu trúc và nguồn dữ liệu

| Khu vực | Vai trò thực tế |
|---|---|
| `apps/findings-dashboard/src/app` | Next.js App Router: trang chính, scan findings, finding detail; API filesystem reports và bridge scan |
| `apps/findings-dashboard/src/components` | Shell điều phối state, ScanExplorer, queue/detail/taint graph, các trang dashboard/AI/reports/settings/integrations |
| `apps/findings-dashboard/src/lib` | API client FastAPI, chuẩn hóa report, filesystem loader, reviewer localStorage, theme và evidence adapter |
| `apps/rule_workbench` | Ứng dụng HTML/JS riêng để tạo draft/review rule bundle |
| `aegis_sast/api/routes.py` | FastAPI routes, job store JSON, thread pool scan, exports, reviewer memory |
| `aegis_sast/orchestration` | Pipeline service, intake, workflow, node triage deterministic và LangGraph bridge |
| `aegis_sast/analysis`, `plugins`, `core` | Detector, rules, Python CFG/DFG/cross-file/investigation, plugin Tree-sitter Python/JS/Java/PHP, models/config |
| `aegis_sast/integrations`, `reporting` | Semgrep CLI adapter/taint bridge và JSON/Markdown/SARIF exporters |
| `aegis_sast/ai`, `ai` | AI façade/gateway và graph đa tác tử, policy, tool, knowledge; chưa thống nhất với web pipeline cũ |
| `rules`, `datasets`, `benchmarks`, `test_projects`, `examples` | Rules và dữ liệu/fixture nghiên cứu. Không xem fixture hoặc catalog tĩnh là mock UI nếu không cấp dữ liệu cho UI |
| `scripts` | CLI bridge, rule tools, benchmark runners, kiểm tra môi trường và UI |
| `reports`, `artifacts`, `.aegis_cache` | Kết quả sinh ra/cache; không phải bằng chứng đã chạy scan trong lần audit này |
| `tests`, `ai/tests`, `.github/workflows` | Unit/integration/E2E tests và workflow CI |
| `docs/thesis`, `README.md`, cấu hình dependency | Tài liệu/thông tin cấu trúc; kết luận audit dựa trên code hiện tại |

Không có tầng ORM/database cho scan. Lưu trữ hiện tại là `reports/scans/<uuid>.json`, thư mục artifact `reports/scans/<uuid>/`, `reports/reviewer_memory.json`, cache và reviewer localStorage. Đây là persistence bằng tệp, không phải database bị mock. Chưa cần thay schema để sửa lỗi UI/API.

Frontend sử dụng React state/effects trong `dashboard-shell.tsx`, không có query cache/server-state manager riêng. API client trung tâm đã có ở `aegis-api.ts`, nhưng các lời gọi `/api/reports` còn nằm trực tiếp trong components.

## 3. Bảng chức năng

| Chức năng | Trạng thái | Bằng chứng và giới hạn |
|---|---|---|
| Trang chính Next.js | IMPLEMENTED | Khởi động dev server; GET `/` = 200. Chỉ xác nhận serving, không xác nhận mọi tương tác |
| Workspace reports index/detail | IMPLEMENTED | GET index = 200, 93 report tổng, 4 active, 89 archive; detail report thật = 200, 3 findings có file path |
| Dashboard tổng hợp | PARTIAL | Số findings/triage tính từ `reportEntries`; OWASP từ selected report. Không phải toàn bộ job history; còn nhãn và trend mock |
| New Scan — local file/folder/repo | PARTIAL | `startBackendScan` → FastAPI → `ScanPipelineService.run`; engine/profile/AI/depth được truyền. Chưa chạy scan mới được ở môi trường này |
| Git URL clone, branch/commit intake | MISSING | API nhận local path; dùng `Path.exists()`. Không có clone service/credentials/checkout lifecycle |
| Scan progress | PARTIAL | Poll status 1,5 giây; progress từ callback engine, không timer tăng giả. Thiếu request timeout/cancel/retry rõ ràng |
| Scan History | PARTIAL | `ScanExplorer` dùng `/api/v1/scans`, hiển thị trạng thái/thời gian thật. Chưa xác nhận restart/runtime; tổng danh sách không phân trang |
| Repository Management | MISSING | Có inventory target/manifest, không có repository entity/CRUD/branch management |
| Findings queue | PARTIAL | Dữ liệu normalized từ reports/API; search/severity/family/status và phân trang 12 dòng phía client. Language có logic nhưng thiếu control trong queue; CWE tìm qua search, chưa có filter riêng |
| Finding detail và graph | PARTIAL | Có path/line/CWE/snippet/evidence graph và route riêng. Chưa kiểm tra đầy đủ browser/API; trang deep dive còn kết luận mẫu |
| Evidence ledger fallback | MOCK | `vulnerability-deepdive-page.tsx:540–589`: badge Confirmed cố định và arrays thay evidence thiếu |
| AI Analysis đọc kết quả | PARTIAL | Đọc ledger/triage từ finding. Ledger deterministic không đồng nghĩa đã chạy LLM |
| AI batch re-evaluation | UI_ONLY | `ai-triage-page.tsx:73` chỉ toast success |
| Reviewer disposition | PARTIAL | Local state + POST backend có thật; lỗi sync bị bỏ qua, không hydrate GET reviewer-memory, key không phải fingerprint ổn định |
| Rules Management trong dashboard | MISSING | Không có page/CRUD rules trong dashboard chính |
| Rule Workbench riêng | PARTIAL | HTML/JS gọi server Python tạo draft/review bundle, đọc artifact. Có tests nhưng chưa chạy được |
| Reports JSON cho filesystem report | PARTIAL | Backend detail đã kiểm chứng; download component tạo Blob từ `{report}`; chưa kiểm tra browser download |
| Reports JSON cho API/import report | BROKEN | Dùng `sourcePath=api:...` hoặc tên import để đọc filesystem; 404. Không check `res.ok` trước toast success |
| SARIF backend exporter | PARTIAL | Có exporter và route đọc artifact thật; chưa chạy Python/SARIF validation trong audit |
| SARIF nút top bar | BROKEN | Normalized report ID là `api:<uuid>`; handler truyền thẳng ID đó vào endpoint cần UUID |
| SARIF trong Reports page | UI_ONLY | Nút disabled dù backend có export SARIF |
| Patch export | PARTIAL | Backend có route, top bar lại tự dựng diff từ finding; chưa chứng minh file xuất dùng được với `git apply` |
| Settings Save | UI_ONLY | State cục bộ, chỉ toast; không persist, không cập nhật cấu hình scan |
| Settings API key status | MOCK | `Active & Valid` cố định, không kiểm tra backend/provider |
| Integrations | MOCK | Mảng GitHub/Slack Connected cố định; nút cấu hình disabled. CI YAML tồn tại không chứng minh connection |
| Backend engine readiness | MISSING | `/health` chỉ trả status/version, không kiểm tra Semgrep/parser/provider |
| Scan database/ORM | MISSING | Chưa có; hiện dùng JSON thật, cần đánh giá nhu cầu concurrency trước khi migration |

## 4. Inventory mock và dữ liệu suy diễn

| Component / nguồn | Current Data Source | Expected Data Source | Status / phạm vi |
|---|---|---|---|
| Dashboard KPIs | Tổng report thật + `+2 this week`, `68% noise reduction` cố định (`dashboard-overview-page.tsx:58–89`) | Job timestamps, tiêu chí suppression có mẫu số rõ ràng | PARTIAL / MOCK phần trend |
| Dashboard recent scans | Report thật nhưng branch `main`, engine `Tree-sitter DFG + AI` cố định | Repo/engine/AI metadata của từng scan | MOCK phần metadata |
| Dashboard repo count | `reports.length` | Repository identity duy nhất hoặc total scan count có nhãn đúng | BROKEN về ý nghĩa thống kê |
| Reports engine label | `AST-DFG + AI` cho mọi report | `scan_engine_used`, `ai.enabled` | MOCK |
| AppRail | `Live`, `Last scan completed` cố định | Health và selected job status | MOCK phần trạng thái |
| Vulnerability deep dive | Missing ledger → checklist “Exploit demonstrated…”, “Reproducible…”; badge Confirmed vô điều kiện | Chỉ dùng evidence đã ghi; thiếu → unavailable | MOCK, đang được render trong tab Vulnerabilities |
| Settings | useState defaults + Active & Valid + success toast | Cấu hình thực đã lưu, trạng thái provider không chứa secret | UI_ONLY / MOCK |
| AI rerun | Success toast | Job triage thật với kết quả/trạng thái | UI_ONLY |
| Integrations | Hardcoded array Connected/Available | Config/status backend hoặc trạng thái chưa triển khai | MOCK |
| `scan-inventory.tsx` | Flask/Django/Node targets, counts 30/18/12 và severity defaults | Scan job/repo data | MOCK **code cũ không mounted**; shell chỉ import type `ScannedTarget`, dùng `ScanExplorer` thay thế |
| Code Browser | File list từ findings, default tên `vulnerable-python-suite` | Scan manifest, repo profile; source snapshot khi cần | PARTIAL; không phải full repository browser |
| `orchestration/nodes.py:89+` | Attack observations theo loại vulnerability, không chạy exploit | Gắn nhãn hypothesis/deterministic heuristic; chỉ xác nhận khi có evidence | PARTIAL, nội dung suy diễn có nguy cơ bị hiểu là evidence |
| `aegis_sast/ai/gateway.py` | `MockGateway`, `get_gateway` mặc định mock | Explicit provider config và provenance | MOCK hỗ trợ test/library; **không tìm thấy web pipeline gọi gateway này**, không kết luận web scan đang dùng mock |
| Scan progress | Backend callback + polling | Backend callback | Không phải mock |
| Report JSON trong `reports/` | Artifact lưu trên đĩa | Report/scan storage | Không tự động coi là mock; có archive/demo/benchmark phải ghi nguồn và thời gian |

Không tìm thấy service frontend dùng `Promise.resolve` để giả API. `setTimeout` trong Next scan route là kill timeout subprocess, không phải giả tiến độ. Hardcoded danh sách severity/status/rule options là catalog hợp lệ, không cần xóa. Chưa thấy security score hoặc user profile giả đang là nguồn chính cho dashboard hiện tại; reviewer label vẫn cố định (`workbench-reviewer`, backend mặc định `security-engineer`), chưa có identity/auth thực.

## 5. API hiện có và hợp đồng frontend

| API | Consumer / chức năng | Kết quả audit |
|---|---|---|
| POST `/api/v1/scan` | `startBackendScan`, local path + config | Có thật, trả 202/job; path rỗng hoàn toàn đi vào `resolved_path()` có thể raise ValueError chưa map thành 4xx |
| GET `/api/v1/scans` | History | Có thật; trả toàn bộ jobs kể cả result/progress, payload tăng theo số scan |
| GET `/api/v1/scan/{id}/status` | Polling | Có thật; 404 nếu không có job |
| GET `/api/v1/scan/{id}/results` | Findings/detail | Có thật; 409 chưa xong, 422 failed, 404 missing |
| GET `/api/v1/scan/{id}/export/sarif` | Top bar | Có thật; chỉ đọc artifact, không sinh findings giả; UI truyền sai namespace ID |
| GET `/api/v1/scan/{id}/export/markdown` | Chưa thấy UI gọi helper | Có thật; fallback summary tối giản dùng dữ liệu job thật |
| GET `/api/v1/scan/{id}/export/patch` | Helper tồn tại nhưng top bar không dùng | Có thật; patch từ metadata; chưa kiểm chứng chất lượng diff |
| POST `/api/v1/findings/{fingerprint}/disposition` | Reviewer sync | Có thật; không validate enum/existence, không khóa/atomic reviewer-memory update |
| GET `/api/v1/reviewer-memory` | Chưa có frontend hydrate | Có thật; chưa nối chiều đọc |
| GET `/health`, `/api/health` | Health cơ bản | Có code; không kết nối được FastAPI đang chạy ở 8000 trong lần audit |
| GET `/api/reports[?includeArchive=1]` | Shell/workspace/dashboard/reports | Đã xác nhận 200; backend Next đọc filesystem |
| GET `/api/reports?path=...` | Workspace detail/JSON download | Đã xác nhận report thật 200; `api:...` 404; traversal bị chặn nhưng trả 500 thay vì 4xx |
| POST/GET `/api/scan` | Next → Python subprocess bridge cũ | Có thật; POST thiếu target = 400, GET missing job = 404; shell hiện dùng FastAPI thay vì route này |
| `/api/config`, `/api/artifact`, POST `/api/build-review-bundle`, `/api/build-draft-bundle` | Rule Workbench server riêng | Có code; không cùng FastAPI/router dashboard, không gộp tên route giữa hai server |

`aegis_sast/ai/api.py` là public **Python API**, không phải HTTP endpoint.

### API/capability chưa có, cần thiết kế trước khi nối UI

- Repository CRUD + remote URL/branch/commit intake; hiện có thể tiếp tục hỗ trợ local path mà không cần clone mới.
- Settings read/write và provider capability/readiness; không trả secret cho client.
- AI re-triage job/status cho scan/finding hiện hữu.
- Integration config/status (GitHub/Slack/Jira/etc.) nếu muốn cung cấp thao tác thực.
- Rules inventory/enable/disable/version cho dashboard: trước tiên đánh giá tái sử dụng Rule Workbench.
- Full source snapshot/read endpoint nếu Code Browser cần file không có finding; phải giới hạn theo manifest của scan.
- Aggregate/pagination khi quy mô lớn. Chưa bắt buộc thêm endpoint findings detail: hiện có thể tái sử dụng results và lookup ID.

Không cần tạo thêm endpoint scan, report filesystem hay export trùng chức năng. Có thể sửa caller để dùng route đúng. Không cần JSON-export endpoint mới nếu download trực tiếp dữ liệu results hiện có.

## 6. Luồng engine thực tế

```text
Dashboard Run Scan
  → aegis-api.startBackendScan
  → POST FastAPI /api/v1/scan
  → ScanJobStore: JSON queued + ThreadPoolExecutor(max_workers=2)
  → ScanPipelineService.run
  → RepoIntake(local path): language/framework/profile
  → SemgrepRunner subprocess + TaintBridge + cross-file analysis
      hoặc VulnerabilityDetector + language plugin + rules/AST/dataflow
  → investigation_graph.enrich_scan
  → Normalize → deterministic ScanWorkflow
  → optional configured LLM / LangGraph bridge / AITriageRunner
  → JSON / Markdown / SARIF artifacts
  → job.result + reports/scans/<uuid>.json
  → status/results API → report-adapter → findings/detail
```

Đường phụ: Next `/api/scan` → `scripts/run_scan_pipeline_json.py` → cùng pipeline; job cache riêng trong Node memory, khác FastAPI job store. Không tự xóa đường này trong giai đoạn sửa đầu tiên; xác định consumer và kế hoạch tương thích trước.

| Engine capability | Trạng thái và bằng chứng |
|---|---|
| Repository intake | PARTIAL: local file/folder thật, ngôn ngữ qua registry và framework hints qua config/import; không clone URL |
| AST / security rules | PARTIAL: mã thật Tree-sitter plugins + YAML RuleEngine; runtime lần này chưa xác nhận |
| Data flow / source-sink | PARTIAL: Python CFG/DFG/helper/cross-file; JS/Java/PHP intra-file. Không quảng bá coverage ngang nhau |
| Evidence collection | PARTIAL: source/sink/file/line/snippet, graph và limitations; Semgrep match có thể thiếu source. Frontend adapter có bảo toàn trace thiếu, nhưng deep dive phá tính trung thực bằng fallback text |
| Normalization / CWE / severity | PARTIAL: models, semgrep adapter/bridge, metadata CWE; Semgrep ERROR→HIGH, WARNING→MEDIUM, INFO→LOW. Có unit tests nhưng chưa chạy |
| Semgrep OSS | PARTIAL: subprocess `semgrep scan --json`, local rules/config, fingerprint, scanned manifest. Không có findings hardcode trong đường chạy này |
| AI triage | PARTIAL: web service gọi `llm.create_llm_client` + workflow cũ/overlay; chưa dùng `aegis_sast.ai.api.AITriageService`. Không suy ra graph NVIDIA/policy mới đã áp dụng cho web |
| LangGraph | PARTIAL: bridge có StateGraph và invoke-only shim khi không import được dependency; nhãn workflow backend chưa đủ chứng minh chạy thư viện LangGraph thật |
| SARIF | PARTIAL: exporter thật giữ location/rules/workflow metadata; endpoint đọc artifact. Chưa có runtime validation lần này |

### Lỗi và hạn chế cần xử lý ở engine/API

1. `semgrep_runner.py:199–255`: JSON hợp lệ khiến code bỏ qua exit code và trường `errors`. Cần phân biệt complete/partial/failed; không báo sạch khi scan không thực thi đủ.
2. `orchestration/service.py`, `_run_semgrep_bridge_scan`: `except Exception as cross_err: pass` che lỗi cross-file. Phải lưu warning/capability vào result và hiển thị.
3. Missing Semgrep binary hiện raise RuntimeError → job failed; fallback deterministic mặc định false và web cũng gửi false. Đây là cơ chế đúng cần giữ; chưa có error code chuẩn `ENGINE_UNAVAILABLE`.
4. `VulnerabilityDetector.analyze_file` trả rỗng nếu không có plugin/tree. Quét một file không hỗ trợ có thể được đếm một file với 0 findings; cần trạng thái unsupported, không ngầm xem là an toàn.
5. `ScanPipelineService._prepare_config` dùng global get/set_config và AND trạng thái AI cũ với request. Một lượt AI off có thể làm lượt bật AI sau vẫn off; hai worker dùng global state cũng có nguy cơ lẫn config. Đây là suy luận từ mã, cần test tuần tự/concurrent trước sửa.
6. FastAPI worker không có deadline toàn job; Semgrep subprocess không có timeout. Timeout của Next bridge không bảo vệ đường FastAPI đang dùng.
7. Job JSON có atomic replace, nhưng lock chỉ trong process. Reviewer memory read-modify-write không lock/atomic; file hỏng bị đọc thành `{}`. Multi-worker/restart durability chưa đủ bảo đảm.
8. FastAPI không có auth/path allowlist; nhận local filesystem paths, trả path/result. Phải giới hạn truy cập và target roots trước khi triển khai ngoài môi trường local tin cậy. Không cần viết lại engine để xử lý.
9. API request `language` không được chuyển vào ScanPipelineRequest; detection là auto. UI không nên trình bày như lựa chọn ngôn ngữ có hiệu lực.
10. `AuditorNode._build_attack_observations` dựng nhận xét theo family và wording “validated/confirmed”; đây không phải exploit execution. Giữ hypothesis riêng với evidence đã kiểm chứng.

## 7. Các lỗi tích hợp cụ thể

### ID, download và timestamps

- `report-adapter.ts:1058` dùng sourcePath làm report ID; API result thành `api:<uuid>`.
- `dashboard-shell.tsx:1411+` dùng `selectedReport.id` làm scanId khi export SARIF → gọi `/api/v1/scan/api:<uuid>/export/sarif`, không khớp key UUID trong store. Report filesystem cũng không phải UUID; fallback SARIF client thường không được chọn vì report luôn có id.
- `reports-page.tsx:42–57` fetch filesystem report cho mọi nguồn và không check status. HTTP 404 JSON có thể thành file “report” được tải thành công. Đã xác nhận `/api/reports?path=api:audit` trả 404.
- `normalizeBackendScanResult` không đưa started_at/finished_at vào rawReport; timestamp thông thường null, fallback mới dùng thời điểm hiện tại. History có thời gian job thật nhưng report-derived UI không nhất quán.
- Dashboard `reportEntries` gồm imported/loaded API report + filesystem entries, không phải danh sách toàn bộ jobs. Loader mặc định ưu tiên `dashboard_runs/`, giới hạn recent; không dùng count đó làm tổng scan/repo hệ thống.

### Reviewer persistence

- UI gửi `findingKey`, được tạo bằng report ID + finding ID + file + line (`report-adapter.ts:912`), vào endpoint tên fingerprint. Key có scan ID nên không ổn định giữa lần quét.
- `syncReviewerDisposition` bỏ lỗi network, không check HTTP status. UI không biết lưu backend thất bại.
- Không có consumer frontend cho GET reviewer-memory; notes/mute/clear chỉ lưu local, reset không xóa server memory. Không nên hiển thị đồng bộ thành công tuyệt đối.

### Loading / empty / error / validation

- Shell có trạng thái loading/report error/history error; ScanExplorer có empty manifest/history; finding route có loading/error/not-found. Đây là code xử lý thật.
- FindingDetail nhận prop loading nhưng không dùng; Reports/Dashboard không nhận error/loading đầy đủ từ shell, có thể hiển thị empty/0 khi lỗi.
- API client chưa có AbortSignal/timeout/retry. Polling dùng interval có thể chồng requests; lỗi poll chuyển local job status thành failed ngay cả khi server vẫn chạy. `finalizeCompletedScan` đánh dấu handled trước fetch results nên failure có thể cản retry.
- Scan target frontend chỉ trim/không rỗng; depth clamp nhưng chưa bảo đảm integer; remote URL không được hỗ trợ. FastAPI có field constraints, song thiếu validate bắt buộc một path ngay ở model.
- CORS origins cố định 3000/3100; API base có env tập trung nhưng deployment host/origin cần cấu hình phù hợp.

## 8. Kiểm thử thực hiện

Không thêm test hoặc mock mới trong audit. Server Next dev tạm trên `127.0.0.1:3217`, không submit scan hợp lệ hoặc gọi provider LLM.

| Kiểm tra | Kết quả |
|---|---|
| `node node_modules/typescript/bin/tsc --noEmit --incremental false` tại dashboard | PASS, exit 0 |
| `npm exec --offline -- tsc --noEmit --incremental false` | PASS, exit 0; kiểm tra trực tiếp ở trên cũng xác nhận |
| `node node_modules/eslint/bin/eslint.js src` | PASS với 55 warnings unused vars/imports, 0 errors; không tắt rule |
| Khởi động Next dev | Ready; cảnh báo nhiều lockfiles/workspace root cần xác định |
| GET `/` | 200 HTML |
| GET `/api/reports` | 200 JSON; 93 total, 4 active, 89 archive; mặc định trả 4 active reports |
| GET detail report có sẵn | 200; 3 findings và file location có thật trong artifact |
| GET `/api/reports?path=api:audit` | 404 `Report not found.`; chứng minh không resolve API ID như filesystem path |
| GET `/api/reports?path=../package.json` | 500; path bị chặn, cần đổi mã lỗi thành 4xx |
| GET `/api/scan?jobId=audit-missing` | 404 |
| POST `/api/scan` body `{}` | 400; không khởi chạy engine |
| GET FastAPI `127.0.0.1:8000/health` | Không kết nối được; không khẳng định backend chạy trên port khác |
| pytest qua `.venv-312/Scripts/python.exe` | PASS khi kiểm tra lại: Python 3.12.10, dependencies hợp lệ |
| pytest qua `.venv/Scripts/python.exe` | Sau quyền thực thi, exit 1: `No module named pytest` |

Bộ pytest định chạy: `test_web_semgrep_scan`, `test_scan_pipeline_fallback`, `test_scan_manifest_history`, `test_repo_intake`, `test_report_exporters`, `test_sarif_formatter`, `test_rule_workbench_webapp`. Các suite này hiện đã PASS; thêm P0 contract tests và real-engine fixture tests như mục 11. Chưa chạy full browser E2E với backend độc lập, cũng chưa kiểm chứng live AI.

`tests/test_web_semgrep_scan.py` monkeypatch `subprocess.run`; bài đó kiểm tra contract, không chứng minh Semgrep binary thật chạy. `tests/e2e/aegis_dashboard.spec.ts` có path Windows cố định và chờ nút enabled để kết luận scan hoàn tất; chưa assert engine provenance/artifact. `test_api_endpoints.py` ghi reviewer memory thật theo cwd; nên cô lập storage trước chạy để không làm bẩn dữ liệu người dùng. `.github/workflows/aegis-scan.yml` có continue-on-error cả scan/upload, nên CI xanh chưa chứng minh scan/upload thành công.

## 9. Thứ tự triển khai đề xuất và tiêu chí nghiệm thu

Không triển khai tất cả cùng lúc. Giữ kiến trúc, không tạo engine giả, không sửa database/schema trước khi đánh giá tác động.

1. **P0 — Khôi phục khả năng kiểm chứng và trung thực kết quả.** Thiết lập Python/dependencies kiểm thử tương thích; thêm test không mất dữ liệu; xử lý Semgrep JSON error/partial, unsupported engine, cross-file warning; loại các fallback kết luận exploit/connected/key valid không có chứng cứ. Nghiệm thu: engine thiếu/lỗi không báo clean/completed, evidence thiếu hiển thị unavailable; vulnerable và safe fixture chạy bằng engine thật có provenance.
2. **P0 — Sửa hợp đồng scan/report identity và exports.** Giữ riêng scan UUID, report source và finding fingerprint; dùng API results cho API report, filesystem route cho workspace report; check HTTP lỗi; nối SARIF/Markdown sẵn có. Nghiệm thu: reload scan cũ, detail deep link, JSON/SARIF đúng scan và đúng location/CWE; 404 không toast success.
3. **P1 — Dashboard/History/Findings thống nhất nguồn.** Tổng hợp từ job history hoặc aggregate có định nghĩa, loại đếm trùng, timestamps thật, severity distribution thật; bổ sung CWE/language controls; loading/error/empty, timeout và retry. Nghiệm thu: 0-data, failed/running/completed, filter/search/page, backend unavailable đều có trạng thái đúng.
4. **P1 — Reviewer persistence và config isolation.** Fingerprint ổn định, validate disposition, hydrate/ack/error/retry, atomic lưu; loại global config leak giữa scans. Nghiệm thu: reload/second browser vẫn có review, lỗi lưu không báo thành công, scan AI off→on và chạy đồng thời không lẫn config.
5. **P2 — Settings và AI lifecycle.** Định nghĩa cấu hình hỗ trợ; kết nối provider readiness; thống nhất web pipeline với façade AI/policy nếu quyết định dùng; re-triage API/job riêng. Nghiệm thu bằng provider stub cho failure cases và live opt-in cho provider thật; ghi requested/enabled/error/provider/mode chính xác.
6. **P2 — Repository remote, rules và integrations.** Tái sử dụng rule workbench; chỉ bổ sung clone/repository/integration backend khi có contract và nhu cầu. Nghiệm thu bằng remote target được cho phép, commit provenance, cleanup và error states; chưa có backend thì UI nói chưa triển khai.

Sau mỗi nhóm: chạy test liên quan, cập nhật trạng thái/bằng chứng trong tài liệu này, ghi file sửa và giới hạn còn lại. Chưa đánh dấu hệ thống hoàn thành chỉ vì TypeScript/lint hoặc giao diện pass.

## 10. Hồ sơ file đã kiểm tra và thay đổi

### Đọc mã trực tiếp / lần theo call sites

- Frontend routes: `src/app/page.tsx`, `src/app/api/reports/route.ts`, `src/app/api/scan/route.ts`, `src/app/scans/[scanId]/findings/[findingId]/page.tsx`; kiểm kê route findings/layout.
- Frontend logic: `src/components/dashboard-shell.tsx`, `finding-queue.tsx`, `finding-detail.tsx`, `scan-explorer.tsx`, `scan-inventory.tsx`, `app-rail.tsx`, `top-bar.tsx`; quét tham chiếu review workspace/taint investigation.
- Toàn bộ 7 page components: dashboard overview, vulnerability deep dive, code browser, AI triage, reports, integrations, settings.
- Lib: `aegis-api.ts`, `report-loader.ts`, `report-adapter.ts`, `review-store.ts`; kiểm kê types/evidence/UI helpers và tìm mock/API/timer trên toàn `src` kể cả file bị ignore.
- Backend: `aegis_sast/api/routes.py`, orchestration `service.py`, `repo_intake.py`, `workflow.py`, `nodes.py`, `langgraph_bridge.py`; `core/models.py`, `core/config.py` qua định nghĩa/call sites.
- Engine: `analysis/vulnerability_detector.py`, `analysis/rule_engine.py`, `analysis/investigation_graph.py`; plugin Python/JS/Java, registry/dataflow/cross-file dependencies; `integrations/semgrep_runner.py`, `taint_bridge.py`; inventory exporters/adapter.
- AI: `aegis_sast/ai/api.py`, `gateway.py`, `service.py`; inventory `ai/` graph/nodes/tools/policies/tests và tìm nơi sử dụng façade.
- Rule Workbench: `webapp.py`, frontend `app.js` endpoints; inventory storage/service/models.
- Tests/config: `test_api_endpoints.py`, `test_web_semgrep_scan.py`, E2E dashboard spec, danh sách test engine/exports; `pyproject.toml`, requirements, dashboard package/Next config, `.gitignore`, workflow CI, venv configs.

Đã kiểm kê thư mục và truy vết các đường chạy chính; không đọc từng rule vendor, artifact scan cũ, file binary, thư viện node_modules hay toàn bộ corpus benchmark. Các thuật toán sâu chưa có runtime regression được ghi PARTIAL, không tuyên bố đã chứng minh độ chính xác detection.

**File thêm:** `docs/WEB_IMPLEMENTATION_AUDIT.md`. **File mã ứng dụng sửa:** không có. **API mới được nối trong lần này:** không có. Những tích hợp đang tồn tại và những phần còn mock được liệt kê phía trên.

Giai đoạn 1 hoàn tất ở mức audit cấu trúc, hợp đồng và kiểm tra frontend/HTTP. Nhóm P0 đã được triển khai và kiểm chứng ở mức contract, API, UI và engine thật như ghi dưới đây. Các giới hạn còn lại không được coi là hoàn thành chức năng.

## 11. Kết quả triển khai P0

### Lỗi đã sửa

- `SemgrepRunner` hiện kiểm tra exit code, cấu trúc JSON, `errors`, kết quả không hợp lệ, timeout và binary unavailable; phân loại `COMPLETE`, `PARTIAL` và `FAILED`, giữ lại findings hợp lệ cùng metadata/provenance.
- Scan lỗi không còn được coi là scan sạch hoặc completed. API trả `partial` khi còn findings/scanned paths nhưng có diagnostics, và `failed` khi không có kết quả sử dụng được.
- Evidence ledger không tự xác nhận exploit. UI phân biệt observed static evidence, inferred hypothesis và unavailable evidence; trạng thái triage `confirmed` được hiển thị là `static finding`, không phải runtime exploit confirmation. Nhận xét dựng từ vulnerability family đã ghi rõ là hypothesis, không phải exploit quan sát được.
- Scan UUID được validate riêng với report source/path và finding fingerprint. SARIF/Markdown/Patch backend export dùng UUID thật; API report và filesystem report dùng đúng nguồn dữ liệu, hỗ trợ reload scan cũ và finding deep link.
- Download JSON/SARIF kiểm tra HTTP status trước khi tạo Blob và chỉ thông báo thành công sau khi có dữ liệu hợp lệ; response lỗi không bị lưu thành file.
- Test storage được cô lập khỏi thư mục `reports/` bằng `tests/conftest.py`.

### File đã thay đổi

- Backend: `aegis_sast/integrations/semgrep_runner.py`, `aegis_sast/api/routes.py`, `aegis_sast/orchestration/nodes.py`, cùng các adapter/exporter/model/service liên quan trong nhóm P0.
- Frontend: `apps/findings-dashboard/src/lib/report-adapter.ts`, `aegis-api.ts`, `report-identity.ts`, `report-download.ts`, `evidence-assessment.ts`, `dashboard-shell.tsx`, `reports-page.tsx`, `vulnerability-deepdive-page.tsx` và các call site liên quan.
- Tests/tooling: `tests/conftest.py`, `tests/test_semgrep_integrity.py`, `tests/test_p0_api_integrity.py`, `apps/findings-dashboard/tests/`, `scripts/check_p0_ui.mjs`.

### Test đã chạy

| Kiểm tra | Kết quả |
|---|---|
| `.venv-312` Python/dependencies | PASS: Python 3.12.10, pytest 9.1.1, FastAPI 0.142.2 |
| `.venv` Python/dependencies | BLOCKED/không phù hợp: Python 3.14.4, thiếu pytest; không thay đổi môi trường này |
| `.venv-p0-312` Python/dependencies | PASS: Python 3.12.10, pytest 9.2.0, FastAPI 0.141.1 |
| Semgrep executable trong `.venv-p0-312` | PASS: Semgrep 1.183.0 |
| `tests/test_semgrep_integrity.py tests/test_p0_api_integrity.py` | PASS: 22 passed, 2 skipped |
| Related Python suites (web scan, fallback, history, intake, exporters, SARIF, workbench) | PASS: 19 passed |
| Real Semgrep vulnerable/safe fixtures (`AEGIS_TEST_REAL_SEMGREP=1`) | PASS: 6 passed; exit 0; có provenance/version/exit code và phân biệt fixture |
| Dashboard TypeScript (`npx tsc --noEmit --incremental false`) | PASS: exit 0 |
| Dashboard ESLint | PASS: exit 0, 54 pre-existing unused-variable warnings, 0 errors |
| P0 UI contract checks (`node scripts/check_p0_ui.mjs`) | PASS: UUID URLs, JSON/SARIF download, 404 không download, deep link |

### PASS / FAIL / BLOCKED

- **PASS:** tất cả test P0 và related suites nêu trên; TypeScript; ESLint không có error; UI contract checks; engine thật trong `.venv-p0-312` với vulnerable/safe fixture.
- **FAIL:** không có test P0 mới thất bại.
- **BLOCKED:** `.venv` không có pytest và không được dùng cho validation; backend server độc lập trên `127.0.0.1:8000` chưa được khởi động trong phiên kiểm thử. Đây không ngăn được API contract tests vì chúng dùng FastAPI `TestClient`.

### Lỗi còn tồn tại / chức năng chưa hoàn thiện

- ESLint vẫn có 54 cảnh báo unused import/variable tồn tại từ trước; không ảnh hưởng exit code nhưng cần cleanup riêng.
- Không có test runtime browser đầy đủ với backend đang chạy; UI contract checks không thay thế E2E.
- AI/live provider, remote repository intake và một số settings/integration UI vẫn chưa có backend lifecycle hoàn chỉnh theo các mục P1/P2 của audit.
- `report-adapter.ts` vẫn phải duy trì khả năng đọc filesystem reports cũ; các report cũ không có scan UUID không thể gọi backend SARIF export và dùng fallback SARIF cục bộ dựa trên evidence đã ghi nhận.
- Cảnh báo deprecation của Starlette TestClient về `httpx2` còn xuất hiện; chưa nâng dependency vì không thuộc P0 và có thể ảnh hưởng compatibility.

## 12. Frontend/Backend integration verification

### Backend-connected surfaces

- Dashboard scan history and Scan Explorer use `GET /api/v1/scans`; history/status responses now contain metadata only, while full findings are loaded through `GET /api/v1/scan/{scan_id}/results`.
- New Scan uses `POST /api/v1/scan`, polls `GET /api/v1/scan/{scan_id}/status`, then loads findings/evidence from the results endpoint.
- Findings, vulnerability detail, source/sink/trace/evidence, severity filters and finding pagination operate on the normalized backend result for the selected scan.
- Reports use backend JSON/SARIF exports for API scans and retain the filesystem adapter for legacy reports.
- Reviewer disposition uses `POST /api/v1/findings/{fingerprint}/disposition`.
- Backend health is available at `/api/health`.

### Backend-not-supported surfaces

- AI batch re-evaluation has no backend endpoint; its button is disabled and marked unavailable.
- Settings has no read/update configuration endpoint; saving now reports that limitation instead of claiming persistence.
- Integrations page has no connection-management endpoints; integrations are shown as not configured rather than connected.
- Rules management and remote repository management have no public API contract in the current backend and were not replaced with mock calls.

### Runtime verification

| Flow | Result |
|---|---|
| FastAPI startup and `/api/health` | PASS, HTTP 200 |
| `GET /api/v1/scans` against persisted history | PASS, response reduced from approximately 47 MB to 91 KB by omitting embedded results |
| Real `POST /api/v1/scan` with `examples/vulnerable_sqli.py` | PASS, Semgrep completed, 1 file scanned, 15 findings |
| Status polling queued/running/completed | PASS |
| Results retrieval | PASS |
| SARIF export | PASS, HTTP 200 |
| Next frontend startup | PASS, HTTP 200 |
| Frontend against configured backend URL | PASS |
| UI contract checks | PASS |

### Run instructions

Backend:

```powershell
.venv-p0-312\Scripts\python.exe -m uvicorn aegis_sast.api.routes:app --host 127.0.0.1 --port 8000
```

Frontend:

```powershell
$env:NEXT_PUBLIC_AEGIS_API_URL="http://127.0.0.1:8000"
Set-Location apps\findings-dashboard
npm run dev -- --hostname 127.0.0.1 --port 3000
```

The frontend API base URL is centralized in `src/lib/aegis-api.ts`; do not add backend URLs to components.
