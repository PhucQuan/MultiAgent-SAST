# 96. Kiến trúc pipeline enterprise: multi-engine + multi-agent (2026-11-06)

Tài liệu này mô tả kiến trúc pipeline enterprise mới sau đợt dọn code
(xoá REST API legacy `aegis_sast/api/`, `main.py`, docs vận hành cũ) và
triển khai đầy đủ dòng pipeline Aegis-SAST Enterprise.

## 1. Tổng quan 5 lớp

```
Layer 1  Detection        Aegis core + engine ngoài (Semgrep / AgentGG /
                          Shannon / SkillSpector) — chạy độc lập, fail-soft
Layer 2  Normalize+Merge  chuẩn hoá finding, dedup theo
                          (file, line ±2, vulnerability family),
                          consensus scoring — 100% deterministic, không LLM
Layer 3  Discovery        Shannon-entropy chọn vùng code rủi ro cao mà engine
                          chưa flag → LLM săn lỗi logic (optional, fail-soft)
Layer 4  AI Triage        multi-agent auditor/skeptic/judge (AITriageService)
                          review findings của Aegis core → giảm FP
                          (optional, fail-soft)
Layer 5  Gate + Report    quality gate (fail_on: none|any|high|critical|
                          confirmed), JSON thống nhất, export SARIF
```

Mã nguồn:

| Thành phần | Đường dẫn |
| --- | --- |
| Pipeline tổng điều phối | `backend/orchestrator/pipeline.py` |
| Merge + consensus | `backend/orchestrator/merge.py` |
| Entropy discovery | `backend/orchestrator/discovery.py` |
| AI triage wrapper | `backend/orchestrator/ai_triage.py` |
| Engine runners (+`run_aegis`) | `backend/orchestrator/engines.py` |
| FastAPI + SARIF | `backend/api.py` |
| UI (engine/AI layers) | `ui/index.html` |

## 2. Current implementation

- **`run_aegis()`**: chạy core in-process qua `ScanPipelineService`
  (tree-sitter + DFG + triage core), parse report JSON về schema thống nhất.
  Core chạy song song với Semgrep/AgentGG/Shannon/SkillSpector.
- **Cross-engine consensus** (`merge.py`):
  - map rule/CWE/title → 14 family chuẩn (SQL_INJECTION, COMMAND_INJECTION,
    …) — CWE được ưu tiên, keyword theo thứ tự specific→general.
  - hai finding gộp vào 1 khi: cùng file (relative, forward-slash),
    |line_a − line_b| ≤ 2, cùng family.
  - `agreement` = số engine đồng thuận; confidence theo đường cong
    đồng thuận: 1 engine → 0.5, 2 → 0.7, ≥3 → 0.85 (chọn max với confidence
    gốc). Severity lấy mức cao nhất; `provenance` giữ nguyên nguồn gốc
    từng engine.
  - Đây là tín hiệu giảm FP **deterministic** chính: các engine độc lập
    hiếm khi hallucination cùng một vị trí.
- **AI triage** (`ai_triage.py`): chỉ áp dụng cho **finding của Aegis core**
  (chạy đúng `AITriageService` + `triage_findings` của benchmark — một code
  path cho cả product lẫn thí nghiệm luận văn). Verdict được gắn vào dòng
  merged qua provenance; `applies_to_output=True` thì quyết định AI chi phối
  gating. Engine ngoài **không** gửi vào graph (eligibility gate sẽ từ chối
  do thiếu evidence data-flow) — tín hiệu FP của chúng đến từ consensus.
- **Entropy discovery** (`discovery.py`): dùng
  `aegis_sast.analysis.entropy_scoring.compute_codebase_entropy` (deterministic)
  xếp hạng vùng code entropy cao; bỏ qua vùng đã có finding; LLM chỉ được hỏi
  đúng top-K vùng còn trống qua `llm_client.call_with_fallback` (fail-open).
  Thiếu LLM → layer `skipped` + reason, scan không fail.
- **Gate**: `fail_on` configurable; finding bị AI-suppress không đếm vào
  actionable (tránh "AI nói fake nhưng gate vẫn fail").
- **API/UI**: `/api/scan` nhận `engines`, `ai_triage`, `discovery`, `top_k`,
  `fail_on`, `max_depth`; LLM config chỉ từ env (`AEGIS_LLM_*` /
  `OPENAI_COMPATIBLE_*`) hoặc request — **không còn endpoint/key hardcode**.
  UI có checkbox Aegis Core + AI Layers, cột Status (AI:FP/TP/rev),
  metric Consensus ≥2.
- **Bảo mật**: xoá API key + endpoint hardcode khỏi
  `scripts/enterprise_scan.py` và `backend/api.py` (về env
  `AEGIS_LLM_*`; `.env.example` có template).
- **Kiểm thử**: `tests/test_enterprise_pipeline.py` — 15 test hermetic
  (merge/consensus/family-mapping/gate/triage-attach, stub `run_aegis`,
  không cần semgrep/npx/LLM). Full suite: **306 passed**.

## 3. Engineering gaps

- AgentGG/Shannon/SkillSpector vẫn là CLI subprocess — chưa có timeout
  riêng từng bước nội bộ; kết quả parse vẫn phụ thuộc format JSON đầu ra.
- Discovery LLM dùng prompt chung; chưa có evidence-based verifier (khác với
  triage layer) nên finding discovery luôn `needs-review`, không suppress.
- Chưa có benchmark tự động đo "consensus giảm FP bao nhiêu phần trăm"
  trên dataset có ground truth (cần dùng `scripts/run_ai_multiagent_benchmark`
  + tập OWASP Python 1230 cases hiện có).
- Pipeline chạy đồng bộ trong request HTTP; với repo lớn cần chuyển sang
  job queue (FastAPI + background task) và `/api/scan` trả scan_id.

## 4. Research contribution

- **Cross-engine consensus như đặc trưng xác suất FP deterministic**:
  đo được (agreement ∈ {1, 2, ≥3}) mà không tốn token LLM — bổ sung cho
  lớp multi-agent, tạo 2 cơ chế giảm FP độc lập có thể ablation riêng.
- **Entropy-guided discovery có coverage filter**: LLM chỉ tiêu tốn token
  cho vùng mà engine deterministic *chưa* flag — hướng "active discovery"
  khác với reactive re-check, đo được bằng `targets_considered` và
  độ trùng lặp với finding có sẵn.

## 5. Demo value

- UI một cửa: tick Aegis + Semgrep → thấy finding merged `aegis+semgrep ×2`
  với badge consensus; tick Multi-agent Triage (có LLM) → cột Status hiện
  AI:TP/AI:FP; tick Entropy Discovery → finding `needs-review` từ vùng code
  entropy cao.
- CLI: `python scripts/enterprise_scan.py <target> --ai-triage --discovery
  --fail-on critical` cho CI (exit code theo gate).

Tài liệu liên quan: `docs/thesis/95-tich-hop-y-tuong-oss-scanner-vao-aegis-2026-10-24.md`,
`docs/thesis/91-kien-truc-multi-agent-hybrid-sast-excalidraw-spec.md`,
`docs/thesis/97-bao-cao-self-scan-aegis-sast-2026-11-06.md`.

## 6. Hardening sau self-scan (2026-11-06, lan 2)

Sau khi cho pipeline quét chính codebase Aegis-SAST (`scripts/self_scan.py`,
chi tiết kết quả ở doc 97), các sửa đổi engineering:

1. **Exclude support end-to-end**: `EnterpriseOptions.exclude_dir_names/
   exclude_globs` → `run_aegis()` (truyền vào `ScanPipelineRequest`) và
   `run_semgrep()` (cờ `--exclude`). Chạy cả repo trên laptop dev không còn
   quét vào `.venv-cpython`/`integrations`/vendored code.
2. **Fix silent failure của semgrep runner**: `run_semgrep` trước đây luôn
   báo `completed` dù output rỗng (exit code không được check). Giờ:
   exit ∉ {0,1} hoặc `semgrep.json` rỗng → `status=error` + stderr.
   (Lần self-scan đầu tiên đã "hoàn tất" với 0 finding vì lỗi này — chính
   scanner đã tự lộ bug của mình.)
3. **Gộp per-source-tree trong self-scan**: quét repo root làm core engine
   `MemoryError`; `self_scan.py` quét từng tree (aegis_sast/ai/backend/
   scripts) rồi consolidate 1 report — mỗi run nằm trong giới hạn RAM.
4. **API hardening — `allowed_roots`**: `run_enterprise_scan(...,
   allowed_roots)` validate target phải nằm trong root tin cậy (raise
   `PermissionError`). API mặc định confine vào project root, mở rộng qua
   env `AEGIS_ALLOWED_SCAN_ROOTS`. Đóng vector "API client chỉ engines vào
   path tuỳ ý trên host" mà 3 finding COMMAND_INJECTION taint trong
   `engines.py` cảnh báo (subprocess list-based, không shell — validation
   ở boundary là control mà taint analysis không tự verify được, nên
   finding vẫn hiện: ghi nhận ở trạng thái *mitigated*).
5. **CORS**: bỏ `allow_origins=["*"]` → allow-list từ env
   `AEGIS_ALLOWED_ORIGINS` (mặc định localhost:8000). Semgrep
   `python.fastapi.security.wildcard-cors` không còn hiện.
6. **Hash**: `_stable_id` trong `merge.py` từ SHA-1 → SHA-256
   (dedup id, không phải security context — giữ sạch linter).

Nguyên tắc vận hành: mọi finding self-scan được disposition rõ
(fixed / mitigated / accepted-FP) — xem bảng ở doc 97.