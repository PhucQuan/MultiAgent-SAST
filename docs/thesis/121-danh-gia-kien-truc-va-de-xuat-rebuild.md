# Đánh giá kiến trúc Aegis-SAST hiện tại và đề xuất rebuild cho khóa luận / NCKH

**Ngày:** 15/11/2026
**Phạm vi đã đọc:** `aegis_sast/`, `ai/`, `backend/orchestrator/`, `integrations/`, `docs/thesis/00`, `100`, `120`.

---

## 1. Kết luận nhanh

Mã nguồn **có nhiều mảnh tốt**, nhưng **kiến trúc tổng thể không còn phục vụ được một câu hỏi nghiên cứu**. Repo đang là "chồng nhiều lớp tích hợp" chứ không phải "một hệ thống để đo một giả thuyết". Nếu bảo vệ trước hội đồng, rủi ro lớn nhất **không phải thiếu tính năng** mà là **tính hợp lệ của thực nghiệm (threat to validity)**.

Đánh giá: **nên rebuild, nhưng là rebuild có chọn lọc** — giữ lại khoảng 30% code (phần graph triage `ai/`, taint engine Python, scorer), bỏ hoặc tách riêng phần còn lại.

---

## 2. Hiện trạng: những gì đang có

| Lớp | Vị trí | Quy mô | Nhận xét |
|---|---|---|---|
| Detector + rule-based triage | `aegis_sast/` | ~22.000 dòng | Lõi gốc, taint Python, plugin Java/JS/PHP |
| Graph triage multi-agent (LangGraph) | `ai/` | ~4.000 dòng | **Thiết kế tốt nhất repo** |
| Enterprise pipeline + API | `backend/orchestrator/` | ~2.100 dòng | Pipeline thứ 3, merge đa engine |
| Tool bên thứ ba vendored | `integrations/agentgg`, `shannon`, `skillspector` | ~1,2 GB | Không phải đóng góp của nhóm |
| Rác thực nghiệm | `scratch/` | ~1,5 GB | Worktree, bản render, file test lẻ |

---

## 3. Các vấn đề kiến trúc (xếp theo mức độ nghiêm trọng)

### 3.1. [Nghiêm trọng] Heuristic "học vẹt" OWASP Benchmark nằm trong lõi

`aegis_sast/orchestration/nodes.py` (`SkepticValidatorNode`) chứa các regex khớp **đúng tên biến và tên key đặc trưng của OWASP Benchmark**:

- `_has_safe_constant_lookup_overwrite`: khớp `bar = x['keya-...']` và `bar = x['keyb-...']`
- `_last_bar_assignment_index`, `_has_bar_assignment_after`, `_first_bar_assignment_in_block`, `_has_safe_list_index_selection`: đều dựa vào biến tên `bar`
- `aegis_sast/analysis/python_flow_graph.py`: `doSomething` nằm trong `_CALL_ASSIGNMENT_ACCESSOR_METHODS` — đây là tên helper của Benchmark

Hệ quả: các con số như **P=0.89 / R=0.84 / F1=0.87** ở `00-tong-hop-da-lam.md` **được đo trên chính tập dữ liệu dùng để viết heuristic**, không có tách dev/test. Code thật ngoài đời không đặt tên biến là `bar`, nên Skeptic này gần như không có tác dụng ngoài benchmark. Hội đồng có kinh nghiệm chỉ cần mở file này là bác bỏ toàn bộ bảng kết quả.

**Hướng xử lý:** hoặc xóa, hoặc giữ lại nhưng báo cáo như một ablation có tên rõ ràng ("benchmark-aware heuristics") và **không** dùng trong kết quả chính. Mọi thực nghiệm sau này phải có tập **held-out** không ai nhìn vào khi phát triển.

### 3.2. [Nghiêm trọng] Ba pipeline điều phối song song, hai schema Finding

- `aegis_sast/orchestration/workflow.py` — auditor/skeptic/judge **viết bằng luật** (không gọi LLM)
- `ai/graph/build.py` — auditor/skeptic/judge **bằng LLM** trên LangGraph
- `backend/orchestrator/pipeline.py` — pipeline "enterprise" 5 tầng, gọi lại cả hai cái trên

Có **hai** `class NormalizedFinding` (`aegis_sast/core/models.py` và `ai/schemas/finding.py`), **hai** `openai_compatible_client.py`. Backend còn import trực tiếp từ một script benchmark (`from scripts.run_ai_multiagent_benchmark import triage_findings`).

Hệ quả: khi nói "Auditor/Skeptic/Judge", không rõ là bản luật hay bản LLM. Khi đo FP reduction, không biết công lao thuộc về lớp nào. Đây đúng là cảm giác "kiến trúc lỏ" bạn đang thấy.

### 3.3. [Cao] Claim vượt quá đóng góp thật

- "266 Specialist Agents" (doc `100`) là kho agent của **AgentGG** — tool bên thứ ba vendored trong `integrations/agentgg`.
- **Shannon** (pentest động) và **SkillSpector** (quét *skill của AI agent*, không phải quét mã ứng dụng) đều là dự án ngoài, lệch phạm vi SAST.

Đưa chúng vào kiến trúc chính làm loãng đóng góp và tạo câu hỏi phản biện khó: "phần nào nhóm em tự làm?".

### 3.4. [Cao] Policy giữ recall vô tình triệt tiêu thí nghiệm giảm FP

`ai/policies/suppression.py` cấm suppress mọi finding High/Critical. Về mặt sản phẩm thì đúng. Nhưng trên OWASP Benchmark gần như mọi finding (SQLi, CMDi, Path Traversal…) đều là High → tầng AI **gần như không được phép loại FP nào**, nên không đo được đóng góp thật của agent. Trong thực nghiệm cần tách: *policy sản phẩm* vs *chế độ nghiên cứu* (cho phép suppress, đo recall loss một cách trung thực).

### 3.5. [Trung bình] Detector tự viết không cạnh tranh ở Java

Kết quả Java: Aegis R=0.40 vs Semgrep R=0.92. Đây là bằng chứng thực nghiệm cho đúng xu hướng 2026 bạn đã tóm tắt: **đừng tự viết detector đa ngôn ngữ**, hãy để Semgrep/CodeQL làm xương sống.

### 3.6. [Trung bình] Vệ sinh repo

`scratch/` 1,5 GB, `integrations/` 1,2 GB, `node_modules`, log uvicorn trong `backend/`, file `docs/thesis/120-*.md` đang ở encoding UTF-16 (hiện lỗi font khi đọc bằng tool thường). Không ảnh hưởng điểm, nhưng ảnh hưởng tính tái lập (reproducibility) — thứ hội đồng NCKH hay hỏi.

---

## 4. Những gì nên GIỮ

| Thành phần | Lý do |
|---|---|
| `ai/graph/` + `ai/nodes/` + `ai/policies/` | Evidence-first, gate không tốn token, vòng lặp quay về *investigation_planner* thay vì hỏi lại cùng câu, có budget chặn vòng lặp, fail-open. Đây là hạt nhân tốt cho đề tài debate/abstain. |
| `ai/tools/code_tools.py`, `ai/observability/trajectory.py` | Agent có tool thật + log trajectory → đo được chi phí và giải thích được. |
| `aegis_sast/analysis/python_flow_graph.py`, `cross_file_taint.py`, `call_graph.py` | Có thể dùng làm **evidence provider** (slice, đường taint) cho agent — sau khi gỡ phần đặc thù Benchmark. |
| `python_path_traversal_filter.py` | Có dáng abstract interpretation thật (`safe/guarded` lattice); cần kiểm tra lại trên tập held-out. |
| `scripts/score_owasp_benchmark.py`, `sarif_formatter.py`, `semgrep_adapter.py` | Hạ tầng đánh giá & chuẩn hóa. |

## 5. Những gì nên BỎ hoặc TÁCH RA

- `aegis_sast/orchestration/nodes.py` (skeptic regex) → bỏ khỏi pipeline chính.
- `backend/orchestrator/` → thay bằng một CLI/eval runner duy nhất; API/dashboard làm sau cùng nếu còn thời gian.
- Plugin Java/JS/PHP tự viết → thay bằng Semgrep/CodeQL.
- `integrations/agentgg`, `shannon`, `skillspector` → ra khỏi repo chính (submodule tùy chọn hoặc nhắc trong "hướng phát triển").
- `rule_workbench/` (2.353 dòng) → ngoài phạm vi câu hỏi nghiên cứu.

---

## 6. Kiến trúc đề xuất cho bản rebuild

Chọn hướng **"Khóa luận có điểm mới" (★★★)**: *Giảm false positive của SAST bằng tác tử LLM có kiểm chứng bằng chứng mà vẫn giữ recall* — so sánh single-agent, debate (tòa án), và abstain.

```
                ┌──────────────────────────────────────────┐
 Repo / commit  │ L1  Detection (xương sống, KHÔNG tự viết)│
 ─────────────► │   Semgrep OSS  ·  CodeQL                 │
                └───────────────┬──────────────────────────┘
                                │ SARIF
                ┌───────────────▼──────────────────────────┐
                │ L2  Finding IR (1 schema duy nhất)       │
                │   pydantic, SARIF-in/out, dedup          │
                └───────────────┬──────────────────────────┘
                                │
                ┌───────────────▼──────────────────────────┐
                │ L3  Evidence Builder (deterministic)     │
                │   code slice · call graph · đường taint  │
                │   sanitizer facts · CodeQL path (nếu có) │
                └───────────────┬──────────────────────────┘
                                │ Evidence Pack
                ┌───────────────▼──────────────────────────┐
                │ L4  Triage Strategy (biến độc lập của TN)│
                │   S0 none (raw SAST)                     │
                │   S1 single-LLM                          │
                │   S2 single-agent + tools                │
                │   S3 debate court (Prosecutor/Defense/   │
                │      Judge, có rebuttal, có tool)        │
                │   S4 S3 + abstain / confidence threshold │
                └───────────────┬──────────────────────────┘
                                │ Verdict + trajectory + token cost
                ┌───────────────▼──────────────────────────┐
                │ L5  Decision Policy                      │
                │   research mode: suppress theo ngưỡng    │
                │   product mode: recall guard (High/Crit) │
                └───────────────┬──────────────────────────┘
                                │
                ┌───────────────▼──────────────────────────┐
                │ L6  Eval Harness                         │
                │   dev/test split · P/R/F1 · FP-reduction │
                │   recall loss · $/finding · latency      │
                └──────────────────────────────────────────┘
```

### Cấu trúc package gợi ý

```
aegis/
  detect/      semgrep.py, codeql.py            # chỉ adapter -> SARIF
  ir/          finding.py, evidence.py, verdict.py   # 1 schema duy nhất
  evidence/    slicer.py, callgraph.py, taint_py.py  # tái dùng code cũ
  triage/
    strategies/ none.py, single_llm.py, agent_tools.py, court.py, abstain.py
    graph/      (port từ ai/graph)
    policies/   research.py, product.py
  llm/         client.py, cache.py              # 1 client, cache theo hash prompt
  eval/        datasets/, splits.py, metrics.py, cost.py, run.py
  cli.py       aegis scan | aegis eval --strategy S3 --split test
```

Nguyên tắc: **mỗi strategy là một class cùng interface `triage(finding, evidence) -> Verdict`**. Nhờ vậy bảng kết quả so sánh S0…S4 là so sánh công bằng, chỉ đổi đúng một biến.

---

## 7. Thiết kế thực nghiệm

**Câu hỏi nghiên cứu**

- **RQ1** — Tầng triage giảm được bao nhiêu FP so với Semgrep/CodeQL thô, và mất bao nhiêu TP?
- **RQ2** — Debate (S3) có tốt hơn single-agent (S1/S2) ở cùng ngân sách token không?
- **RQ3** — Evidence có cấu trúc (L3) đóng góp bao nhiêu? (ablation: bỏ slice / bỏ taint path / bỏ tool)
- **RQ4** — Abstain/ngưỡng tin cậy có cho phép đánh đổi FP-reduction vs recall một cách kiểm soát được không? (vẽ đường cong)

**Dữ liệu** (chia dev/test cố định, commit file split vào repo)

- OWASP Benchmark Java v1.2 (chuẩn công nghiệp, có baseline công bố)
- CWE-Bench-Java (IRIS) — lỗ hổng thật, có CVE
- OWASP Benchmark Python — giữ làm lane phụ vì đã có hạ tầng

**Baseline:** Semgrep, CodeQL, IRIS (nếu chạy được), single-LLM không tool.

**Chỉ số:** Precision, Recall, F1, FP-reduction rate, **recall loss**, token và $/finding, độ trễ, tỷ lệ abstain.

**Tái lập:** temperature cố định, cache LLM theo hash, ít nhất 1 mô hình open-weight chạy local, chạy lặp 3 lần và báo phương sai.

---

## 8. Tách bạch theo yêu cầu báo cáo

| | Nội dung |
|---|---|
| **Hiện trạng** | Detector Python + taint cross-file; graph triage LangGraph evidence-first; tích hợp nhiều engine ngoài |
| **Khoảng trống kỹ thuật** | 3 pipeline song song, 2 schema; heuristic đặc thù Benchmark; không có tách dev/test; policy chặn suppress làm triệt tiêu phép đo |
| **Đóng góp nghiên cứu** | Khung so sánh có kiểm soát các chiến lược triage (none / single / agent+tool / court / abstain) trên cùng evidence pack; định lượng đánh đổi FP-reduction ↔ recall ↔ chi phí |
| **Giá trị demo** | `aegis scan` trên repo thật → SARIF có verdict + trajectory tranh luận giải thích được; tùy chọn chạy trong CI theo commit |

---

## 9. Lộ trình rebuild (ước lượng 8–10 tuần)

1. **Tuần 1:** Tạo package mới, schema IR duy nhất, adapter Semgrep + CodeQL → SARIF → IR. Chốt split dev/test.
2. **Tuần 2–3:** Evidence Builder (port taint Python, slicer, đọc CodeQL path). Eval harness + baseline S0.
3. **Tuần 4–5:** Port `ai/graph` thành S2, viết S1, S3 (court có rebuttal), S4 (abstain).
4. **Tuần 6–7:** Chạy thực nghiệm RQ1–RQ4 trên tập test, ablation.
5. **Tuần 8+:** Viết khóa luận; CLI/SARIF/CI demo; dashboard chỉ nếu dư thời gian.
