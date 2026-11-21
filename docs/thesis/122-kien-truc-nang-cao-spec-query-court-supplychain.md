# Aegis v3: kiến trúc nâng cao tích hợp hướng 2–5

**Ngày:** 15/11/2026 · Nối tiếp doc 121.

## 1. Ý tưởng thống nhất: "LLM đề xuất – engine kiểm chứng – tòa phân xử"

Gộp 4 hướng thành một luận điểm duy nhất, thay vì 4 tính năng rời:

> Mọi đầu ra của LLM đều phải **biên dịch thành artifact kiểm chứng được** (taint spec, query CodeQL, rule Semgrep, PoC) và được **engine tĩnh/động chạy lại** trước khi tin. Chỉ phần còn tranh cãi mới đưa lên **tòa**.

Đây là vòng kín neuro-symbolic. Đóng góp nghiên cứu: *giới hạn hallucination bằng kiểm chứng máy móc*, đo bằng recall/precision/chi phí.

| Hướng | Vai trò trong hệ thống | Artifact đầu ra |
|---|---|---|
| 3. Taint spec (SemTaint) | Tầng **Spec** | source/sink/sanitizer theo CWE, call edge đã resolve |
| 4. Query agent (QRS) | Tầng **Hunt** | query CodeQL/Semgrep đã compile + chạy |
| 2. Court (VulTrial) | Tầng **Adjudicate** | verdict + biên bản tranh tụng |
| 5. LLM-centered + supply chain | Tầng **Context** | reachability của dependency, RAG CVE/CWE |
| 6. PoC (mở rộng) | Tầng **Witness** | PoC chạy trong sandbox |

## 2. Luồng

```
 Repo/commit
   │
   ├─► [C] Context: SBOM + dependency → CVE; call graph; RAG(CWE/CVE/doc framework)
   │
   ├─► [S] Spec Agent: tính call graph tĩnh → LLM resolve edge động
   │        → gán source/sink/sanitizer theo CWE → sinh MODEL cho CodeQL (MaD)
   │          / taint rule cho Semgrep, kiểm bằng test pos/neg tự sinh
   │
   ├─► [D] Detection (xương sống): Semgrep + CodeQL chạy với spec đã bổ sung
   │
   ├─► [H] Hunt Agent: sinh giả thuyết → viết query CodeQL → vòng
   │        compile-fix (tối đa k) → chạy → candidate mới (phần engine bỏ sót)
   │
   ├─► [E] Evidence Pack (deterministic): slice, path, sanitizer facts
   │
   ├─► [J] Court: Prosecutor / Defense / Judge, rebuttal, tool-use,
   │        abstain theo ngưỡng; nhánh "supply chain" xét reachability
   │
   └─► [W] Witness (tùy chọn): PoC sandbox cho finding High còn tranh cãi
        → Policy (research / product) → SARIF + trajectory
```

## 3. Chi tiết từng tầng

### 3.1 Spec Agent (hướng 3) – nên là *đóng góp chính*
- Static trước: call graph; chỉ gửi LLM những **call edge không resolve được** (dynamic dispatch, decorator, DI của FastAPI/NestJS) → tiết kiệm token, đo được.
- Phân loại theo CWE, đầu ra có schema chặt (JSON) chứ không văn xuôi.
- **Kiểm chứng spec:** sinh test dương/âm nhỏ; spec chỉ được nhận nếu rule/model biên dịch và bắt đúng test dương, không bắt test âm.
- Điểm mới có thể claim: framework ít được hỗ trợ (FastAPI, NestJS) – đo recall trước/sau khi nạp spec.

### 3.2 Hunt Agent (hướng 4)
- Vòng: hypothesis → query → `codeql query compile` → lỗi → sửa (tối đa k lần) → chạy trên DB.
- Rủi ro lớn nhất: tỉ lệ query compile được và query rỗng/quá rộng. Metric: *compile success rate, queries/finding hợp lệ, FP của query*.
- Lưu ý giấy phép: CodeQL miễn phí cho nghiên cứu/OSS, **không** dùng thương mại – nếu sau này đưa vào CNAPP cần Semgrep làm đường dự phòng (nên thiết kế `QueryBackend` trừu tượng).

### 3.3 Court (hướng 2)
- Port từ `ai/graph`. Prosecutor phải trích evidence thật (dòng code/path), Defense phải chỉ ra sanitizer/guard thật; đồng ý không có bằng chứng → bị hạ về needs-review (đã có sẵn ở `ai/policies/suppression.py`).
- So sánh công bằng: single-LLM vs agent+tool vs court **cùng ngân sách token**.
- Abstain: ngưỡng tin cậy → vẽ đường cong FP-reduction vs recall-loss.

### 3.4 Context + Supply chain (hướng 5)
- Phạm vi vừa sức: **reachability** – CVE của dependency chỉ báo khi hàm bị lỗi *gọi tới được* từ code ứng dụng (dùng call graph). Giảm nhiễu SCA là điểm đẹp, đo được.
- RAG: kho CWE/CVE/doc framework, ReAct để agent tra cứu; đo hallucination bằng tỉ lệ evidence trích được kiểm chứng.
- Không làm "LLM thay SAST toàn bộ" như Argus – quá rộng, khó đánh giá.

## 4. Phân cấp phạm vi (quan trọng: đừng ôm hết)

| Mức | Nội dung | Kết quả |
|---|---|---|
| **MVP (bắt buộc)** | D + E + Court (S1/S2/S3/S4), eval harness | Khóa luận an toàn, đủ điểm |
| **Nâng cao (khuyến nghị)** | + Spec Agent (3.1) trên Java + 1 framework Python/JS | Điểm mới thật, hướng paper |
| **Mở rộng (nếu dư)** | + Hunt Agent (3.2), + SCA reachability (3.4) | Làm nổi bật khi bảo vệ |
| **Tương lai** | Witness PoC, RL fine-tune, JIT theo commit | Ghi vào "hướng phát triển" |

Lý do: 4 hướng đầy đủ là khối lượng của 2–3 paper. Làm sâu 2 (Court) + 3 (Spec) và thêm 4/5 ở dạng prototype có số liệu sẽ thuyết phục hơn làm nông cả 4.

## 5. Thực nghiệm bổ sung

- **RQ5:** Spec Agent nâng recall của Semgrep/CodeQL bao nhiêu trên framework ít được hỗ trợ?
- **RQ6:** Hunt Agent tìm thêm bao nhiêu TP mà engine gốc bỏ sót, với FP bao nhiêu?
- **RQ7:** Reachability giảm bao nhiêu cảnh báo SCA mà không mất CVE khai thác được?
- Ablation: bỏ từng tầng S/H/E/C/J. Dataset: OWASP Benchmark, CWE-Bench-Java, Vul4J, + tập tự dựng cho FastAPI/NestJS (có split dev/test, commit file split).
- Baseline: Semgrep, CodeQL, IRIS, single-LLM; tái dùng đường ablation đã có trong `aegis_sast/benchmarking/`.

## 6. Cấu trúc package (mở rộng doc 121)

```
aegis/
  detect/    semgrep.py codeql.py                 # QueryBackend trừu tượng
  ir/        finding.py evidence.py spec.py verdict.py
  context/   sbom.py reachability.py rag.py
  spec/      call_edges.py taint_labeler.py spec_verifier.py
  hunt/      hypothesis.py query_gen.py compile_loop.py
  evidence/  slicer.py callgraph.py taint_py.py
  triage/    strategies/{none,single,agent_tools,court,abstain}.py
  witness/   poc_sandbox.py                       # stretch
  eval/      splits.py metrics.py cost.py run.py
```

## 7. Rủi ro
1. **Phạm vi phình** → khóa theo bảng mức ở mục 4, chốt với giảng viên.
2. **Query/spec do LLM sai** → bắt buộc kiểm chứng bằng test + compile, log tỉ lệ thất bại như một kết quả.
3. **Chi phí token** → cache theo hash prompt, static-first, chạy ít nhất 1 model open-weight.
4. **Overfit benchmark** → split dev/test cố định, không viết heuristic theo tên biến của Benchmark (xem doc 121 mục 3.1).
