# Kế Hoạch Phân Công Kỹ Thuật Sprint Cuối Tháng 10/2026 (19/10/2026 – 25/10/2026)

**Đề tài:** Nghiên cứu kiến trúc Multi-Agent Hybrid kết hợp AST truyền thống và Mô hình ngôn ngữ lớn (LLM) nhằm tối ưu hóa độ chính xác trong kiểm thử bảo mật mã nguồn  
**Hệ thống thực nghiệm:** Aegis-SAST  
**Nhóm sinh viên thực hiện:** Trần Hoàng Phúc Quân, Phạm Thị Vân Ánh, Nguyễn Lê Đức Tuệ  
**Ngày lập kế hoạch:** 17/10/2026  
**Văn bản căn cứ:** Báo cáo tiến độ Tháng 10 cập nhật ngày 16/10/2026 (`92-bao-cao-tien-do-t10-gui-thay-2026-10-16.md`)

---

## 1. Bối Cảnh & Mục Tiêu Trọng Tâm Của Sprint (Sprint Goals & OKRs)

Sau khi chuyển đổi thành công từ mô hình tranh biện đa tác tử (LangGraph) sang **Kiến trúc lọc cảnh báo 3 tầng theo chi phí** (Cost-Tiered 3-Level Architecture), hệ thống Aegis-SAST đã đạt bước tiến lớn về F1 (từ 25,74% lên 58,65% trên OWASP Benchmark và giảm 93,44% cảnh báo sai). 

Tuy nhiên, kết quả đo đạc thực tế chỉ ra **3 điểm nghẽn kỹ thuật then chốt** cần giải quyết dứt điểm trong tuần tới:

1. **Khôi phục Recall bị mất tại Tầng 3 (LLM Verifier):** Tầng 3 đang suppress nhầm 12 lỗ hổng thật (đặc biệt là 8 ca tại LDAP, XPath, XSS và 4 ca argument injection của `subprocess` trên `semgrep-rules`).
2. **Nâng trần phát hiện tại Tầng 1 và sửa lỗi triệt tiêu XXE ở Core:** Lõi phân tích tĩnh đang suppress nhầm toàn bộ 8 lỗ hổng XXE do rule bắt vào dòng `import`; 4 nhóm lỗ hổng chưa có rule khiến trần recall bị chặn ở 54,17%.
3. **Giảm độ trễ Tầng 3 và Chuẩn hóa số liệu học thuật:** Xử lý 569 finding OOD trên `semgrep-rules` đang khiến NIM chạy mất 2 giờ (~63s/finding); đồng thời cần đo đa seed (kèm khoảng tin cậy 95%) và cập nhật Dashboard hiển thị đúng hợp nhất 3 tầng.

### Mục tiêu định lượng (Key Results - KRs):
- **KR1:** Khôi phục ít nhất 8/12 ca TP bị Tầng 3 suppress nhầm, đưa Recall tổng thể từ 48,75% lên trên 52%, F1 vượt ngưỡng 62%.
- **KR2:** Sửa logic triage XXE ở lõi Core, lấy lại 8/8 ca TP của CWE-611.
- **KR3:** Xây dựng prototype Tầng 2.5 (Jev-LLM) hoặc Knowledge Cards để giảm ít nhất 50% thời gian/lượt gọi lên NIM trên bộ test OOD.
- **KR4:** Xuất bảng số liệu đa seed (Mean ± Std Dev, 95% CI) và đồng bộ giao diện Findings Dashboard theo schema Triage mới.

---

## 2. Phân Công Nhiệm Vụ Chi Tiết Theo Từng Thành Viên

### 2.1. Nguyễn Lê Đức Tuệ (AI Layer & Verifier Lead)

Tuệ chịu trách nhiệm chính về Tầng 2 (Decision Model), Tầng 3 (Verifier LLM) và nghiên cứu tích hợp Tầng 2.5 (Jev-LLM).

| Mã việc | Nhiệm vụ kỹ thuật | Tệp liên quan | Tiêu chí hoàn thành (DoD) |
| :--- | :--- | :--- | :--- |
| **TUE-01** | **Soạn thảo Knowledge Cards cho 4 họ nhạy cảm:** Bổ sung đặc tả tri thức về: (1) LDAP filter injection, (2) XPath query concat, (3) XSS đa dòng, (4) CWE-78 Argument Injection (lệnh gọi `subprocess.run([...])` không dùng `shell=True` nhưng tham số bị kẻ tấn công kiểm soát). | `ai/knowledge/`, `ai/verifier/prompt.py` | Tầng 3 không còn phán quyết "an toàn" sai trên 4 ca subprocess của `semgrep-rules` và giảm tối thiểu 5 ca FN ở LDAP/XPath/XSS. |
| **TUE-02** | **Cơ chế Early-Exit Consensus cho Verifier Engine:** Khi 2 mẫu đầu tiên trong 3 mẫu độc lập đạt đồng thuận tuyệt đối (cùng vuln hoặc cùng safe kèm citation hợp lệ), engine dừng sớm không gọi mẫu thứ 3. | `ai/verifier/engine.py` | Giảm 25–33% tổng số token và thời gian suy luận trên Tầng 3 mà không làm lệch kết quả voting. |
| **TUE-03** | **Prototype Tầng 2.5 (Jev-LLM / Single-Token Decision):** Thử nghiệm chạy mô hình nhẹ cục bộ (`Qwen2.5-Coder-7B` hoặc `Qwen3.5-4B`) theo cơ chế LLM2Jev: hỏi câu hỏi trắc nghiệm có cấu trúc và đọc xác suất token kế tiếp (`P("1" | context)`), hiệu chỉnh Platt để chốt các finding OOD nhẹ. | `ai/decision/jev_adapter.py`, `ai/verifier/context_pack.py` | Giảm ít nhất 40% số lượng finding OOD phải leo thang lên NVIDIA NIM 120B. |
| **TUE-04** | **Đồng bộ Façade Service & CI Test:** Đảm bảo `AITriageService` trong `aegis_sast/ai/service.py` gọi đúng pipeline T2 -> T3, pass 100% test suite `ai/tests/`. | `aegis_sast/ai/service.py`, `ai/tests/` | Chạy lệnh `pytest ai/tests` đạt 100% pass trên môi trường sạch. |

---

### 2.2. Trần Hoàng Phúc Quân (Detection Core & Static Analysis Lead)

Quân chịu trách nhiệm chính về bộ quét Tầng 1 (Semgrep OSS Bridge), động cơ luồng dữ liệu (Tree-sitter AST/DFG) và các bộ lọc Triage phía Core.

| Mã việc | Nhiệm vụ kỹ thuật | Tệp liên quan | Tiêu chí hoàn thành (DoD) |
| :--- | :--- | :--- | :--- |
| **QUAN-01**| **Sửa điểm nghẽn XXE (CWE-611) tại Core Triage:** Khắc phục lỗi bộ lọc triệt tiêu toàn bộ 8 lỗ hổng thật do rule bắn trên dòng `import`. Bổ sung rule/filter kiểm tra thuộc tính parser XML (`resolve_entities=True`, `XMLParser(resolve_entities=True)`). | `aegis_sast/analysis/vulnerability_detector.py`, `aegis_sast/triage/engine.py` | Khôi phục trọn vẹn 8 TP của XXE trên OWASP Benchmark; điểm F1 nhóm XXE tăng từ 0,00 lên $\ge 0,55$. |
| **QUAN-02**| **Mở rộng Rulepack cho 4 họ lỗ hổng còn thiếu:** Tích hợp hoặc bổ sung rule Semgrep cho 4 nhóm hiện chưa có rule: `weakrand` (CWE-330), `hash` (CWE-327/328), `securecookie` (CWE-614), `trustbound` (CWE-501). | `rules/semgrep-oss-full/`, `aegis_sast/plugins/python_plugin.py` | Mở rộng phạm vi đánh giá từ 677 ca lên toàn bộ 1.230 ca kiểm thử của OWASP, giải phóng trần recall. |
| **QUAN-03**| **Nâng cấp AST Expression Slicer cho biểu thức HTML đa dòng (XSS):** Cải tiến bộ bóc tách AST trong `python_flow_graph.py` để theo dõi các chuỗi f-string hoặc phép cộng chuỗi `+=` kéo dài qua nhiều câu lệnh trước khi đổ vào hàm render/response. | `aegis_sast/analysis/python_flow_graph.py`, `aegis_sast/analysis/python_deep_analysis.py` | Giảm ít nhất 30 ca FP trong tổng số 115 ca FP còn sót lại của nhóm XSS. |
| **QUAN-04**| **Xuất chuẩn hóa Metadata cho Tầng 2:** Đảm bảo `aegis-semgrep-bridge` và DFG engine trích xuất đầy đủ các trường evidence (`sink_tainted`, `sanitized`, `guard_return`, `confidence`) truyền sang `ai/core_adapter.py`. | `aegis_sast/integrations/semgrep_bridge.py`, `ai/core_adapter.py` | Không bị lỗi thiếu trường dữ liệu khi nạp finding vào bộ trích xuất 38 feature của Tầng 2. |

---

### 2.3. Phạm Thị Vân Ánh (Benchmarking, Evaluation & Product Lead)

Ánh chịu trách nhiệm thực thi các phép đo lường thực nghiệm, thống kê độ tin cậy khoa học, đồng bộ giao diện Web Workbench và chuẩn bị kịch bản báo cáo với Thầy.

| Mã việc | Nhiệm vụ kỹ thuật | Tệp liên quan | Tiêu chí hoàn thành (DoD) |
| :--- | :--- | :--- | :--- |
| **ANH-01** | **Chạy Benchmark Đa Seed & Tính Khoảng Tin Cậy (95% CI):** Chạy lặp lại thực nghiệm trên OWASP Benchmark với 5 random seeds khác nhau cho Tầng 2 (chia fold CV) và Tầng 3 (sampling). Tính Mean, Standard Deviation, và 95% Confidence Interval cho Precision, Recall, F1. | `scripts/run_owasp_benchmark_fresh.py`, `scripts/score_owasp_benchmark.py` | Xuất ra bảng kết quả học thuật có dạng $X \pm \sigma$ để đưa trực tiếp vào Chương Thực nghiệm của luận văn. |
| **ANH-02** | **Thực nghiệm đối chứng cấu hình mặc định:** Chạy và đo đạc đầy đủ pipeline với cờ mặc định an toàn: `AEGIS_DECISION_SUPPRESS_PROTECTED=false` (không tự động suppress finding High/Critical) để phân tích sự đánh đổi giữa an toàn tuyệt đối và độ mệt mỏi vì cảnh báo giả. | `scripts/run_ablation_study.py`, `docs/thesis/` | Có bảng đối sánh minh bạch giữa 2 chế độ (Cho phép suppress High vs Cấm suppress High). |
| **ANH-03** | **Cập nhật Findings Dashboard UI theo mô hình 3 tầng:** Cập nhật các tab hiển thị (`Overview`, `AI Analysis`, `Taint Flow`) trong Web App để trình diễn rõ: (1) Điểm xác suất $p_{\text{tp}}$ của Tầng 2, (2) Checklist Q1–Q4 kèm dòng trích dẫn của Tầng 3, (3) Phán quyết hợp nhất. | `apps/findings-dashboard/src/`, `reports/ui_screenshots/` | Chụp bộ screenshot giao diện mới chứng minh vết suy luận (Provenance Trace) và quay clip demo ngắn 3 phút. |
| **ANH-04** | **Kiểm tra tương thích ngoài phân phối trên RealVuln & PySASTBench:** Chạy bộ công cụ trên tập dự án thực tế nhỏ (`score_realvuln.py`, `score_pysastbench.py`) để đánh giá tỉ lệ cảnh báo ngoài đời thực. | `scripts/score_realvuln.py`, `scripts/score_pysastbench.py` | Báo cáo sơ bộ số lượng finding và tỉ lệ kích hoạt Tầng 2/3 trên kho mã nguồn thật. |

---

## 3. Lịch Trình Thực Hiện & Ma Trận Phụ Thuộc (Timeline & Dependencies)

```mermaid
flowchart TD
    subgraph Giai đoạn 1: Sửa Core & Bổ sung Tri thức [Thứ 2 - Thứ 3]
        Q1[QUAN-01: Fix XXE Core]
        Q3[QUAN-03: Multi-line XSS AST]
        T1[TUE-01: Knowledge Cards 4 họ]
        T2[TUE-02: Early-Exit Consensus]
    end

    subgraph Giai đoạn 2: Tích hợp & Kiểm thử [Thứ 4 - Thứ 5]
        Q4[QUAN-04: Bridge Metadata Sync]
        T4[TUE-04: Façade & Clean Tests]
        A2[ANH-02: Baseline Default Config]
        T3[TUE-03: Prototype Tầng 2.5]
    end

    subgraph Giai đoạn 3: Đo đạc diện rộng & Demo Pack [Thứ 6 - Chủ Nhật]
        A1[ANH-01: Benchmark 5-Seed + 95% CI]
        A3[ANH-03: Dashboard UI 3-Tier]
        A4[ANH-04: RealVuln Test]
        MOCK[Tổng duyệt & Hoàn thiện Slide Báo Cáo]
    end

    Q1 --> Q4
    T1 --> T4
    T2 --> T4
    Q4 --> A1
    T4 --> A1
    A1 --> A3
    A3 --> MOCK
```

### Lịch làm việc chi tiết:
- **Thứ Hai (19/10):** Quân chốt sửa logic parser XXE; Tuệ hoàn thành Knowledge Cards cho LDAP/XPath/XSS và CWE-78 argument injection.
- **Thứ Ba (20/10):** Tuệ đưa Early-exit vào Verifier; Quân hoàn thiện bộ phân tích f-string đa dòng cho XSS.
- **Thứ Tư (21/10):** Ráp nối pipeline T1 -> T2 -> T3 qua `AITriageService`. Chạy smoke test offline toàn bộ 435+ test cases.
- **Thứ Năm (22/10):** Ánh chạy đợt benchmark baseline với `AEGIS_DECISION_SUPPRESS_PROTECTED=false`; Tuệ thử nghiệm prototype Tầng 2.5 (Jev-LLM) với mô hình mã nguồn mở.
- **Thứ Sáu (23/10):** Ánh kích hoạt đợt chạy 5-seed trên OWASP Benchmark để lấy bảng số liệu sai số thống kê; cập nhật Findings Dashboard.
- **Thứ Bảy (24/10):** Cả nhóm kiểm tra chéo (Cross-review): Quân kiểm tra tính đúng đắn của patch XXE/XSS; Tuệ kiểm tra log NIM; Ánh rà soát số liệu và video demo.
- **Chủ Nhật (25/10):** Đóng gói báo cáo tuần, cập nhật slide thuyết trình và tổng duyệt kịch bản báo cáo với Thầy.

---

## 4. Tiêu Chí Nghiệm Thu Sprint (Definition of Done - DoD)

Mọi công việc trong Sprint chỉ được coi là hoàn thành khi đáp ứng đủ 5 điều kiện sau:

1. **Kiểm thử tự động (Test Suite Green):** Toàn bộ test suite trong `tests/` và `ai/tests/` phải vượt qua (`pytest` pass 100%), không sinh thêm warning hồi quy.
2. **Không làm giảm Recall trên tập đã an toàn:** Các thay đổi của Tầng 2 và Tầng 3 không được làm mất thêm bất kỳ TP nào của SQL Injection, Command Injection hoặc Insecure Deserialization.
3. **Phục hồi điểm số trên họ yếu:** Điểm F1 của XXE khôi phục lên $\ge 0,55$; điểm F1 của Command Injection đạt $\ge 0,93$; F1 của XPath/LDAP không còn bị giảm sau Tầng 3.
4. **Tính tái lập khoa học (Reproducibility):** Bảng số liệu benchmark mới phải được tự động sinh bằng script lưu trong `reports/`, có ghi kèm commit hash, seed ngẫu nhiên và file cấu hình.
5. **Tài liệu hóa đầy đủ:** Mọi cập nhật kiến trúc hoặc tham số fusion mới phải được ghi lại thành văn bản Markdown trong `docs/thesis/`.
