# Báo Cáo Tiến Độ Nghiên Cứu Đề Tài (Cập Nhật Tháng 10/2026)

**Tên đề tài chính thức:** Nghiên cứu kiến trúc Multi-Agent Hybrid kết hợp AST truyền thống và Mô hình ngôn ngữ lớn (LLM) nhằm tối ưu hóa độ chính xác trong kiểm thử bảo mật mã nguồn

**Hệ thống nghiên cứu và thực nghiệm:** Aegis-SAST

**Nhóm sinh viên thực hiện:** Trần Hoàng Phúc Quân, Phạm Thị Vân Ánh, Nguyễn Lê Đức Tuệ

**Kho lưu trữ mã nguồn:** https://github.com/PhucQuan/MultiAgent-SAST

**Ngày báo cáo:** 16/10/2026

---

## 1. Mục Đích Của Bản Báo Cáo

Bản báo cáo này tiếp nối Đề cương nghiên cứu cập nhật Tháng 9/2026, nhằm báo cáo với Thầy tiến độ nghiên cứu và kết quả thực nghiệm của nhóm trong nửa đầu Tháng 10/2026. So với đề cương, kiến trúc tầng AI của Aegis-SAST đã thay đổi đáng kể sau khi nhóm đo đạc thực tế, nên báo cáo tập trung vào bốn mục tiêu:

1. **Cập nhật cơ sở lý thuyết và định vị học thuật:** khảo cứu các hướng kết hợp phân tích tĩnh với LLM (đa tác tử, phân tích vấy bẩn có LLM hỗ trợ, mô hình quyết định có kiểu Jev/LLM2Jev) và giải thích vì sao nhóm chuyển từ tranh biện đa tác tử sang lọc cảnh báo phân tầng theo chi phí.
2. **Trình bày kiến trúc lọc cảnh báo 3 tầng:** Tầng 1 là rule SAST sinh finding; Tầng 2 là mô hình quyết định (hồi quy logistic có hiệu chỉnh) tự chốt các cảnh báo sai chắc chắn; Tầng 3 là Verifier LLM chỉ xử lý phần còn mơ hồ.
3. **Báo cáo kết quả thực nghiệm:** đánh giá trên toàn bộ 1.230 ca kiểm thử của OWASP Benchmark for Python (có kiểm định chéo lồng nhau) và trên bộ test chính thức của semgrep-rules như một phép đo ngoài phân phối.
4. **Trình bày trung thực hạn chế và kế hoạch:** nêu rõ các giả định khi đo, những nhóm lỗ hổng mà tầng AI đang làm giảm điểm, và các bước tiếp theo.

---

## 2. Khảo Cứu Các Giải Pháp Quốc Tế Và Hướng Tiếp Cận Của Đề Tài

Kiểm thử bảo mật tĩnh (SAST) dựa trên rule gặp một nghịch lý: nếu chỉ khớp mẫu cú pháp, công cụ sinh ra rất nhiều cảnh báo sai vì không biết giá trị thực sự tới điểm nhạy cảm có còn bị vấy bẩn hay không; ngược lại, nếu giao toàn bộ việc phán xét cho LLM, hệ thống gặp ảo giác, thiếu tính tất định, tốn chi phí và không mở rộng được. Nhóm đã khảo cứu các hướng giải quyết sau.

### 2.1. Các công trình học thuật về kết hợp phân tích tĩnh và LLM

- **Argus – tái cấu trúc phân tích tĩnh bằng liên minh đa tác tử:** đề xuất chuyển luồng kiểm thử sang nhiều tác tử chuyên biệt (trinh sát cú pháp, suy luận ngữ cảnh, tổng hợp phản biện) thay vì dùng LLM như công cụ hỗ trợ thụ động, nhờ đó giảm cảnh báo sai.
- **VulAgent – cơ chế Giả thuyết – Kiểm chứng:** một tác tử đặt giả thuyết khai thác kèm điều kiện tiên quyết, một tác tử khác tìm bằng chứng trong mã để xác nhận hoặc bác bỏ. Nhóm kế thừa ý tưởng cốt lõi là mỗi kết luận phải có bằng chứng trỏ vào mã nguồn.
- **SemTaint – phân tích vấy bẩn tất định kết hợp LLM cục bộ:** phân tích tĩnh là nguồn chân lý về cấu trúc mã, LLM chỉ được gọi để suy luận tại những điểm phân tích tĩnh bị hạn chế. Đây là nguyên tắc gần nhất với thiết kế hiện tại của Aegis-SAST.

### 2.2. Các cơ chế chuẩn mực trong hệ thống công nghiệp

- **GitHub CodeQL (Taint Barrier, Sanitizer Predicates):** một đường dẫn chỉ là lỗ hổng khi dữ liệu từ Source tới Sink mà không đi qua điểm chặn hợp lệ (ép kiểu an toàn, hàm mã hóa, câu lệnh guard). Tầng 2 của Aegis-SAST hiện thực lại ý tưởng này dưới dạng feature: sanitizer theo đúng họ lỗ hổng và guard return sớm.
- **Meta Pysa / Zoncolan (Models-as-Data):** tách tri thức về framework thành tệp đặc tả độc lập với lõi quét, để công cụ nhận biết các cơ chế bảo vệ ngầm định (ORM, template auto-escape).
- **Snyk DeepCode, Semgrep Pro (Deep Reachability):** dựng đồ thị từ entrypoint công khai tới sink; mã chết hoặc không kích hoạt được từ bên ngoài bị hạ mức ưu tiên. Tầng 2 áp dụng ở mức hàm bằng cách gập điều kiện hằng và loại nhánh chết.

### 2.3. Mô hình quyết định có kiểu: Jev và LLM2Jev

- **Jev:** mô hình ra quyết định có kiểu – phía gọi đưa vào trạng thái và câu hỏi có kiểu, mô hình trả phân phối xác suất trên tập lựa chọn định sẵn thay vì sinh văn bản tự do.
- **LLM2Jev (arXiv 2610.02076):** biến một LLM mở thành mô hình kiểu Jev bằng cách gắn mã số cho từng lựa chọn và đọc quyết định từ xác suất token kế tiếp, chỉ cần một lượt prefill. Bài báo thử trên Qwen3.5-4B và Qwen3-0.6B.
- **Tầng 2 của Aegis-SAST** lấy nguyên tắc của Jev (tập nhãn cố định, xác suất đã hiệu chỉnh, ngưỡng đo được) nhưng hiện thực bằng bộ phân loại nhẹ trên feature phân tích tĩnh, không dùng Jev hay LLM2Jev. Lý do: rẻ (vài mili-giây trên CPU), chạy được trong CI, giải thích được qua trọng số và tận dụng phân tích luồng dữ liệu tất định. Cái giá là phụ thuộc dữ liệu huấn luyện; hướng kết hợp với LLM2Jev được nêu ở mục 7.

### 2.4. Định vị hướng tiếp cận của đề tài và thay đổi so với đề cương

Đề cương Tháng 9 đề xuất cụm tranh biện đa tác tử (Auditor – Skeptic – Judge). Nhóm đã hiện thực cụm này dưới dạng graph LangGraph (`Hypothesis` → `Auditor` có tool-use → `Skeptic` → `Validator` → `Judge`) và đo trên OWASP ngày 06/09/2026. Kết quả cho thấy ba vấn đề:

1. **Tốn token:** trung bình 8,85 lượt gọi và khoảng 43 nghìn token cho mỗi finding, vì mỗi tác tử nhận lại toàn bộ JSON finding, knowledge card và kết quả tool dồn qua tối đa 5 vòng.
2. **Mất ngữ nghĩa khi cắt ngữ cảnh:** kết quả tool bị cắt theo số ký tự, có thể rơi giữa câu lệnh hoặc giữa điều kiện if; 5,8% số lượt bị cắt output khiến JSON dở dang.
3. **Không cải thiện F1:** Judge đề xuất trạng thái nhưng phần lớn bị hạ về “cần người xem”, nên cảnh báo sai không giảm.

Vì vậy nhóm giữ tinh thần **“giả thuyết phải có bằng chứng”** nhưng đổi cách hiện thực thành kiến trúc lọc cảnh báo 3 tầng:

- **Không thay phân tích tĩnh bằng LLM:** rule SAST là nơi duy nhất sinh finding.
- **Không tin “độ tin cậy” do LLM tự khai:** dùng xác suất đã hiệu chỉnh và ngưỡng đo được trên dữ liệu.
- **Tầng rẻ xử lý phần dễ, LLM chỉ nhận phần mơ hồ:** vai trò phản biện của Auditor/Skeptic được gộp vào một prompt checklist bắt buộc trích dẫn số dòng.
- **Lệch về phía giữ cảnh báo (fail-open):** một cảnh báo thừa tốn vài phút review, còn một lỗ hổng bị giấu có thể lên production.

Graph đa tác tử cũ vẫn được giữ trong mã nguồn như một tùy chọn (`AEGIS_TIER3_ENGINE=graph`) để đối chứng.

---

## 3. Kiến Trúc Lọc Cảnh Báo 3 Tầng Của Aegis-SAST

### 3.1. Bài toán: vì sao rule báo nhầm

Rule kiểu Semgrep nhận ra hình dạng của lỗ hổng (“có giá trị từ request, sau đó có lời gọi `open(...)`”) nhưng không tính giá trị thực sự tới sink lúc chạy. Ví dụ sau bị báo Path Traversal dù luôn an toàn, vì `7 * 18 + 106 = 232 > 200` nên `bar` luôn là chuỗi hằng:

```python
param = request.cookies.get("BenchmarkTest00004")
num = 106
bar = "This_should_always_happen" if 7 * 18 + num > 200 else param
codecs.open(f"{TESTFILES_DIR}/{bar}", "r", "utf-8")  # bị báo Path Traversal
```

Trên OWASP BenchmarkPython, Semgrep OSS báo 640 cảnh báo sai so với 130 cảnh báo đúng (F1 = 25,74%). Mỗi tầng phía sau chỉ chuyển tiếp những gì nó không đủ chắc để tự kết luận, và mọi quyết định của tầng AI đều mang theo bằng chứng (hash nội dung), phiên bản model và danh sách luật đã áp để truy vết.

### 3.2. Tầng 1 – Rule-based SAST

Tầng 1 dùng Semgrep OSS với rulepack `semgrep-oss-full`; `aegis-semgrep-bridge` chuyển kết quả về định dạng finding của Aegis, và lõi Aegis bổ sung phân tích taint/DFG trên Tree-sitter. Mỗi finding gồm họ lỗ hổng, `rule_id`, tệp, dòng sink, mức nghiêm trọng và độ tin cậy, được `ai/core_adapter.py` chuẩn hóa sang schema `NormalizedFinding`.

Tầng 1 là nơi duy nhất sinh finding, nên nó quyết định trần recall của cả hệ thống: tầng 2 và 3 chỉ phân loại lại, không tìm thêm lỗ hổng. Trên OWASP, trong các họ có rule vẫn có 110 ca lỗ hổng thật không bị báo (bỏ sót nhiều nhất ở LDAP 52%, XSS 35%, Path Traversal 31%); ngoài ra 4 loại (`weakrand`, `hash`, `securecookie`, `trustbound` – 553 ca, 212 lỗ hổng thật) chưa có rule nào và không được tính trong bảng điểm.

### 3.3. Tầng 2 – Mô hình quyết định (Decision model)

Tầng 2 là hồi quy logistic có hiệu chỉnh Platt trên 38 feature tĩnh, không gọi LLM. Đầu ra `p_tp = P(finding là lỗ hổng thật)` được ánh xạ theo hai ngưỡng:

**Bảng 1. Quy tắc quyết định của Tầng 2**

| Điều kiện | Quyết định |
| :--- | :--- |
| `p_tp ≤ t_low (= 0,081)` | Suppress – gần như chắc chắn là cảnh báo sai |
| `p_tp ≥ t_high` | Xác nhận – hiện chưa đạt precision 95% nên vùng này trống |
| Còn lại, hoặc dữ liệu ngoài phân phối | Chuyển lên Tầng 3 |

Đầu vào là 38 feature tĩnh, phần lớn do một trình thông dịch trừu tượng chạy trên AST của hàm chứa sink tạo ra: theo dõi taint qua phép gán và f-string, gập điều kiện hằng để loại nhánh chết, theo dõi khóa của list/dict, nhận diện sanitizer theo đúng họ lỗ hổng và guard kiểm tra input rồi return sớm. Feature có trọng số lớn nhất là `sink_tainted` (+4,68) và `guard_return` (−2,80).

Đánh giá bằng kiểm định chéo lồng nhau chia theo ca kiểm thử trên 880 finding Semgrep của OWASP cho AUC 0,965. Tầng 2 tự suppress 610 finding, trong đó chỉ 1 là lỗ hổng thật (loại 82,5% cảnh báo sai, mất 0,7% lỗ hổng thật); phần lớn là ca taint không tới sink mà rule khớp mẫu không thấy.

Khi gặp dữ liệu ngoài phân phối (họ lỗ hổng ít dữ liệu huấn luyện, không đọc được mã nguồn, feature nằm ngoài khoảng đã thấy), Tầng 2 không kết luận mà chuyển lên Tầng 3. Mặc định Tầng 2 cũng không tự suppress finding High/Critical. Chi tiết feature, cách huấn luyện và các guard được trình bày ở Phụ lục A.

### 3.4. Tầng 3 – Verifier LLM

Verifier (`ai/verifier/`) thay graph đa tác tử cho các finding bị Tầng 2 chuyển lên. Mô hình chính là `nvidia/nemotron-3-super-120b-a12b` qua NVIDIA NIM (dự phòng: `openai/gpt-oss-20b`, `nvidia/nemotron-3-ultra-550b-a55b`), lấy 3 mẫu với temperature 0,3, trần 6.000 token đầu vào và 4.096 token đầu ra, đầu ra là JSON theo schema cố định.

- **Gói ngữ cảnh cắt theo ngữ nghĩa:** backward slice trên AST, đơn vị nhỏ nhất là một câu lệnh (giữ nguyên hoặc bỏ nguyên), ưu tiên sink và các câu lệnh ghi vào biến mà sink đọc. Mã sau khi cắt luôn là Python hợp lệ (kiểm tra bằng `ast.parse`).
- **Prompt checklist:** một prompt duy nhất hỏi 4 câu, mỗi câu phải kèm số dòng: Q1 dữ liệu người dùng có tới sink trên đường thực thi được; Q2 có sanitizer đúng loại; Q3 có guard/allowlist chặn; Q4 giá trị bị ép về hằng hoặc nằm trên nhánh chết.
- **Kiểm chứng trích dẫn:** số dòng không có trong gói ngữ cảnh bị coi là bịa và phiếu đó bị loại.
- **Suy verdict từ checklist:** mô hình hay tự mâu thuẫn (trả lời “taint tới sink, không sanitizer, không guard” rồi kết luận an toàn), nên phiếu được tính theo checklist có trích dẫn thay vì nhãn cuối. Trên 625 phiếu có kết luận, cách này đúng 75,4% so với 59,7% của nhãn cuối.
- **Hợp nhất với Tầng 2:** phiếu LLM cộng vào log-odds tiền nghiệm:

$$\text{logit}(p) = a \cdot \text{logit}(p_{T2}) + w \cdot \text{vote} \cdot \text{coverage} + b$$

$$\text{vote} = \frac{n_{\text{vuln}} - n_{\text{safe}}}{n_{\text{valid}}}, \quad \text{coverage} = \frac{n_{\text{valid}}}{k}$$

Quy tắc ra quyết định:
- Xác nhận khi $p \ge t$.
- Suppress khi $p < t$ và có ít nhất một phiếu an toàn có trích dẫn hợp lệ.
- Còn lại giữ cho người xem.

Tham số học bằng tìm lưới tối đa F1 ($a = 0,5; w = 0,5; b = -1; t = 0,281$); lưới có cả $w = 0$ nên nếu LLM không giúp được thì phiếu của nó bị bỏ qua.

Verifier tự kiểm soát giới hạn token và lỗi đầu ra; mọi mẫu đều hỏng thì giữ cảnh báo (fail-open). Chi tiết gói ngữ cảnh, xử lý lỗi và so sánh với graph đa tác tử cũ ở Phụ lục B.

### 3.5. Vai trò và chi phí từng tầng

**Bảng 2. Vai trò và chi phí từng tầng (OWASP BenchmarkPython)**

| Tầng | Vai trò | Chi phí mỗi finding | Khối lượng xử lý |
| :--- | :--- | :--- | :--- |
| **T1 – Rule SAST** | Sinh finding, quyết định trần recall | Mili-giây, không gọi API | 880 finding |
| **T2 – Decision model** | Suppress cảnh báo sai chắc chắn | Vài mili-giây, CPU | Tự chốt 610 (69%) |
| **T3 – Verifier LLM** | Suy luận trên finding mơ hồ | ~3 lượt gọi, ~7,2 nghìn token | 270 (31%) |
| **Người review** | Xử lý phần Tầng 3 chưa chắc | Đắt nhất | Phần còn lại |

---

## 4. Những Công Việc Nhóm Đã Hoàn Thành

- **Xây dựng Tầng 2 (Decision model):** hiện thực trình thông dịch trừu tượng trên AST, bộ 38 feature, huấn luyện logistic + Platt, chọn ngưỡng và đánh giá bằng kiểm định chéo lồng nhau; bổ sung bốn guard chống dữ liệu ngoài phân phối.
- **Thiết kế lại Tầng 3:** thay graph đa tác tử bằng Verifier dùng gói ngữ cảnh cắt theo AST, prompt checklist có trích dẫn, 3 mẫu bỏ phiếu và hợp nhất có tham số với xác suất của Tầng 2; giảm khoảng 6 lần token mỗi finding.
- **Mở rộng thực nghiệm:** chạy toàn bộ pipeline T1 / T1+T2 / T1+T2+T3 với NVIDIA NIM thật trên OWASP BenchmarkPython và trên bộ test chính thức của semgrep-rules (122 cặp rule/test, 896 đơn vị chấm). Lần chạy đầu trên semgrep-rules phát hiện Tầng 2 suppress nhầm 7 lỗ hổng subprocess-injection; nhóm đã thêm guard ngoài phân phối để sửa mà không dùng nhãn của bộ test.
- **Kiểm thử tự động:** toàn bộ 493 test (`ai/tests` và `tests`) pass, gồm smoke test offline cho Tầng 3 với LLM giả lập: gói ngữ cảnh không vượt ngân sách và không sửa dòng nào trên cả 880 finding OWASP, mã sau cắt luôn parse được, trích dẫn bịa không được tính, fail-open khi LLM hỏng.

---

## 5. Kết Quả Thực Nghiệm Mới Nhất

### 5.1. Thiết lập

- Chấm điểm theo ca kiểm thử bằng scorer của lõi Aegis; finding không bị suppress được coi là có báo.
- Tầng 2 dùng dự đoán từ kiểm định chéo lồng nhau, không dự đoán trên dữ liệu đã học. Tầng 3 gọi NVIDIA NIM thật, nhận tiền nghiệm là xác suất out-of-fold của Tầng 2; dòng “fusion học” dùng tham số học trên một nửa số ca và chấm trên nửa kia.
- **Giả định quan trọng:** khi đo, Tầng 2 và 3 được phép suppress finding High/Critical (`AEGIS_DECISION_SUPPRESS_PROTECTED=true`). Gần như mọi finding trên OWASP là HIGH, nên với cấu hình mặc định (cờ tắt) phần giảm cảnh báo sai của tầng AI trên OWASP sẽ không xảy ra.

### 5.2. Kết quả tổng thể trên OWASP BenchmarkPython

**Bảng 3. Kết quả tổng thể trên 10 họ lỗ hổng có rule của OWASP BenchmarkPython**

| Hệ thống | TP | FP | FN | TN | Precision | Recall | F1 | Giảm FP |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **T1 (Semgrep OSS thô)** | 130 | 640 | 110 | 251 | 16,88% | 54,17% | 25,74% | — |
| **T1 + T2** | 129 | 108 | 111 | 363 | 54,43% | 53,75% | 54,09% | 83,12% |
| **T1 + T2 + T3 (fusion mặc định)** | 117 | 47 | 123 | 405 | 71,34% | 48,75% | 57,92% | 92,66% |
| **T1 + T2 + T3 (fusion học, 2-fold)** | 117 | 42 | 123 | 410 | 73,58% | 48,75% | 58,65% | 93,44% |
| **Lõi Aegis (taint/DFG triage)** | 111 | 224 | 129 | 312 | 33,13% | 46,25% | 38,61% | 65,00% |
| **Lõi Aegis + T2** | 110 | 81 | 130 | 386 | 57,59% | 45,83% | 51,04% | 87,34% |

**Nhận xét phân tích:**
1. F1 tăng từ 25,74% lên 58,65% và cảnh báo sai giảm 93,44% (640 → 42). Riêng Tầng 2 đã giảm 83,12% cảnh báo sai mà chỉ mất 1 lỗ hổng thật, không tốn lượt gọi LLM nào.
2. **Đánh đổi recall:** recall giảm từ 54,17% xuống 48,75% (130 → 117 lỗ hổng thật được báo); 12 trong 13 ca bị mất là do Tầng 3 suppress nhầm.
3. **Vị trí đặt Tầng 2:** đặt ngay sau Semgrep cho F1 cao hơn đặt sau triage của lõi Aegis (54,09% so với 51,04%), vì triage của lõi suppress nhầm một số lỗ hổng thật (ví dụ cả 8 ca XXE).
4. So với báo cáo ngày 11/10 (lõi Aegis đạt F1 38,61%, giảm 65% cảnh báo sai), pipeline 3 tầng tăng thêm 20 điểm F1. Trên bốn họ trọng tâm của báo cáo trước (CWE-78, 22, 502, 89), F1 tăng từ 26,97% lên 77,53% (precision 89,61%, recall 68,32%, cảnh báo sai giảm từ 348 xuống 8).

### 5.3. Kết quả theo họ lỗ hổng

- **Tầng 2:** tăng F1 ở 8/10 họ và giữ nguyên ở 2 họ. Mạnh nhất là Path Traversal (0,159 → 0,648), nơi rule bắn 329 cảnh báo sai do dữ liệu bị ép về hằng hoặc lấy từ dict bằng khóa sạch.
- **Tầng 3:** tăng F1 ở 5 họ (Command Injection, Path Traversal, Open Redirect, Code Injection, XXE), giữ nguyên ở 2 họ, nhưng làm giảm F1 ở LDAP, XPath và XSS do suppress nhầm 8 lỗ hổng thật ở ba họ này.

### 5.4. Kết quả trên bộ test của semgrep-rules (ngoài phân phối)

Bộ test chính thức của semgrep-rules có nhãn theo từng dòng (`# ruleid:`, `# ok:`, `# todoruleid:`, `# todook:`). Phạm vi gồm 122 cặp rule/test Python thuộc 9 họ mà tầng AI phục vụ, 896 đơn vị chấm. Tầng 2 dùng model học trên OWASP và không học gì từ bộ này.

**Bảng 4. Kết quả tổng hợp trên bộ test semgrep-rules (9 họ)**

| Hệ thống | TP | FP | FN | TN | Recall | F1 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **T1** | 575 | 0 | 5 | 316 | 99,14% | 99,57% |
| **T1 + T2** | 575 | 0 | 5 | 316 | 99,14% | 99,57% |
| **T1 + T2 + T3** | 571 | 0 | 9 | 316 | 98,45% | 99,22% |

- Rule của semgrep-rules được viết để pass chính bộ test này nên Tầng 1 không có cảnh báo sai; bộ này không đo được việc giảm cảnh báo sai, chỉ đo xem tầng AI có làm mất lỗ hổng thật trên dữ liệu lạ hay không.
- Tầng 2 không mất ca nào, nhưng 569/575 finding bị đánh dấu là dữ liệu lạ nên toàn bộ phải lên Tầng 3.
- Tầng 3 suppress nhầm 4/575 ca (0,7%), đều là subprocess gọi bằng danh sách tham số không có `shell=True`: LLM lập luận “không qua shell nên an toàn”, trong khi Semgrep vẫn coi là lỗ hổng vì kẻ tấn công điều khiển được chương trình hoặc tham số (argument injection).

### 5.5. Chi phí chạy Tầng 3

**Bảng 5. Chi phí gọi NVIDIA NIM**

| Lần chạy | Finding lên T3 | Lượt gọi | Token vào | Token ra | Fail-open | Thời gian |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **OWASP** | 270 | 806 | 883.540 | 1.034.151 | 0 | 52 phút |
| **semgrep-rules** | 575 | 1.728 | 1.888.709 | 1.170.699 | 0 | ~2 giờ |

Hơn một nửa token đầu ra là phần suy luận của nemotron trước khi trả JSON. Trên semgrep-rules, mỗi finding mất trung bình khoảng 63 giây do toàn bộ 575 finding phải lên Tầng 3 và NIM phản hồi chậm.

---

## 6. Những Khó Khăn Kỹ Thuật Và Hạn Chế Đang Đối Mặt

1. **Tầng 2 chỉ được huấn luyện trên OWASP:** trên semgrep-rules, 569/575 finding bị coi là dữ liệu lạ và phải lên Tầng 3. Huấn luyện và đánh giá đều trên một benchmark sinh từ template, nên dù đã dùng kiểm định chéo lồng nhau, kết quả trên mã nguồn thật có thể thấp hơn. Tham số hợp nhất của Tầng 3 cũng được học trên chính OWASP (chỉ chia 2-fold).
2. **Tầng 3 làm giảm F1 ở LDAP, XPath và XSS:** LLM kết luận an toàn sai, làm mất 8 lỗ hổng thật ở ba họ này. Ngoài ra LLM hiểu khác Semgrep về Command Injection khi coi subprocess gọi bằng danh sách tham số là an toàn.
3. **Recall bị giới hạn bởi Tầng 1:** 110 lỗ hổng thật không có finding và 4 loại lỗ hổng chưa có rule; tầng AI không sửa được. Đây là việc của lõi (bổ sung rule, cải thiện taint engine). Riêng XXE, triage của lõi vẫn suppress nhầm cả 8 lỗ hổng thật vì rule bắn trên dòng import.
4. **Giả định khi đo:** số liệu giảm cảnh báo sai giả định tầng AI được suppress finding High/Critical, trong khi mặc định cờ này tắt. Mọi trích dẫn số liệu cần ghi rõ giả định này.
5. **Độ trễ của Tầng 3:** khoảng 63 giây mỗi finding khi NIM tải nặng.
6. **Chưa có khoảng tin cậy:** mỗi cấu hình mới chạy một lần với một seed.
7. **Độ sâu phân tích giữa các ngôn ngữ chưa đồng đều:** tầng AI hiện mới hỗ trợ Python; luồng phân tích của lõi cho Java và JavaScript/TypeScript mới ở mức cú pháp nội tệp.

---

## 7. Kế Hoạch Nghiên Cứu Và Triển Khai Tuần Tiếp Theo

1. **Thử nghiệm tầng Jev-LLM (T2.5) giữa Tầng 2 và Tầng 3:** chạy Qwen3.5-4B hoặc Qwen3-0.6B cục bộ, tái dùng gói ngữ cảnh của Tầng 3, hỏi câu có kiểu `“[1] khai thác được / [2] bị chặn / [3] không đủ thông tin”` và đọc xác suất token kế tiếp theo cách của LLM2Jev; hiệu chỉnh Platt rồi hợp nhất với xác suất Tầng 2. Mục tiêu là xử lý phần lớn finding mà Tầng 2 coi là dữ liệu lạ chỉ với một lượt prefill. Đo trên 270 finding của OWASP (so với F1 58,65%) và 575 finding của semgrep-rules (giữ recall, đếm số lượt NIM tiết kiệm được).
2. **Viết knowledge card riêng cho từng họ LDAP, XPath, XSS và CWE-78 (nêu rõ argument injection):** đo lại để loại bỏ phần F1 mà Tầng 3 đang làm giảm.
3. **Bổ sung dữ liệu có nhãn ngoài OWASP:** kết hợp semgrep-rules, realvuln, pysastbench để huấn luyện lại Tầng 2, và đánh giá trên một tập dự án thật có nhiều cảnh báo sai.
4. **Giảm độ trễ Tầng 3:** dừng sớm khi 2 mẫu đầu đồng thuận, thử model không có phần suy luận, tăng số worker song song.
5. **Chạy lặp với nhiều seed:** báo cáo độ lệch chuẩn và khoảng tin cậy, đồng thời đo với cấu hình mặc định (không suppress High/Critical).
6. **Phối hợp với phần lõi:** bổ sung rule cho `weakrand`, `hash`, `securecookie`, `trustbound` và sửa triage XXE để nâng trần recall.

---

## 8. Kết Luận

- **Về mặt thiết kế:** từ kết quả đo thực tế, nhóm chuyển từ tranh biện đa tác tử sang kiến trúc lọc cảnh báo 3 tầng theo chi phí, trong đó LLM chỉ xử lý 31% finding khó nhất, mọi kết luận phải trích dẫn dòng mã và được hợp nhất với một xác suất đã hiệu chỉnh. Graph đa tác tử cũ vẫn được giữ làm phương án đối chứng.
- **Về mặt thực nghiệm:** trên OWASP BenchmarkPython, F1 tăng từ 25,74% lên 58,65% và cảnh báo sai giảm 93,44%; riêng Tầng 2 giảm 83,12% cảnh báo sai mà không gọi LLM. Trên bộ test semgrep-rules (ngoài phân phối), hai tầng AI chỉ làm F1 giảm 0,35 điểm.
- **Về mặt hạn chế:** recall giảm 5,4 điểm, Tầng 3 còn làm giảm điểm ở LDAP, XPath, XSS, và kết quả phụ thuộc giả định cho phép suppress finding High/Critical. Các hướng xử lý đã được vạch rõ tại mục 7.

Nhóm kính mong tiếp tục nhận được những nhận xét, góp ý và định hướng của Thầy để hoàn thiện nội dung nghiên cứu trong các giai đoạn tiếp theo.

---

## Phụ Lục A. Chi Tiết Tầng 2 (Decision Model)

### A.1. Feature

Feature gồm ba nhóm:
1. **Metadata của finding:** họ lỗ hổng (one-hot), `rule_id` xuất hiện $\ge 5$ lần, mức nghiêm trọng, độ tin cậy của rule, chất lượng evidence, độ dài đường dữ liệu.
2. **Luồng dữ liệu:** `sink_tainted`, `dead_branch`, `collection_lookup`, `taint_killed`, `sanitized`, `guard_return`, `sink_is_import`, `source_seen`, `clean_flow`.
3. **Marker văn bản an toàn/nguy hiểm theo họ:** ví dụ `shell=True`, `safe_load`, `resolve_entities=False`, `pickle.loads`.

Trình thông dịch trừu tượng (`ai/decision/features.py`) chạy tuần tự hàm chứa sink và:
- theo dõi taint qua phép gán, `+=`, f-string, cắt chuỗi;
- gập điều kiện hằng trong `if`, toán tử ba ngôi và `match/case`, bỏ qua nhánh chết;
- theo dõi phần tử list sau `append`/`insert`/`pop`, khóa của dict và `ConfigParser.set`/`get`;
- nhận diện sanitizer theo đúng họ lỗ hổng (`html.escape` chặn XSS nhưng không chặn Path Traversal);
- nhận diện guard kiểm tra input rồi return sớm; guard nằm trong vòng lặp hoặc chỉ so sánh với số nguyên không được tính.

Mọi phân tích đều fail-soft: mã không parse được thì feature luồng dữ liệu bằng 0 và guard ngoài phân phối đẩy finding lên Tầng 3.

### A.2. Huấn luyện và đánh giá

- **Dữ liệu:** 880 finding Semgrep trên OWASP BenchmarkPython (142 đúng, 738 sai). Một finding là đúng khi ca kiểm thử có lỗ hổng thật và đúng họ mà finding báo, theo quy ước của scorer OWASP.
- **Học trọng số:** logistic regression có L2 ($\lambda = 1$), giải bằng Newton/IRLS; feature liên tục được chuẩn hóa.
- **Hiệu chỉnh:** Platt scaling học trên logit out-of-fold (5 fold chia theo ca kiểm thử).
- **Chọn ngưỡng:** $t_{\text{low}}$ là ngưỡng lớn nhất sao cho số lỗ hổng thật bị suppress $\le 2\%$, với trần 0,2; $t_{\text{high}}$ là ngưỡng nhỏ nhất đạt precision 95% với ít nhất 10 finding.
- **Đánh giá:** kiểm định chéo lồng nhau theo ca kiểm thử – trọng số, hiệu chỉnh và ngưỡng chỉ học trên fold trong.

**Bảng A.1. Kết quả kiểm định chéo lồng nhau của Tầng 2 (mức finding)**

| Chỉ số | Giá trị |
| :--- | :--- |
| **AUC** | 0,965 |
| **Brier score / ECE** | 0,048 / 0,042 |
| **Finding bị suppress** | 610 (609 sai, 1 đúng) |
| **Finding chuyển lên Tầng 3** | 270 (141 đúng, 129 sai) |
| **Tỉ lệ cảnh báo sai bị loại** | 82,5% |
| **Tỉ lệ lỗ hổng thật bị mất** | 0,7% |

**Bảng A.2. Lý do Tầng 2 loại cảnh báo sai**

| Lý do | Số FP |
| :--- | :--- |
| Nhánh chết (điều kiện hằng) | 215 |
| Sink không dùng dữ liệu bẩn nào | 159 |
| Lấy từ list/dict bằng khóa sạch | 122 |
| Rule bắn trên dòng import | 52 |
| Taint tới sink nhưng có guard return sớm | 30 |
| Taint tới sink nhưng đã qua sanitizer đúng loại | 10 |
| Chỉ dựa vào độ tin cậy của rule/họ | 10 |
| Kết hợp nhiều lý do | 11 |
| **Tổng** | **609** |

### A.3. Chống dữ liệu ngoài phân phối

**Bảng A.3. Các guard ngoài phân phối của Tầng 2**

| Guard | Phát hiện từ |
| :--- | :--- |
| Họ lỗ hổng có < 10 finding lúc huấn luyện | Bỏ XXE khỏi tập train thì model suppress cả 16 TP XXE, vì rule XXE bắn trên dòng import |
| Không đọc được mã nguồn | Feature luồng dữ liệu bằng 0 sẽ bị hiểu thành “không có taint” |
| Feature liên tục ngoài khoảng [min, max] đã thấy (nới 10%) | semgrep-rules: confidence 0,3 trong khi OWASP chỉ có 0,88–0,92 |
| Feature luôn hằng lúc huấn luyện nhận giá trị khác | semgrep-rules: nguồn taint là tham số hàm / `event[...]` thay vì `request.*`, nên `source_seen = 0` |

---

## Phụ Lục B. Chi Tiết Tầng 3 (Verifier LLM)

### B.1. Gói ngữ cảnh

Đơn vị nhỏ nhất là một câu lệnh. Khi ngân sách token không đủ, nội dung được giữ theo thứ tự ưu tiên:
- **P0:** khai báo hàm, câu lệnh sink, header các khối bao quanh sink.
- **P1:** backward slice – câu lệnh ghi vào biến mà sink đọc (bắc cầu tới điểm bất động), header khối bao quanh và guard return sớm trên các biến đó.
- **P2:** các câu lệnh còn lại của hàm, gần sink trước.
- **P3:** thân các hàm cùng tệp được gọi trên dữ liệu trong slice.

Phần bị bỏ được thay bằng `# … [lược La–Lb]`, khối rỗng điền `pass`, `try` luôn giữ `except`/`finally`, thụt lề chép đúng dòng gốc; kết quả luôn qua `ast.parse`. Nếu riêng P0 đã vượt ngân sách hoặc mã không parse được, gói lùi về cửa sổ dòng quanh sink. Gói lớn nhất khi chạy thật là 549 token (trần 6.000).

### B.2. Xử lý giới hạn token và lỗi

**Bảng B.1. Xử lý lỗi của Verifier**

| Lỗi | Cách xử lý |
| :--- | :--- |
| Prompt vượt context | Ước lượng token bảo thủ trước khi gửi; vượt thì thu nhỏ ngân sách 40% và đóng gói lại, tối đa 2 lần |
| Provider báo vượt context | Không chuyển sang model dự phòng; thu nhỏ gói và gọi lại |
| Output bị cắt | Nhân đôi trần output (tối đa 16.384) rồi gọi lại |
| JSON hỏng | Lùi từ json_schema về json_object, rồi bóc JSON khỏi văn bản |
| Mọi mẫu đều hỏng | Fail-open: giữ cảnh báo |

### B.3. So sánh với graph đa tác tử cũ

**Bảng B.2. So sánh Tầng 3 cũ và mới**

| Tiêu chí | Graph đa tác tử cũ | Verifier mới |
| :--- | :--- | :--- |
| **Lượt gọi LLM / finding** | ~8,85 | ~3 |
| **Token / finding** | ~43 nghìn | ~7,2 nghìn |
| **Cắt ngữ cảnh** | Theo ký tự, có thể cắt giữa câu lệnh | Theo câu lệnh, luôn parse được |
| **Vượt context** | Không kiểm soát | Đo trước khi gửi, tự thu nhỏ |
| **Output bị cắt** | 5,8% số lượt | 5/806 lượt (OWASP), đều tự gọi lại |
| **Quyết định cuối** | Judge LLM, phần lớn về “cần người xem” | Hợp nhất có tham số, ngưỡng tối ưu F1 |

---

## Phụ Lục C. Kết Quả Chi Tiết Theo Họ Lỗ Hổng

**Bảng C.1. TP, FP và F1 theo họ lỗ hổng trên OWASP (T1+T2+T3 dùng fusion học 2-fold)**

| Họ lỗ hổng | TP (T1 → T3) | FP (T1 → T3) | F1 T1 | F1 T1+T2 | F1 T1+T2+T3 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| SQL Injection (CWE-89) | 5 → 5 | 0 → 0 | 1,000 | 1,000 | 1,000 |
| Command Injection (CWE-78) | 13 → 13 | 7 → 2 | 0,788 | 0,867 | 0,929 |
| Insecure Deserialization (CWE-502) | 18 → 18 | 12 → 3 | 0,750 | 0,923 | 0,923 |
| Path Traversal (CWE-22) | 34 → 33 | 329 → 3 | 0,159 | 0,648 | 0,654 |
| Open Redirect (CWE-601) | 7 → 7 | 4 → 1 | 0,583 | 0,636 | 0,667 |
| Code Injection (CWE-94/95) | 20 → 18 | 33 → 2 | 0,548 | 0,727 | 0,900 |
| LDAP Injection (CWE-90) | 4 → 3 | 2 → 0 | 0,364 | 0,364 | 0,316 |
| XPath Injection (CWE-643) | 13 → 8 | 38 → 4 | 0,255 | 0,321 | 0,254 |
| Cross-Site Scripting (CWE-79) | 8 → 5 | 138 → 17 | 0,090 | 0,194 | 0,189 |
| XXE (CWE-611) | 8 → 7 | 77 → 10 | 0,172 | 0,390 | 0,560 |
| **Tổng (10 họ)** | **130 → 117** | **640 → 42** | **0,257** | **0,541** | **0,587** |

---

## Phụ Lục D. Bản Đồ Mã Nguồn Tầng AI

**Bảng D.1. Ánh xạ các thành phần kiến trúc vào tệp mã nguồn**

| Thành phần | Tệp mã nguồn trong repo |
| :--- | :--- |
| **Façade tầng AI (Tầng 2 → Tầng 3)** | `aegis_sast/ai/service.py` |
| **Chuẩn hóa finding của lõi** | `ai/core_adapter.py` |
| **Tầng 2: feature, trình thông dịch trừu tượng** | `ai/decision/features.py` |
| **Tầng 2: model, router, guard ngoài phân phối** | `ai/decision/model.py` |
| **Tầng 2: huấn luyện, nested CV, chọn ngưỡng** | `ai/decision/train.py` |
| **Tầng 3: gói ngữ cảnh cắt theo AST** | `ai/verifier/context_pack.py` |
| **Tầng 3: prompt checklist** | `ai/verifier/prompt.py` |
| **Tầng 3: schema, kiểm chứng trích dẫn** | `ai/verifier/schema.py` |
| **Tầng 3: engine k mẫu, xử lý lỗi** | `ai/verifier/engine.py` |
| **Tầng 3: hợp nhất, học tham số** | `ai/verifier/fusion.py` |
| **Tầng 3 cũ (graph đa tác tử)** | `ai/graph/`, `ai/nodes/`, `ai/prompts/` |
| **Client NVIDIA NIM** | `ai/llm/nvidia_client.py` |

---

## Tài Liệu Tham Khảo

1. **OWASP Benchmark for Python v0.1:** https://owasp.org/www-project-benchmark
2. **Semgrep rules (bộ test chính thức):** https://github.com/semgrep/semgrep-rules
3. **LLM2Jev: LLMs Are Already Jev-Style Decision Models – When and How to Fine-Tune Them:** arXiv:2610.02076, 2026. https://arxiv.org/abs/2610.02076v1
4. **LLM2Jev (Kho mã nguồn):** https://github.com/Yinsongxu/LLM2Jev
