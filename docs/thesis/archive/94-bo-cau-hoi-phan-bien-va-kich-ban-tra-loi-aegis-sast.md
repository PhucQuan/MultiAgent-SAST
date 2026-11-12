# Bộ Câu Hỏi Phản Biện & Kịch Bản Trả Lời Bảo Vệ Đề Tài Aegis-SAST (Cập Nhật Tháng 10/2026)

**Tên đề tài:** Nghiên cứu kiến trúc Multi-Agent Hybrid kết hợp AST truyền thống và Mô hình ngôn ngữ lớn (LLM) nhằm tối ưu hóa độ chính xác trong kiểm thử bảo mật mã nguồn  
**Hệ thống thực nghiệm:** Aegis-SAST  
**Nhóm sinh viên thực hiện:** Trần Hoàng Phúc Quân, Phạm Thị Vân Ánh, Nguyễn Lê Đức Tuệ  
**Văn bản căn cứ:** Báo cáo tiến độ Tháng 10 (`92-bao-cao-tien-do-t10-gui-thay-2026-10-16.md`)

---

## Lời Nói Đầu & Chiến Lược Ứng Đáp Khi Bảo Vệ

Khi báo cáo với Thầy hướng dẫn hoặc bảo vệ trước Hội đồng phản biện, các câu hỏi thường xoay quanh 4 trục chính:
1. **Kiến trúc & Tính chính danh của AI:** Tại sao đổi từ LangGraph sang 3 tầng? AI nằm ở đâu?
2. **Tính trung thực của Thực nghiệm:** Tại sao Recall giảm? Có bị Overfitting benchmark không?
3. **Độ tin cậy & Ảo giác của LLM:** Làm sao tin được LLM khi kiểm toán an toàn mã nguồn?
4. **Đóng góp mới & Khả năng ứng dụng:** Khác gì Semgrep/CodeQL thương mại? Có chạy được trong CI/CD không?

> **Nguyên tắc vàng khi trả lời:**  
> Không tự tô hồng hệ thống; thẳng thắn thừa nhận đánh đổi kỹ thuật; dùng số liệu định lượng làm bằng chứng; luôn bám vào triết lý **“Fail-open”** (an toàn là trên hết).

---

## Nhóm 1: Câu Hỏi Về Kiến Trúc & Thiết Kế Hệ Thống (Architecture & Design)

### Câu 1: Đề tài đăng ký là "Multi-Agent Hybrid", nhưng tại sao nhóm lại từ bỏ cụm tranh biện LangGraph (Auditor - Skeptic - Judge) để chuyển sang pipeline 3 tầng? Phải chăng đề tài không còn là Multi-Agent?

- **Ý đồ người hỏi:** Kiểm tra tính nhất quán giữa tên đề tài trong đề cương và sản phẩm thực tế; nghi ngờ nhóm làm không được multi-agent nên phải rút lui.
- **Kịch bản trả lời:**
  1. *Thừa nhận thực tế đo đạc:* "Dạ thưa Thầy/Hội đồng, nhóm không hề né tránh mà đã hiện thực hoàn chỉnh đồ thị LangGraph 5 node (`Hypothesis` → `Auditor` có tool-use → `Skeptic` → `Validator` → `Judge`) và đo đạc trực tiếp trên OWASP Benchmark ngày 06/09/2026. Kết quả thực nghiệm chỉ ra 3 nhược điểm chết người của mô hình tranh luận tự do:
     - **Bùng nổ token:** Tốn trung bình 8,85 lượt gọi và ~43.000 token cho mỗi finding do context tích lũy qua các vòng tranh biện.
     - **Mất ngữ nghĩa:** 5,8% số lượt gọi bị cắt ngang JSON hoặc rơi giữa câu lệnh `if`.
     - **Không tăng F1:** Tác tử Judge có xu hướng hòa hoãn, đẩy hầu hết ca khó về 'needs human review', không giải quyết được bài toán giảm cảnh báo sai.
  2. *Định nghĩa lại Agent theo hướng thực tế (Cost-Tiered Ensemble):* Nhóm nhận ra bản chất của Multi-Agent trong công nghiệp không phải là 'chat qua lại giữa các LLM', mà là **liên minh các tác tử chuyên biệt phân tầng theo chi phí**:
     - Tác tử Tầng 1 (Rule-based Detector): Trinh sát bề mặt cú pháp và xác lập trần Recall.
     - Tác tử Tầng 2 (Decision Model): Chốt chặn các cảnh báo sai chắc chắn dựa trên toán luồng dữ liệu (chạy CPU vài ms).
     - Tác tử Tầng 3 (LLM Verifier): Đóng vai trò phản biện có đối chứng bằng Checklist Prompt và kiểm chứng trích dẫn số dòng.
  3. *Kết quả:* Nhờ chuyển đổi này, hệ thống giảm **6 lần lượng token** (từ 43k xuống 7,2k), triệt tiêu lỗi cắt context và đưa F1 tăng từ 25,74% lên 58,65%. Đồ thị LangGraph cũ vẫn được giữ nguyên trong codebase (`AEGIS_TIER3_ENGINE=graph`) làm mẫu đối chứng học thuật."

---

### Câu 2: Tầng 2 dùng hồi quy Logistic trên 38 feature tĩnh. Đây là Machine Learning cổ điển, tại sao gọi là "Mô hình quyết định có kiểu (Typed Decision Model / Jev)"?

- **Ý đồ người hỏi:** Bắt bẻ thuật ngữ học thuật; làm rõ sự liên quan giữa Tầng 2 và bài báo Jev / LLM2Jev (arXiv 2610.02076).
- **Kịch bản trả lời:**
  - "Dạ thưa Thầy, nhóm xin phân biệt rạch ròi hai khái niệm:
    1. **Nguyên lý Jev (Typed Decision Model):** Là mô hình ra quyết định trên một không gian nhãn có kiểu cố định (`True Positive`, `False Positive`, `Abstain/Escalate`) kèm phân phối xác suất đã được hiệu chỉnh (Calibrated Probability), thay vì sinh văn bản tự do không định lượng.
    2. **Hiện thực của Tầng 2:** Nhóm lấy cảm hứng từ nguyên lý của Jev nhưng chủ động hiện thực bằng bộ phân loại nhẹ (Logistic + Platt Scaling) trên 38 feature trích xuất từ trình thông dịch trừu tượng (Abstract Interpreter trên AST). Lý do nhóm chọn giải pháp này cho Tầng 2 là vì tốc độ: mô hình chạy trong vài mili-giây trên CPU, hoàn toàn giải thích được qua trọng số đặc trưng (ví dụ: `sink_tainted` có trọng số +4,68; `guard_return` có trọng số -2,80) và phù hợp tích hợp vào luồng CI/CD.
    3. **Hướng tích hợp LLM2Jev:** Đối với các finding ngoài phân phối (OOD), nhóm đang thử nghiệm Tầng 2.5 áp dụng đúng kỹ thuật LLM2Jev (đọc xác suất token kế tiếp trên Qwen-4B) để xử lý phần finding lạ chỉ bằng một lượt prefill, như đã nêu trong kế hoạch nghiên cứu."

---

### Câu 3: Tại sao không dùng trực tiếp LLM quét từ đầu đến cuối (End-to-End LLM) mà phải giữ lại bộ quy tắc Semgrep OSS ở Tầng 1?

- **Ý đồ người hỏi:** Đánh giá nhận thức của nhóm về ưu/nhược điểm giữa Static Analysis truyền thống và GenAI.
- **Kịch bản trả lời:**
  - "Dạ thưa Thầy, việc dùng LLM quét trực tiếp từ đầu gặp phải 3 rào cản kỹ thuật không thể vượt qua trong môi trường thực tế:
    1. **Chi phí và Giới hạn Context:** Một repository doanh nghiệp có hàng triệu dòng code. Nếu nạp toàn bộ vào LLM, chi phí token sẽ cực lớn và mô hình sẽ gặp hiện tượng 'Lost in the middle' (bỏ sót thông tin quan trọng ở giữa văn bản dài).
    2. **Thiếu tính tất định (Non-deterministic):** Cùng một đoạn mã, hai lần quét bằng LLM có thể cho ra hai kết quả khác nhau. Trong kiểm thử bảo mật, tính lặp lại và kiểm chứng được là tiêu chí tiên quyết.
    3. **Tốc độ:** Tầng 1 (Semgrep OSS) quét toàn bộ 1.230 tệp mã nguồn chỉ mất vài chục giây. Nhóm sử dụng Tầng 1 làm **bộ lọc chặn trần Recall** (Recall Ceiling), bảo đảm không bỏ sót các vị trí nhạy cảm. LLM chỉ được kích hoạt tại Tầng 3 cho **31% ca khó nhất**, giúp tối ưu hóa chi phí và phát huy tối đa thế mạnh suy luận ngữ cảnh của LLM."

---

## Nhóm 2: Câu Hỏi Về Tính Đúng Đắn Của Thực Nghiệm & Đo Lường (Benchmark Validity)

### Câu 4: Nhìn vào bảng kết quả, tỷ lệ cảnh báo sai giảm 93,44% nhưng Recall lại bị giảm từ 54,17% xuống 48,75% (mất 13 lỗ hổng thật). Trong an toàn thông tin, bỏ sót lỗ hổng (False Negative) nguy hiểm hơn báo thừa (False Positive). Đánh đổi này có hợp lý không?

- **Ý đồ người hỏi:** Bắt bẻ về tính an toàn của công cụ; kiểm tra nguyên tắc bảo mật cơ bản (Fail-safe / Fail-open).
- **Kịch bản trả lời:**
  - "Dạ thưa Thầy, đây là câu hỏi rất chính xác và nhóm xin giải trình minh bạch theo 3 khía cạnh:
    1. **Bản chất của 13 ca bị mất:**
       - Tầng 2 (mô hình tĩnh) chỉ làm mất duy nhất **1 ca** trong tổng số 610 ca nó suppress (tỉ lệ lỗi cực nhỏ: 0,7%).
       - **12 ca còn lại bị mất tại Tầng 3 (LLM Verifier):** Cụ thể tập trung ở 3 họ: LDAP (1 ca), XPath (5 ca) và XSS (3 ca). Nguyên nhân do LLM hiểu lầm cơ chế sanitize chuỗi là an toàn.
    2. **Đánh đổi về mặt kỹ thuật (Alert Fatigue):** Ở Tầng 1 thô, công cụ báo 640 cảnh báo sai để đổi lấy 130 lỗ hổng (Precision chỉ đạt 16,88% - tức là cứ 6 cảnh báo thì 5 cảnh báo là rác). Kỹ sư bảo mật sẽ tắt công cụ vì mỏi mệt cảnh báo. Khi qua T1+T2+T3, ta chỉ còn 42 cảnh báo sai nhưng giữ được 117 lỗ hổng (Precision vọt lên 73,58%, F1 tăng từ 25,74% lên 58,65%).
    3. **Biện pháp khắc phục trong Sprint tới:**
       - Nhóm đã xác định được nguyên nhân mất 12 ca ở Tầng 3 là do thiếu kiến thức chuyên sâu về Injection. Nhóm đang bổ sung **Knowledge Cards** (đặc tả bắt buộc trích dẫn cơ chế escape của LDAP/XPath/subprocess argument injection) để kéo Recall trở lại mức trên 52%.
       - Luôn áp dụng triết lý **Fail-open:** Khi có nghi ngờ hoặc model bị lỗi, hệ thống luôn giữ lại cảnh báo cho con người xem xét."

---

### Câu 5: Tầng 2 huấn luyện trên 880 finding của OWASP Benchmark rồi lại đánh giá trên chính OWASP Benchmark. Liệu kết quả AUC 0,965 có phải là Overfitting (học vẹt mẫu bài thi)?

- **Ý đồ người hỏi:** Nghi ngờ tính khách quan của phương pháp học máy (Data Leakage / Overfitting).
- **Kịch bản trả lời:**
  - "Dạ thưa Thầy, nhóm hoàn toàn ý thức được nguy cơ Overfitting nên đã áp dụng quy trình kiểm định cực kỳ nghiêm ngặt:
    1. **Kiểm định chéo lồng nhau theo Ca kiểm thử (Grouped Nested Cross-Validation):** Dữ liệu không được chia ngẫu nhiên theo finding mà **chia theo test case**. Mọi bước chuẩn hóa feature, học trọng số hồi quy, hiệu chỉnh Platt và chọn ngưỡng $t_{\text{low}}$ đều chỉ được thực hiện trên tập train nội bộ (inner fold) và kiểm tra trên fold ngoài độc lập.
    2. **Feature mang tính trừu tượng ngữ nghĩa:** 38 feature không hề bắt cứng tên biến (`param`, `bar`) hay tên tệp (`BenchmarkTest00001`), mà bắt các thuộc tính luồng dữ liệu bản chất: `sink_tainted`, `dead_branch`, `guard_return`, `sanitizer_for_family`.
    3. **Thực nghiệm ngoài phân phối (Out-of-Distribution - OOD):** Để chứng minh mô hình không học vẹt, nhóm đã lấy mô hình học từ OWASP đem quét **122 cặp test của semgrep-rules chính thức** (896 đơn vị chấm). Khi gặp cú pháp lạ (như input từ event lambda thay vì request), Tầng 2 kích hoạt 4 chốt chặn OOD và đẩy **569/575 ca** lên Tầng 3 một cách an toàn, **không làm mất bất kỳ một lỗ hổng thật nào** của bộ test lạ này."

---

### Câu 6: Trong báo cáo có ghi: "Kết quả đo đạt được dưới giả định bật cờ `AEGIS_DECISION_SUPPRESS_PROTECTED=true`". Nếu tắt cờ này trong môi trường production, chuyện gì sẽ xảy ra?

- **Ý đồ người hỏi:** Kiểm tra tính trung thực của báo cáo và hiểu biết về chính sách bảo vệ trong thực tế.
- **Kịch bản trả lời:**
  - "Dạ thưa Thầy, nhóm đã chủ động nêu rõ giả định này tại Mục 5.1 và Mục 6 của báo cáo để bảo đảm tính trung thực khoa học:
    1. **Cờ `AEGIS_DECISION_SUPPRESS_PROTECTED` là gì:** Đây là chốt chặn an toàn cấp doanh nghiệp. Mặc định cờ này tắt (`false`), nghĩa là hệ thống **tuyệt đối không bao giờ tự động ẩn (suppress) các cảnh báo mức High và Critical**, dù điểm xác suất của AI có thấp đến đâu, nhằm triệt tiêu nguy cơ bỏ sót lỗ hổng thảm họa.
    2. **Tại sao khi đo trên OWASP phải bật cờ:** Trên bộ benchmark của OWASP, hầu hết mọi rule Semgrep đều gán nhãn severity là HIGH. Nếu tắt cờ theo mặc định, Tầng 2 và Tầng 3 sẽ buộc phải giữ lại toàn bộ 640 cảnh báo sai, khiến hiệu quả lọc của tầng AI không thể đo lường được trên benchmark.
    3. **Trong thực tế triển khai:** Cờ này cho phép tổ chức cấu hình linh hoạt: Trong pipeline quét tự động hàng đêm (Nightly Scan), nhóm bảo mật có thể bật cờ để tập trung vào cảnh báo có độ tin cậy cao; còn trước khi release bản sản phẩm chính thức, cờ được tắt để con người rà soát toàn bộ các mục High/Critical."

---

## Nhóm 3: Câu Hỏi Về Độ Tin Cậy Của LLM & Hiện Tượng Ảo Giác (LLM Hallucination)

### Câu 7: Làm sao các bạn kiểm soát được hiện tượng ảo giác (Hallucination) của LLM ở Tầng 3 khi mô hình tự bịa ra lý do an toàn?

- **Ý đồ người hỏi:** Thách thức cốt lõi của GenAI trong Security: AI bịa đặt phân tích hoặc trích dẫn sai sự thật.
- **Kịch bản trả lời:**
  - "Dạ thưa Thầy, nhóm kiểm soát ảo giác bằng **cơ chế 4 lớp chốt chặn chặt chẽ (Evidence-Grounded Verification)**:
    1. **Gói ngữ cảnh cắt theo cú pháp (AST Semantic Slicing):** Gói code gửi cho LLM được trích xuất bằng thuật toán backward slice trên AST, đơn vị nhỏ nhất là một câu lệnh hoàn chỉnh. Mã gửi đi luôn là Python hợp lệ (`ast.parse` thành công), triệt tiêu việc model đoán mò do code bị cắt cụt giữa dòng.
    2. **Checklist Prompt bắt buộc trích dẫn:** Prompt không hỏi chung chung 'code này an toàn không?', mà hỏi 4 câu hỏi khách quan (Q1: Taint tới sink? Q2: Có sanitizer? Q3: Có guard chặn? Q4: Dữ liệu hằng/nhánh chết?). Mỗi câu trả lời **bắt buộc phải kèm số dòng trích dẫn cụ thể**.
    3. **Kiểm chứng trích dẫn tự động (Citation Verifier):** Hệ thống có bộ lọc tự động: nếu LLM trích dẫn một số dòng không có thực trong gói ngữ cảnh, phiếu bầu đó lập tức bị coi là bịa đặt và bị hủy bỏ.
    4. **Suy luận phán quyết từ Checklist (Checklist-derived Verdict):** Thực nghiệm cho thấy LLM hay tự mâu thuẫn (nhận xét có taint nhưng kết luận cuối lại bảo safe). Nhóm tính phán quyết dựa trên câu trả lời checklist thực tế thay vì tin nhãn cuối của model (cách này giúp độ chính xác của phiếu tăng từ 59,7% lên 75,4%)."

---

### Câu 8: Tại sao lại chọn mô hình `nemotron-3-super-120b` của NVIDIA? Nếu API của NVIDIA bị lỗi mạng hoặc quá tải thì hệ thống có bị tê liệt không?

- **Ý đồ người hỏi:** Đánh giá tính sẵn sàng của hạ tầng (High Availability & Fault Tolerance).
- **Kịch bản trả lời:**
  - "Dạ thưa Thầy:
    1. **Lý do chọn Nemotron 120B:** Đây là mô hình mã nguồn mở hàng đầu hiện nay về khả năng suy luận logic và tuân thủ schema JSON có cấu trúc thông qua NVIDIA NIM, đồng thời có chi phí hợp lý hơn so với các API đóng như GPT-4o.
    2. **Cơ chế chịu lỗi (Fault-tolerant & Fail-open):** Hệ thống đã cài đặt sẵn danh sách mô hình dự phòng (Fallback): `openai/gpt-oss-20b` và `nemotron-3-ultra-550b`.
    3. **Nguyên tắc Fail-open:** Trong trường hợp toàn bộ mạng internet mất kết nối, token vượt ngưỡng hoặc JSON bị hỏng cả 3 lần gọi lại, hệ thống **không bao giờ làm dừng pipeline quét** mà lập tức áp dụng chính sách *Fail-open*: giữ nguyên cảnh báo và đánh dấu trạng thái `needs-human-review`. Không có bất kỳ cảnh báo nào bị mất do lỗi hạ tầng AI."

---

## Nhóm 4: Đóng Góp Học Thuật & Khả Năng Mở Rộng (Contribution & Future Work)

### Câu 9: Điểm mới và đóng góp khoa học lớn nhất của đề tài này so với các công cụ SAST thương mại như Semgrep Pro hay Snyk là gì?

- **Ý đồ người hỏi:** Định vị học thuật của đề tài trong một khóa luận tốt nghiệp kỹ sư/cử nhân CNTT.
- **Kịch bản trả lời:**
  - "Dạ thưa Thầy, đóng góp của đề tài thể hiện ở 3 khía cạnh chính:
    1. **Về mặt kiến trúc:** Đề tài chứng minh một kiến trúc **phân tầng lọc cảnh báo theo chi phí tối ưu** (Cost-effective Tiered Triage). Trong khi các giải pháp thương mại thường đóng kín hoặc dựa thuần vào Interprocedural Graph nặng nề, Aegis-SAST kết hợp hài hòa giữa Abstract Interpretation nhẹ trên CPU và Targeted LLM Verification trên Cloud, giúp tiết kiệm chi phí gấp nhiều lần so với các hệ thống multi-agent tranh luận tự do.
    2. **Về mặt phương pháp luận:** Xây dựng cơ chế **kiểm chứng suy luận có trích dẫn (Evidence-Grounded Checklist)** và **công thức hợp nhất log-odds có tham số hóa** giữa xác suất phân tích tĩnh và phiếu bầu của LLM.
    3. **Giá trị thực nghiệm có thể tái lập:** Toàn bộ thực nghiệm được đánh giá minh bạch trên 1.230 test case của OWASP Benchmark và bộ test ngoài phân phối của `semgrep-rules`, đi kèm phân tích bóc tách thành phần (Ablation Study) đầy đủ."

---

### Câu 10: Hiện tại hệ thống chỉ mới tập trung chuyên sâu cho Python. Liệu giải pháp này có tính tổng quát cho các ngôn ngữ khác như Java, Go, C# hay JavaScript không?

- **Ý đồ người hỏi:** Thách thức về tính mở rộng (Generalizability / Polyglot capability).
- **Kịch bản trả lời:**
  - "Dạ thưa Thầy, kiến trúc của Aegis-SAST được thiết kế theo mô hình **Plugin-based và Schema chuẩn hóa** ngay từ đầu:
    1. **Lõi Tầng 1:** Đã có sẵn các plugin cho `java_plugin.py`, `javascript_plugin.py`, `php_plugin.py` dựa trên parser Tree-sitter.
    2. **Khả năng tái sử dụng của Tầng 2 & 3:**
       - Bộ 38 feature của Tầng 2 (như `sink_tainted`, `guard_return`, `dead_branch`) là các khái niệm ngữ nghĩa luồng dữ liệu độc lập với ngôn ngữ.
       - Gói ngữ cảnh AST Backward Slice ở Tầng 3 và Checklist Prompt hoàn toàn có thể áp dụng cho Java hay JS nếu ta cắm đúng AST visitor tương ứng.
    3. **Định hướng khóa luận:** Trong khuôn khổ một đề tài tốt nghiệp, nhóm chọn **ưu tiên độ sâu hơn độ rộng**. Nhóm tập trung giải quyết triệt để bài toán trên Python để có bộ số liệu đo đạc chuẩn mực quốc tế trước, sau đó bộ khung này sẽ là tiền đề vững chắc để mở rộng sang Java và JavaScript trong các hướng nghiên cứu tiếp theo."

---

## Bảng Tra Cứu Nhanh Các Con Số Thực Nghiệm Cốt Lõi (Cheat Sheet Khi Bảo Vệ)

Khi Hội đồng hỏi bất kỳ con số nào, hãy trích dẫn chuẩn xác từ bảng sau:

| Chỉ số / Tham số | Con số thực tế | Ý nghĩa chứng minh |
| :--- | :--- | :--- |
| **Số ca kiểm thử OWASP Benchmark** | **1.230 test cases** (677 ca trong rulepack) | Đo đạc diện rộng, không đo cục bộ. |
| **F1-Score: Semgrep OSS thô (T1)** | **25,74%** (130 TP, 640 FP) | Cảnh báo sai quá lớn (Precision chỉ 16,88%). |
| **F1-Score: Sau Tầng 2 (T1+T2)** | **54,09%** (129 TP, 108 FP) | Giảm **83,12% FP**, chỉ mất 1 TP, tốn **0 token LLM**. |
| **F1-Score: Sau Tầng 3 (T1+T2+T3)** | **58,65%** (117 TP, 42 FP) | Giảm **93,44% FP**, Precision đạt **73,58%**. |
| **F1 trên 4 họ trọng tâm (CWE-78, 22, 502, 89)** | **77,53%** (Precision 89,61%) | Triệt tiêu cảnh báo sai gần như tuyệt đối (FP từ 348 -> 8). |
| **Tỷ lệ finding Tầng 2 tự xử lý** | **69% (610/880)** | LLM chỉ phải gánh 31% ca khó nhất. |
| **Token tiêu thụ trung bình / finding** | **~7,2k token** (so với ~43k cũ) | Tiết kiệm **gấp 6 lần** chi phí so với LangGraph cũ. |
| **Độ chính xác checklist vs nhãn cuối LLM** | **75,4% vs 59,7%** | Chứng minh giá trị của cơ chế Checklist Prompt. |
| **Thực nghiệm ngoài phân phối (`semgrep-rules`)** | **99,22% F1** (chỉ mất 4/575 ca) | Chứng minh hệ thống không bị overfit benchmark. |
