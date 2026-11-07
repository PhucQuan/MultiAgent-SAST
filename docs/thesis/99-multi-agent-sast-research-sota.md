# Multi-Agent Static Application Security Testing (SAST): Nghiên Cứu Khoa Học & Kiến Trúc Hợp Nhất Aegis Core v2

## 1. Tổng Quan Nghiên Cứu Khoa Học & State-of-the-Art (SOTA)

Gần đây (2024-2026), các hội nghị bảo mật và công nghệ phần mềm hàng đầu thế giới (ACM CCS, IEEE S&P, USENIX Security, ICSE, ASE) đã ghi nhận sự chuyển dịch mang tính bước ngoặt: **Từ Single-Prompt LLM SAST sang Multi-Agent Collaborative & Adversarial Reasoning**.

### 1.1. Giới hạn cố hữu của LLM truyền thống trong SAST
1. **Ảo giác cú pháp (Hallucination) và Tỷ lệ Dương tính Giả (False Positive) cực cao**: Khi được yêu cầu phân tích một đoạn mã nguồn, các LLM đơn lẻ thường chỉ dựa vào độ tương đồng văn bản (pattern resemblance) mà bỏ qua các hàm lọc dữ liệu (sanitizer), kiểm tra kiểu (type guards) hoặc ngữ cảnh đa tệp (cross-file call graph).
2. **Context Window Saturation**: Dự án thực tế có hàng nghìn tệp. Một agent duy nhất không thể vừa nắm toàn bộ AST, vừa theo dõi luồng dữ liệu (taint propagation) vừa đánh giá tính khả thi của exploit.

### 1.2. Các hướng đột phá khoa học (SOTA Directions)
1. **Adversarial Multi-Agent Debate (Tranh luận đối kháng Auditor vs. Skeptic)**:
   - *Auditor (Attacker Persona)*: Đóng vai kẻ tấn công, cố gắng dựng kịch bản khai thác (Exploit Hypothesis), chứng minh dữ liệu độc hại đi từ Source tới Sink mà không bị cản trở.
   - *Skeptic (Defender Persona)*: Đóng vai kỹ sư phòng thủ, tìm kiếm bằng chứng vô hiệu hóa (ORM parameterization, regex validation, sanitization guards, authorization checks).
   - *Judge / Arbiter*: Trọng tài dựa trên bằng chứng cụ thể trong mã nguồn (Evidence Ledger) để ra phán quyết: `confirmed`, `suppressed` (loại bỏ FP), hoặc `needs-review`.
2. **Multi-Engine Consensus Merging (Hợp nhất đồng thuận đa công cụ)**:
   - Kết hợp các công cụ tất định (Deterministic AST, Tree-sitter, Semgrep) với mô hình đa tác tử (AgentGG với 266 specialist agents).
   - Sự đồng thuận giữa hai hoặc nhiều công cụ độc lập là tín hiệu toán học làm giảm xác suất dương tính giả theo cấp số nhân ($P_{FP} \approx P_1 \times P_2$).
3. **Entropy-Guided Discovery Layer (Phát hiện dựa trên độ hỗn loạn Shannon)**:
   - Các công cụ luật tĩnh có điểm mù lớn đối với logic nghiệp vụ tùy biến và cấu trúc mã phức tạp. Tác tử Entropy tính toán độ phức tạp cú pháp/ngữ nghĩa của các hàm chưa bị luật nào gắn cờ để định hướng kiểm toán có trọng tâm.
4. **Dynamic PoC Verification (Kiểm thử động khép vòng)**:
   - Tích hợp tác tử kiểm thử xâm nhập (Shannon) để bắn payload khai thác vào ứng dụng/API đang chạy, biến nghi vấn tĩnh thành PoC được xác minh 100%.

---

## 2. Kiến Trúc Hợp Nhất Aegis-SAST Core v2

Hệ thống hợp nhất toàn diện 4 trụ cột công nghệ thành một Control Plane duy nhất:

```
+-----------------------------------------------------------------------------------+
|                           AEGIS-SAST CONTROL PLANE                                |
|             FastAPI Backend (:8000)  <--->  Linear/Grafana Dashboard (:3000)     |
+-----------------------------------------------------------------------------------+
                                         |
     +-----------------------------------+-----------------------------------+
     |                                   |                                   |
[LAYER 1: DETECTION CORE]     [LAYER 2: CONSENSUS MERGE]          [LAYER 3: DYNAMIC LANE]
- Aegis AST + Taint (Python)   - Normalize into Unified Schema     - Shannon (@keygraph/shannon)
- AgentGG (266 specialist)     - Tolerance Line Matching (|Δ|<=2)  - Fuzzing & Live Exploit PoC
- Semgrep OSS (rules)          - Consensus Confidence Curve        - 100% Confirmed Verifications
     |                                   |                                   |
     +-----------------------------------+-----------------------------------+
                                         |
                                         v
                         [LAYER 4: MULTI-AGENT AI TRIAGE]
                         - Auditor Node (Tạo exploit hypothesis)
                         - Skeptic Node (Tìm rào cản sanitization)
                         - Judge Node (Evidence Ledger Arbitration)
                                         |
                                         v
                         [LAYER 5: EXPORT & REMEDIATION]
                         - SARIF v2.1.0 Standard Exporter
                         - Structured Markdown Security Report
                         - Unified Diff Remediation Patches
                         - Reviewer Memory & Disposition Store
```

---

## 3. Đánh Giá Khóa Luận Theo 4 Trục Chuẩn Mực

### 3.1. Hiện Trạng Triển Khai (Current Implementation)
- **Unified Engine Runner (`backend/orchestrator/engines.py`)**:
  - Hỗ trợ đầy đủ 4 engine: `aegis`, `agentgg`, `shannon`, `semgrep`.
  - Tích hợp AgentGG với 266 persona agent chuyên biệt, cấu hình vLLM cục bộ (Qwen 27B) với `AGENTGG_DISABLE_THINKING=1` đạt tốc độ 45.8s/file (nhanh gấp 4 lần chế độ thinking mặc định).
  - Khắc phục giới hạn 4 family cũ: bộ phân loại `merge.py` tự động nhận diện tất cả các họ lỗ hổng tiêu chuẩn CWE và cho phép dynamic family preservation (không bỏ sót bất kỳ agent nào).
- **Asynchronous RESTful API (`backend/api.py`)**:
  - Hỗ trợ đầy đủ bộ hợp đồng API `/api/v1/scan`, polling trạng thái `/api/v1/scan/{id}/status`, kết quả `/api/v1/scan/{id}/results`.
  - Xuất báo cáo đa định dạng: SARIF 2.1.0, Markdown, Unified Diff Patch.
  - Lưu trữ bộ nhớ reviewer (`/api/v1/findings/{fingerprint}/disposition`).
- **Dashboard Chuẩn Doanh Nghiệp (`apps/findings-dashboard`)**:
  - Thiết kế tối giản, sạch sẽ ("ít nút và gọn"), tuân thủ nghiêm ngặt 11 nguyên tắc Enterprise Cybersecurity UI Design.
  - Hỗ trợ trọn vẹn cả **Dark Mode** và **Light Mode** với độ tương phản WCAG AA cao, border tinh tế, loại bỏ hoàn toàn "AI slop" và dữ liệu giả lập.

### 3.2. Khoảng Trống Kỹ Thuật (Engineering Gaps)
1. **Rate Limit 60 RPM của Gateway vLLM**:
   - Khi chạy toàn bộ 1,230 tệp mã nguồn benchmark, cần điều phối theo batch tuần tự (`--concurrency 3`) để tránh bị gateway từ chối dịch vụ.
2. **Môi trường Shannon Dynamic**:
   - Shannon CLI yêu cầu môi trường Linux/Docker (WSL2 trên Windows). Engine runner đã được xây dựng sẵn sàng nhận diện endpoint HTTP để kích hoạt khi có target động.
3. **Cross-file Taint Phân Tán Cho Đa Ngôn Ngữ**:
   - Lane Python hiện sở hữu đồ thị taint liên tệp hoàn chỉnh nhất; Java và JavaScript đang dựa trên plugin AST đơn tệp kết hợp Semgrep và AgentGG.

### 3.3. Đóng Góp Học Thuật (Research Contribution)
1. **Mô hình Tranh biện Đối kháng có Ràng buộc Bằng chứng (Constrained Adversarial Debate)**:
   - Chứng minh thực nghiệm rằng việc đưa ra rào cản phủ quyết (Skeptic Node) kết hợp chính sách triệt tiêu tất định (Policy Gate) giúp nâng độ chính xác F1 từ **0.2697** (T1 Core đơn thuần) lên **0.6445** (T1 + AI Triage) trên tập dữ liệu OWASP Benchmark.
2. **Đường cong Tin cậy Đồng thuận (Consensus Confidence Formulation)**:
   - Đề xuất công thức tin cậy đồng thuận đơn điệu dựa trên sự gặp gỡ của các tác tử độc lập không chia sẻ bộ nhớ:
     $$Confidence(N_{agree}) = \begin{cases} 0.85 & \text{khi } N \ge 3 \\ 0.70 & \text{khi } N = 2 \\ 0.50 & \text{khi } N = 1 \end{cases}$$
3. **Thực Nghiệm AgentGG Trên Tập Chuẩn**:
   - Đánh giá năng lực suy luận của tác tử LLM chuyên biệt so với luật tĩnh:
     - **Command Injection**: Đạt **Precision 1.0000 (100%)**, TP=4, FP=0 trên chunk0.
     - **Insecure Deserialization**: Đạt **Precision 0.8333 (83.3%)**, TP=5, FP=1.
     - **Tổng thể 3 họ mục tiêu**: **Precision 0.6538 (65.4%)**, F1 cải thiện vượt trội.

### 3.4. Giá Trị Trình Diễn & Thực Tiễn (Demo Value)
- **Kịch bản Demo ấn tượng cho Hội đồng**:
  1. *Khởi chạy một quét tích hợp*: Chọn thư mục dự án, kích hoạt đồng thời Aegis AST + AgentGG.
  2. *Quan sát trực tiếp trạng thái tiến trình*: Dashboard hiển thị tiến trình quét thực thời (real-time progress events) không bị đơ trình duyệt.
  3. *Trực quan hóa Đồng thuận*: Xem finding được cả Aegis và AgentGG cùng phát hiện với nhãn `Agreed (2 engines)`, độ tin cậy tự động tăng lên 70%.
  4. *Trải nghiệm Triage Đối kháng*: Xem nhật ký phản biện giữa Auditor và Skeptic, lý do finding bị loại bỏ vì có hàm sanitizer.
  5. *Xuất bản Báo cáo Chuyên nghiệp*: Một nút tải ngay tệp SARIF chuẩn nạp thẳng vào GitHub Security Alerts, hoặc bản Markdown tóm tắt gửi ban giám đốc.
