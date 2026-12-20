# Bảng so sánh: Aegis với việc đưa thẳng mã nguồn cho một agent LLM

Ngày ghi nhận: 17/12/2026. Ghi chú buổi báo cáo ngày 11/12/2026 yêu cầu một bảng so sánh cho câu hỏi: với cùng một mã nguồn, tại sao dùng Aegis thay vì đưa thẳng cho Claude hoặc một agent LLM khác. Tài liệu này trả lời câu hỏi đó bằng số đo, không bằng nhận định.

Mọi con số trong bảng được sinh tự động từ các tệp kết quả đã lưu trong thư mục thực nghiệm. Không có ô nào gõ tay. Chạy lại bộ sinh bảng sẽ ra đúng các số này.

## 1. Thiết kế phép so sánh

**Cùng đầu vào.** Mọi hệ thống nhận đúng cùng một tệp (OWASP) hoặc cùng một kho mã (CVE thật). Nhãn đúng sai được tách khỏi thư mục quét, nên không hệ thống nào nhìn thấy đáp án.

**Các hệ thống được so:**

| Hệ thống | Cách hoạt động | Mô hình |
|---|---|---|
| Semgrep | Quét luật tĩnh, không dùng LLM | — |
| Aegis | SAST và taint tìm ứng viên trước, LLM chỉ đọc evidence pack quanh từng cặp source/sink | Qwen3.8-27B (mô hình mở) |
| Agent ReAct | Cùng mô hình với Aegis, tự đọc mã bằng công cụ, không có SAST hay knowledge graph | Qwen3.8-27B |
| Codex CLI | Agent lập trình thương mại, chỉ được đọc, nhận cả thư mục | gpt-6.2-sol |
| Claude Code | Agent lập trình thương mại, chỉ được đọc (đọc tệp, tìm tệp, tìm chuỗi), không MCP, không skill | Claude Sonnet |

**Các tiêu chí đo:**
- Độ chính xác: precision, recall, F1 trên OWASP; khả năng khoanh vùng (chạm đúng tệp vá, trúng dòng trong khoảng ±30) trên CVE thật.
- Khả năng phân biệt: bản đã vá có còn bị báo hay không (càng thấp càng tốt).
- Tài nguyên: tổng token (tính cả phần cache và system prompt của agent), token cho mỗi ca, token cho mỗi lần chạm đúng tệp, thời gian, chi phí do nhà cung cấp báo.
- Độ ổn định: số ca bị timeout hoặc lỗi.

Đối chứng với agent ReAct cùng mô hình là đối chứng quan trọng nhất về mặt khoa học. Nó giữ nguyên mô hình và chỉ thay kiến trúc, nên mọi khác biệt đến từ thiết kế của Aegis chứ không đến từ việc mô hình nào mạnh hơn.

## 2. Bảng A — OWASP Benchmark, cùng 20 tệp

| Đối chứng | Hệ thống | Mô hình | Số ca | TP | FP | TN | FN | Precision | Recall | F1 | Token / ca |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ReAct cùng mô hình (20/20 ca) | Aegis | Qwen3.8-27B | 20 | 9 | 2 | 8 | 1 | 0.818 | 0.900 | **0.857** | 1,846 |
| | Agent ReAct | Qwen3.8-27B | 20 | 10 | 1 | 9 | 0 | 0.909 | 1.000 | **0.952** | 2,512 |
| Codex CLI (16/20 ca chạy xong) | Aegis | Qwen3.8-27B | 16 | 7 | 2 | 6 | 1 | 0.778 | 0.875 | **0.824** | 1,862 |
| | Codex CLI | gpt-6.2-sol | 16 | 8 | 1 | 7 | 0 | 0.889 | 1.000 | **0.941** | 72,246 |
| Claude Code | | Claude Sonnet | | | | | | | | | _chờ chạy_ |

Codex bị timeout ở 4/20 ca. Để công bằng, phép so với Codex chỉ tính trên 16 ca mà Codex chạy xong, và loại 4 ca đó khỏi cả hai phía.

**Đọc bảng A một cách trung thực:**
- Trên từng tệp đơn lẻ, Aegis **không chính xác hơn** các agent. F1 của Aegis thấp hơn agent ReAct khoảng 0.1 và thấp hơn Codex khoảng 0.12. Chênh lệch nằm ở 1–2 ca, trên một mẫu 16–20 ca.
- Bù lại, Aegis dùng ít token hơn rất nhiều: ít hơn Codex khoảng **39 lần** (1,862 so với 72,246 token mỗi ca) và ít hơn agent ReAct cùng mô hình khoảng 27%, với số lần gọi LLM ít hơn ba lần.
- Aegis không có ca nào timeout. Codex timeout 4/20 ca dù chỉ phải đọc một tệp khoảng 50 dòng.

Kết luận của bảng A: trên bài toán một tệp, Aegis đạt độ chính xác cùng tầm ("same same") với chi phí thấp hơn hàng chục lần.

## 3. Bảng B — 10 kho mã CVE thật, kiểm toán mù cả kho

| Hệ thống | Chạm đúng tệp vá | Trúng dòng ±30 (mọi CWE) | Trúng dòng ±30 (đúng CWE) | Bản đã vá vẫn bị báo (↓) | Finding TB / repo | Tổng token | Token / lần chạm đúng tệp | Thời gian (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Semgrep | 5/10 | 5/10 | 1/10 | 5/10 | 16.7 | 0 | 0 | 439 |
| Aegis autonomous | **8/10** | **7/10** | 3/10 | 6/10 | 25.9 | ≥947,653 (*) | ≥61,293 (*) | 3,534 |
| Agent ReAct cùng mô hình | 2/10 | 1/10 | 0/10 | 0/10 | 0.2 | 616,193 | 156,348 | 644 |
| Claude Code | _chờ chạy_ | | | | | | | |
| Aegis variant (có bản vá để đối chiếu, không dùng LLM) | 7/10 | 7/10 | 7/10 | 5/10 | 30.1 | 0 | 0 | 14 |

(*) Cận dưới. Khi chạy lượt này, một lỗi đo đã làm mất phần token của các lần triage (lỗi đã sửa ngày 17/12/2026). Token thực tế của Aegis có thể cao hơn.

**Đọc bảng B một cách trung thực:**
- Khi phải tự tìm trong cả kho mã, agent ReAct cùng mô hình gần như lạc đường: chỉ chạm đúng tệp vá ở 2/10 kho, dù dùng 616 nghìn token. Aegis chạm đúng tệp ở 8/10 kho với cùng mô hình.
- Tổng token của Aegis **cao hơn** agent ReAct, nên không thể nói Aegis rẻ hơn ở quy mô kho mã. Thước đo công bằng là token cho mỗi lần tìm đúng chỗ: Aegis tốn khoảng 61 nghìn, agent ReAct khoảng 156 nghìn (con số của Aegis là cận dưới).
- Aegis cũng báo nhiều hơn: trung bình 25.9 finding mỗi kho, và 6/10 bản đã vá vẫn bị báo trong vùng ±30 dòng. Nghĩa là Aegis đã chứng minh được khả năng **khoanh vùng**, nhưng chưa chứng minh được khả năng **phân biệt** bản lỗi với bản vá.

## 4. Tại sao cùng một mã nguồn mà Aegis có lợi thế

Hai bảng cho thấy cùng một nguyên nhân từ hai phía.

**Agent LLM thuần phải tự quyết định đọc gì.** Với một tệp nhỏ, việc này dễ, nên agent mạnh làm tốt (bảng A). Với một kho mã hàng trăm tệp, agent phải đoán tệp nào đáng đọc trong giới hạn ngữ cảnh và số bước, và thường đoán sai (bảng B: 2/10). Mỗi lần đọc nhầm vẫn tốn token.

**Aegis tách việc tìm khỏi việc phán đoán.** Phần tĩnh (luật SAST, taint liên tệp, bản đồ route và knowledge graph) quét toàn bộ kho mã mà không tốn token, rồi chỉ đưa cho LLM một evidence pack nhỏ quanh từng cặp source/sink. LLM không phải tìm, chỉ phải xác nhận. Vì vậy:
- Số token cho mỗi quyết định nhỏ và ổn định, không phụ thuộc vào kích thước kho mã.
- Có thể dùng một mô hình mở cỡ vừa mà vẫn đạt độ chính xác cùng tầm với agent thương mại; mô hình mở có thể tự triển khai khi không muốn gửi mã nguồn ra ngoài.
- Mỗi kết luận gắn với bằng chứng cụ thể (dòng source, dòng sink, đường đi), nên kiểm tra lại được.

**Lợi thế này có giới hạn**, và cần nói rõ khi bảo vệ:
- Trên tệp đơn lẻ, agent thương mại mạnh vẫn chính xác hơn một chút.
- Ở quy mô kho mã, Aegis báo nhiều finding hơn, và chưa phân biệt tốt bản lỗi với bản vá.
- Kích thước mẫu còn nhỏ (20 ca OWASP, 10 CVE), nên chênh lệch vài ca chưa đủ để kết luận về mặt thống kê.

## 5. Phần còn thiếu

Cột Claude Code đã có công cụ chạy nhưng chưa có số liệu. Ngày 17/12/2026, lượt chạy thử bị nhà cung cấp từ chối vì tài khoản hết credit. Khi có credit, chạy hai lệnh so sánh với baseline Claude, rồi chạy lại bộ sinh bảng; các ô "chờ chạy" sẽ được điền tự động, kèm chi phí USD do Claude Code báo.

Cột Codex CLI trên 10 CVE thật cũng chưa có số liệu.

Nguồn số liệu: thư mục kết quả OWASP chạy lại ngày 17/12/2026 (seed 42), thư mục kết quả so với Codex trên OWASP, và thư mục kết quả 10 CVE thật. Bảng sinh tự động nằm cùng thư mục thực nghiệm.
