# Rà soát codebase và hướng phát triển Hybrid Neuro-Symbolic Deliberation

Ngày 13/11/2026. Bản này rà soát các đường chạy chính của Aegis-SAST, đối chiếu một số công trình liên quan và ghi nhận một thay đổi bước đầu. Đây không phải kiểm toán bảo mật đầy đủ mọi dòng mã hoặc xác nhận khả năng phát hiện trên mọi dự án.

## 1. Kết luận và lựa chọn hướng đi

Aegis đã có nhiều thành phần cần thiết: quét AST và taint, một backend công cụ Python, evidence ledger, workflow AI có vai trò, validator và policy. Cần **kết nối và kiểm chứng các thành phần này thành một đường chạy có thể tái lập**, trước khi thêm nhiều vai trò hoặc khẳng định kiến trúc mới.

Hướng nghiên cứu: kiểm duyệt cảnh báo SAST bằng giả thuyết của AI, bằng chứng chương trình và chính sách cho phép kết luận `có căn cứ`, `bị bác bỏ` hoặc `chưa đủ thông tin`. Đây là hướng kỹ thuật đề xuất; **không khẳng định mới so với nghiên cứu hiện có**. GraphLedger và TriVul có các thành phần rất gần, nên cần chỉ rõ khác biệt bằng hợp đồng bằng chứng, phạm vi Python và thí nghiệm đối chứng, nếu thực sự chứng minh được.

## 2. Phạm vi rà soát

- Đã xem đường đi từ CLI và dịch vụ quét, plugin/AST/DFG Python, bộ kết nối Semgrep, AgentGG và Shannon, chuẩn hóa/gộp, workflow AI, công cụ, validator, policy, API, dashboard và chương trình benchmark.
- Xem kiểm thử hiện có và chạy cả `tests/` lẫn `ai/tests/`: sau thay đổi, **486 kiểm thử đạt**. Lệnh pytest mặc định trong cấu hình chỉ trỏ `tests/`, nên kết quả mặc định trước đây chưa bao gồm trọn bộ kiểm thử AI.
- Chưa kiểm toán từng dòng của các mã nguồn tích hợp bên thứ ba, chưa thực hiện quét thật trên mô hình từ xa, chưa benchmark sau thay đổi và chưa kiểm thử động Shannon.
- `main` đang ở `467a62a`; workspace còn các thay đổi AgentGG và tài liệu từ trước chưa commit. Không xem các thay đổi đó như phiên bản đã chia sẻ trên GitHub.

## 3. Hiện trạng theo đường dữ liệu

| Lớp | Bằng chứng triển khai | Điểm cần lưu ý |
|---|---|---|
| Nhận và quét | `aegis_sast/cli.py`, `orchestration/service.py`, rule engine, plugin Python/JS/Java/PHP | Python có phân tích sâu hơn. Ngôn ngữ khác không đồng nghĩa cùng độ sâu. |
| Đồ thị và taint | `analysis/python_flow_graph.py`, `call_graph.py`, `cross_file_taint.py` | Phân tích liên tệp chủ yếu Python; tên hàm, import động và độ sâu có thể làm mất hoặc nhầm đường đi. |
| Semgrep | Đường `ScanPipelineService` có cầu nối Semgrep–taint và fallback; bộ điều phối còn có nhánh Semgrep riêng | Aegis Core mặc định của bộ điều phối có thể dùng Semgrep bên trong; hai nguồn kết quả không nhất thiết độc lập. Một lỗi cross-file trong service có nhánh bắt lỗi mà không công khai chi tiết. |
| AgentGG/Shannon | Bộ điều phối gọi tiến trình ngoài, nhận kết quả, chuẩn hóa và gộp | Có bộ nối không đồng nghĩa tác tử đã chạy hoặc xác nhận khai thác. Luồng Shannon qua URL trong bộ điều phối cần kiểm chứng riêng. |
| Gộp và gate | Gộp theo tệp, họ lỗi và độ lệch dòng tối đa 2; giữ nguồn | Đồng thuận và điểm 0,5/0,7/0,85 là heuristic, không phải xác suất đã hiệu chỉnh. Đã tái hiện trường hợp công cụ lỗi nhưng gate trả `PASS`, sau đó sửa gate thành `INCOMPLETE`; cần kiểm tra thêm cách từng giao diện hiển thị trạng thái này. |
| Workflow AI | `ai/graph/build.py` có eligibility, inventory, planner, tool executor, auditor, skeptic, validator, judge và nhánh điều tra lại có giới hạn | Đây là workflow nhiều bước đã có trong code; không nói toàn bộ hệ thống chỉ một lượt. `aegis_sast/triage/ai_runner.py` lại có đường prompt mô phỏng ba vai trò trong một lời gọi. Phải nêu chính xác đường chạy trong thí nghiệm. |
| Công cụ và evidence | `ai/tools/`, `ai/schemas/evidence.py`; có ledger, hash, provenance và allowlist công cụ đọc | `scripts/python_code_tools_backend.py` có backend Python; thao tác bind thấy trong nhánh chạy benchmark với `--source-root`. Đường gọi enterprise chưa thấy khởi tạo backend tương đương; không khẳng định tool đã nối end-to-end cho mọi lần quét. Singleton dùng chung cần được xử lý theo từng lần quét trước khi hỗ trợ chạy đồng thời. |
| Validator và policy | `ai/nodes/validator.py`, `ai/policies/suppression.py` | Trước thay đổi, một số heuristic được coi là chứng minh an toàn; policy mặc định dựa vào kết luận đó. Có cấu hình cho phép thay đổi chính sách, nên phải ghi lại cấu hình trong mọi lần đo. |
| Web và benchmark | FastAPI, dashboard, JSON/Markdown/SARIF, chương trình chấm OWASP | Các đường chạy web cần đối chiếu kết quả và trạng thái; `reports/` bị Git bỏ qua, bộ dữ liệu OWASP được tham chiếu ngoài kho. |

## 4. Phát hiện đã tái hiện và thay đổi bước đầu

### 4.1. Rủi ro ẩn nhầm khi kiểm chứng phòng vệ

Backend công cụ trước đây trả các dấu hiệu xấp xỉ: tên hàm chứa từ giống sanitizer, `if ... return` có đọc cùng biến, hoặc các phép gán tìm được là literal. Validator nâng các dấu hiệu này lên `proved_safe_pattern=True` dù chưa chứng minh ngữ nghĩa kiểm tra hoặc mọi đường đi.

Đã tạo bốn ca SQL và xác nhận **cả bốn đều thất bại trước bản sửa**:

1. Trả về nếu đầu vào rỗng, nhưng vẫn nối chuỗi đầu vào khác vào SQL.
2. Gọi `raw.strip()` mà không dùng giá trị trả về, rồi nối `raw` vào SQL.
3. Chặn đúng giá trị `admin`, nhưng không chặn các giá trị khác.
4. Chỉ gán giá trị literal trong một nhánh; nhánh còn lại vẫn dùng tham số đầu vào.

Đã sửa `ai/nodes/validator.py`: vẫn lưu dấu hiệu vào evidence/ghi chú, nhưng không biến các heuristic này thành chứng minh an toàn hay tự gắn `constant_bound`/`sanitizer_confirmed`. Đồng thời sửa mô tả công cụ để không bảo mô hình rằng heuristic hằng số tự chứng minh false positive. Kiểm thử xác nhận với **policy yêu cầu kiểm chứng tĩnh**, các ca này không đủ căn cứ để `suppressed` và được chuyển `needs-review`.

**Giới hạn:** đây là thay đổi bảo thủ, hiện validator này chưa cấp `proved_safe_pattern=True` cho các mẫu nêu trên, kể cả một số ca thực sự an toàn. Cảnh báo sai có thể tăng. Nếu tắt policy yêu cầu kiểm chứng bằng cấu hình, vẫn có thể có hành vi khác; không nói rằng mọi đường của sản phẩm đã được bảo vệ. Đường triage khác trong `aegis_sast/orchestration/nodes.py` còn heuristic riêng và không tự được sửa bởi thay đổi này. Chưa chạy lại benchmark AI nên không suy ra thay đổi precision/recall.

### 4.2. Gate báo sai trạng thái khi công cụ lỗi

Trước bản sửa, đã chạy thử với engine giả lập trả `error` và không có cảnh báo: pipeline trả `gate=PASS`, `exit_code=0`. Sau bản sửa, nếu bất kỳ engine được chọn không hoàn tất, tên engine không hợp lệ hoặc không chọn engine, gate trả `INCOMPLETE` và mã khác 0; các phát hiện còn lại vẫn được giữ trong kết quả. Tùy chọn `fail_on=none` chỉ vô hiệu ngưỡng cảnh báo, không biến một lần quét lỗi thành thành công. API bất đồng bộ lưu trạng thái `failed` và thông tin gate, đồng thời giữ kết quả một phần; kiểm thử xác nhận trạng thái vẫn đúng khi đọc lại từ đĩa. Chưa xác minh trực quan tất cả giao diện hiển thị đúng trạng thái này.

### 4.3. Việc quan trọng tiếp theo

- Tách `quan sát`, `giả thuyết`, `bằng chứng đã kiểm tra`, `chưa biết`; mỗi kết luận gắn tệp, dòng, họ lỗi, phiên bản mã, điều kiện và giới hạn.
- Xây validator chuyên theo họ: ví dụ kiểm tra SQL parameterized, ranh giới đường dẫn và đúng biến, đúng luồng. Cần bộ ca an toàn/không an toàn cho từng quy tắc, bao gồm nhánh, gán lại và liên tệp. Không nâng lại khả năng tự ẩn chỉ từ một tên hàm hay điểm tin cậy AI.
- Thiết kế backend công cụ theo **phạm vi một lần quét**, tránh singleton bị bind lại hoặc rò ngữ cảnh giữa các lượt chạy đồng thời; báo rõ tool chưa gắn, timeout hoặc dữ liệu bị cắt.
- Hoàn thiện truyền trạng thái `failed`/`partial` tới API, dashboard và báo cáo; xác minh giao diện không diễn giải kết quả chưa hoàn tất là sạch.

## 5. Đối chiếu công trình bên ngoài

| Công trình gốc | Nội dung liên quan | Bài học áp dụng vào Aegis |
|---|---|---|
| [VulTrial, ICSE 2026](https://arxiv.org/abs/2505.10961) | Mô hình tòa án với các vai trò và đánh giá nhiều vòng, ablation; bài chủ yếu đánh giá PrimeVul C/C++. | So sánh một vai trò, nhiều vai trò và số vòng cùng model/ngân sách. Không coi việc có vai trò hay tranh luận là đóng góp mới tự thân. |
| [GraphLedger, ASE 2026](https://conf.researchr.org/details/ase-2026/ase-2026-research-track/90/GraphLedger-Repository-Level-Vulnerability-Detection-via-Graph-Based-Compression-and) | Nén ngữ cảnh theo đồ thị, ghi giả định và đối chiếu bằng chứng với ba kết quả; đánh giá phạm vi taint Java. | Kiểm tra evidence ledger và `unknown`, đo lượng ngữ cảnh bị cắt. Hướng này rất gần ý tưởng Aegis; phải nghiên cứu toàn văn và so sánh trước khi tuyên bố mới. |
| [TriVul, SAS 2026](https://conf.researchr.org/details/splash-issta-2026/sas-2026-papers/5/TriVul-Improving-Precision-of-Static-Vulnerability-Detection-through-Multi-Agent-Rea) | Nhiều giai đoạn cho Java; tách lọc, kiểm tra theo loại lỗi và xem lại trường hợp bị loại. | Validator phải theo họ lỗ hổng; lưu lại và kiểm tra mẫu cảnh báo bị loại để phát hiện FN. Không chuyển trực tiếp số đo Java sang Python. |
| [BugLens, ASE 2025](https://conf.researchr.org/details/ase-2025/ase-2025-papers/15/Towards-More-Accurate-Static-Analysis-for-Taint-style-Bug-Detection-in-Linux-Kernel) | Dùng các bước suy luận có cấu trúc và kiểm tra điều kiện trong mã cho cảnh báo taint của Linux kernel. | Bảo toàn ràng buộc điều kiện và chứng cứ, không cắt ngữ cảnh tùy tiện; không chuyển kết quả kernel sang Aegis. |
| [Sifting the Noise, ISSTA 2026](https://conf.researchr.org/details/issta-2026/issta-2026-research-papers/9/Sifting-the-Noise-A-Comparative-Study-of-LLM-Agents-in-Vulnerability-False-Positive-) | So sánh các agent lọc FP trên OWASP và dự án Java; báo trade-off mất lỗi thật, khác biệt theo mô hình/CWE và chi phí. | Đo TP bị ẩn, thời gian và token theo họ; cần baseline prompt đơn và ít nhất một framework có thể tái lập khi nguồn lực cho phép. |
| [Argus, bản thảo 2026](https://arxiv.org/abs/2604.06633) | Phối hợp phân tích tĩnh, nhiều tác tử và ReAct/RAG. | Không coi riêng việc ghép SAST và nhiều agent là mới; xác định chính xác phần đóng góp khác và chạy so sánh công bằng. |

Các ghi chú này dựa trên bản gốc/trang chương trình và tóm tắt, không thay thế đối chiếu toàn văn, mã và dữ liệu thực nghiệm của từng công trình.

## 6. Kiến trúc đích: giả thuyết được kiểm chứng

```mermaid
flowchart TD
 A[Detector: cảnh báo gốc] --> B[Chuẩn hóa + nguồn gốc]
 B --> C[Kho bằng chứng theo lần quét]
 D[AST / DFG / call graph] --> C
 C --> E[Planner chọn câu hỏi còn thiếu]
 E --> F[Tool Python chỉ đọc, có phạm vi và ngân sách]
 F --> G[Auditor và Skeptic nêu giả thuyết kèm chứng cứ]
 G --> H[Validator theo họ lỗ hổng]
 H --> I{Đủ bằng chứng?}
 I -->|Không| J[Cần người xem hoặc điều tra lại có giới hạn]
 I -->|Có| K[Judge đề xuất, policy quyết định]
 J --> L[Lưu vết, xuất báo cáo và đo]
 K --> L
```

Mỗi artifact tối thiểu cần loại, producer, tệp/dòng, phiên bản mã, giới hạn, mã băm và trạng thái công cụ. Mỗi giả thuyết cần tham chiếu artifact và trạng thái `được hỗ trợ`, `bị phản bác`, `chưa rõ`; citation đúng vị trí không tự chứng minh nội dung. Không dùng số engine đồng thuận hoặc tự tin của LLM làm chứng minh tuyệt đối. Đây là thiết kế cần phát triển, không khẳng định ledger giả thuyết ba trạng thái đã hoàn tất.

## 7. Thực nghiệm và thứ tự thực hiện

1. **Cố định baseline:** dùng cùng báo cáo detector và ground truth; lưu checksum, commit, config, model, prompt, tool backend, lỗi và thời gian. Phân biệt kết quả cũ của single-call với graph hiện hành.
2. **Ablation:** cùng model/cảnh báo: prompt một vai trò → nhiều vai trò một lời gọi → graph nhiều bước → graph có tool → graph có validator theo họ. Chỉ bật các thành phần đã hoạt động thật. So sánh thêm policy trước/sau bản sửa để thấy đánh đổi giữ cảnh báo.
3. **Đánh giá:** precision, recall, F1, TP/FP/FN theo họ, TP bị ẩn, cảnh báo cần người xem, token, thời gian, lỗi, `unknown`, số ca không có tool. Dùng lặp và so sánh ghép cặp theo ca khi phù hợp.
4. **Dữ liệu:** benchmark có nhãn; bộ ca tự xây tách phát triển/đánh giá; dự án thực có nhãn và phân tách repository. Mô tả quy tắc ghép ca–họ, trường hợp bị loại và giới hạn tái lập.
5. **Chỉ sau khi baseline vững:** thử memory có phiên bản và hết hiệu lực; thử phản hồi nhiều vòng nếu có câu hỏi mới và ngân sách. Không dùng Shannon làm nhãn đúng mặc định và không bắt buộc kiểm thử động để kết luận SAST.

Các báo cáo OWASP đã lưu là kết quả lịch sử; riêng bảng 10 họ `all` so với `visible` ghi FP 640→192 và FN 110→111, nhưng đó là lần triage prompt đơn được mô tả trong báo cáo cũ. Không xem đây là kết quả của patch hoặc graph mới. Số liệu cần chạy lại, bao gồm chi phí và các trường hợp fallback.
