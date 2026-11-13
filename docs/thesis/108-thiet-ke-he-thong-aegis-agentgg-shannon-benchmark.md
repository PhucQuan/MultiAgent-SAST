# Thiết kế hệ thống Aegis-SAST, AgentGG, Shannon và benchmark

Ngày 13/11/2026. Đây là **thiết kế mục tiêu**, dựa trên codebase tại thời điểm viết và cập nhật các nhận xét trước đó. Những mục ghi “đề xuất” chưa được xem là đã triển khai. Mục tiêu là phát triển một sản phẩm có thể kiểm duyệt cảnh báo và một phép đo có thể tái lập trên cùng dữ liệu.

**Cập nhật:** xem [tiến độ triển khai 109](109-trien-khai-snapshot-va-tich-hop-engine.md) cho snapshot tùy chọn, URL Shannon và liên kết nhận định SQL. Những nhận xét hiện trạng ở các mục dưới phản ánh lúc thiết kế 108 được viết. [Mở sơ đồ kiến trúc dạng SVG](so-do-kien-truc-aegis.svg).

## 1. Hệ thống giải quyết vấn đề gì?

Người dùng đưa mã nguồn vào Aegis. Hệ thống chạy các công cụ đã chọn, lưu kết quả gốc, tìm bằng chứng quanh từng cảnh báo và hỗ trợ người dùng quyết định cần xử lý gì. Với ứng dụng đã chạy và phạm vi kiểm thử được cho phép, Shannon có thể cung cấp thêm kết quả kiểm thử động. Giao diện cần cho thấy cảnh báo đến từ đâu, đã kiểm tra được gì và điều gì chưa biết.

Đối với nghiên cứu, cần tách hai câu hỏi:

1. **Phát hiện:** các bộ quét tìm được bao nhiêu lỗi trong tập dữ liệu có nhãn? Mỗi engine được chấm từ đầu ra riêng, bao gồm trường hợp không sinh cảnh báo.
2. **Kiểm duyệt:** trên **cùng một tập cảnh báo đã cố định**, AI và validator xử lý thế nào? Câu hỏi này không đo được những lỗi detector chưa từng phát hiện.

## 2. Kiến trúc tổng thể

```mermaid
flowchart TD
    U[Người dùng: CLI hoặc web] --> I[Tiếp nhận dự án và cấu hình]
    I --> S[Snapshot mã và manifest phiên bản]
    S --> O[Bộ điều phối lượt quét]
    O --> A[Aegis Core: AST, DFG, taint Python]
    O --> M[Semgrep: engine và bộ luật]
    O --> G[AgentGG: tác tử đọc mã và hướng dẫn SAST]
    O --> D[Shannon: kiểm thử động có phạm vi]
    K[Kho skill có phiên bản] -. hướng dẫn được chọn .-> G
    K -. hướng dẫn được chọn .-> H
    A --> R[Đầu ra gốc và trạng thái từng engine]
    M --> R
    G --> R
    D --> R
    R --> N[Chuẩn hóa, liên kết và lưu provenance]
    N --> E[Kho bằng chứng và ngữ cảnh theo đồ thị]
    E --> H[Giả thuyết, Auditor, Skeptic]
    H --> V[Validator theo họ lỗi: SQL trước]
    V --> J[Judge đề xuất và policy quyết định]
    J --> W[Web, CLI, báo cáo và người kiểm duyệt]
    R --> B[Đánh giá phát hiện]
    N --> C[Tập cảnh báo cố định]
    C --> X[Chạy đối chứng AI trên cùng đầu vào]
    X --> Y[Đánh giá triage và chi phí]
```

**Ý nghĩa mũi tên:** bộ điều phối gọi engine; skill được chọn làm hướng dẫn cho tác tử hỗ trợ nó, không tự trở thành scanner hay bằng chứng; các đầu ra gốc được giữ trước khi chuẩn hóa; Shannon là nhánh kiểm thử động lựa chọn thêm, không phải bước bắt buộc của SAST. Các đường nối trong sơ đồ là thiết kế mục tiêu, không khẳng định đã vận hành đầy đủ.

## 3. Đối chiếu với code hiện tại

| Thành phần | Đang có | Khoảng cách cần làm |
|---|---|---|
| Aegis Core | `aegis_sast/analysis/`, plugin đa ngôn ngữ, Tree-sitter, DFG và cross-file Python | Cần chốt độ bao phủ và cấu hình từng ngôn ngữ; Python cross-file không đồng nghĩa các ngôn ngữ khác cũng tương đương. |
| Điều phối | `backend/orchestrator/pipeline.py`, `engines.py`, chuẩn hóa và gate | Cần snapshot bất biến, nhận diện engine/phiên bản, xử lý đầu ra và đối chiếu end-to-end. Engine lỗi phải tiếp tục thể hiện là `INCOMPLETE`. |
| Semgrep | Có adapter, bộ luật trong kho và nhánh pipeline gọi `--config auto` | Chọn, khóa phiên bản và ghi đúng bộ luật đã chạy; không gọi một rule registry là skill hay giả định đã chạy các profile chưa cấu hình. |
| AgentGG | Có adapter trong `engines.py` và bốn tệp `integrations/agentgg/aegis-sast-agents/` | Đường chọn tác tử phụ thuộc catalog cục bộ; cần kiểm tra thực thi thật và ghi chính xác skill/tác tử được nạp cho từng lần. Các tệp trong repo là hướng dẫn viết riêng, không phải toàn bộ bộ Penligent. |
| Shannon | Có mã tích hợp và adapter subprocess, có parser kết quả | Đường URL trong enterprise đang đi qua `Path(target).resolve()` nên không được coi là kết nối kiểm thử động đã hoạt động. Cần hợp đồng riêng cho mã nguồn, URL và phiên bản Shannon; kiểm thử thật trong môi trường được phép. |
| AI và bằng chứng | `ai/graph/`, `ai/schemas/evidence.py`, validator SQL bước đầu; công cụ Python riêng theo lượt | Cần nối giả thuyết với artifact theo hợp đồng rõ ràng, chọn ngữ cảnh bằng đồ thị và bổ sung validator; kết quả hiện chỉ bao phủ một phần. |
| Web | API/dashboard và báo cáo hiện có | Cần kiểm tra luồng thực tế từ API đến chi tiết bằng chứng, nhánh Shannon và kết quả benchmark; không giả định giao diện đã hiện đủ. |
| Benchmark | Script chấm OWASP, baseline Semgrep, `scripts/compare_triage_runs.py` | Bộ so sánh triage chưa tự tạo ba cấu hình AI; chưa có số đo mới chứng minh hiệu quả của graph. |

## 4. Hợp đồng dữ liệu giữa các thành phần

Tên dưới đây là **hợp đồng đề xuất**, không phải khẳng định schema đã có đầy đủ.

| Đối tượng | Trường quan trọng | Quy tắc |
|---|---|---|
| `ScanManifest` | `scan_id`, snapshot/hash, commit nếu có, cấu hình, phiên bản engine/rule/skill, model, thời gian | Mỗi lượt có manifest riêng. Không ghi API key. Cấu hình và mã dùng để đo phải tái lập được. |
| `EngineRun` | engine, phiên bản, trạng thái, thời gian, đầu ra gốc, lỗi, phạm vi đã quét | Phân biệt `completed`, `partial`, `failed`, `timeout`, `skipped`; không coi không có kết quả là sạch nếu chạy lỗi. |
| `Finding` | định danh, loại lỗi, nguồn, tệp/dòng nếu có, severity, provenance, liên kết đầu ra gốc | Giữ kết quả của từng engine trước khi gộp. Một nhóm gộp có thể chứa nhiều finding; không xóa danh tính riêng. |
| `Evidence` | mã artifact, producer, tệp/dòng, hash, commit/snapshot, nội dung hoặc tham chiếu, trạng thái công cụ, giới hạn | Tách bằng chứng tĩnh, bằng chứng từ model và quan sát động. Citation đúng vị trí chưa chứng minh nội dung hay đường thực thi. |
| `Hypothesis` | mã giả thuyết, nhận định, phạm vi, evidence hỗ trợ/phản bác, trạng thái | `supported`, `refuted`, `unknown` áp dụng cho **một nhận định cụ thể**, không tự đồng nghĩa TP/FP. Chỉ định rõ phần do model đề xuất và phần validator kiểm tra. |
| `Decision` | kết luận đề xuất, trạng thái cuối, lý do, policy, evidence ID, người duyệt | Bảo toàn cả đề xuất của AI và quyết định thực thi. `needs-review` không bị tính là đã an toàn. |
| `BenchmarkRun` | dataset/hash, tập finding/hash, cấu hình, model/prompt, kết quả, lỗi, thời gian và chi phí | Nhãn và đáp án ở bộ chấm tách biệt, không đưa vào prompt, skill, log hay metadata mà tác tử đọc được. |

**Định danh và gộp:** đề xuất dùng ID ổn định theo snapshot, engine, rule và vị trí gốc; liên kết các kết quả có thể cùng lỗi bằng `group_id` và độ tin cậy liên kết, nhưng giữ ID từng finding. Vị trí gần nhau hoặc cùng CWE chỉ là gợi ý, không chứng minh trùng lặp. Nếu không xác định được liên kết thì để riêng, tránh làm biến mất cảnh báo.

## 5. Luồng từ cảnh báo SQL tới quyết định

```mermaid
sequenceDiagram
    participant C as Aegis hoặc engine
    participant E as Kho bằng chứng
    participant P as Chọn ngữ cảnh
    participant A as Auditor và Skeptic
    participant V as Validator SQL
    participant J as Judge và policy
    participant W as Web
    C->>E: Cảnh báo gốc, vị trí, phiên bản
    E->>P: Source, sink và các đoạn mã khả dụng
    P->>A: Ngữ cảnh AST/DFG và giới hạn phân tích
    A->>E: Giả thuyết kèm căn cứ
    E->>V: Giả thuyết cần kiểm tra
    V->>E: supported / refuted / unknown và lý do
    E->>J: Tổng hợp bằng chứng và bất đồng
    J->>W: Trạng thái, lý do và mục cần người xem
```

Ví dụ `cur.execute(query, params)`: nhận định “query được xác định là literal và có đối số riêng” có thể được hỗ trợ trong phạm vi validator đã hiểu. Điều đó **chưa chứng minh toàn bộ SQL an toàn**: query có thể chứa định danh được ghép động, driver có thể dùng quy ước placeholder khác, hoặc đường dữ liệu chưa được phân giải. Validator hiện chỉ xử lý một phần cú pháp, gán cục bộ và nhánh đơn giản; vòng lặp, liên tệp và driver chưa được chứng minh phải về `unknown`. Không cho phép kết luận `suppressed` chỉ dựa trên một tín hiệu cú pháp.

Ngữ cảnh đề xuất gồm source, sink, gán có ảnh hưởng, điều kiện và lời gọi liên quan, kèm danh sách tệp/dòng; ưu tiên các cạnh DFG/call graph liên quan. Ghi số bước, giới hạn độ sâu, phần bị cắt và các cạnh chưa giải quyết. Không xem một đường DFG xấp xỉ là bằng chứng thực thi chắc chắn.

## 6. AgentGG, Shannon và skill phối hợp thế nào?

**AgentGG:** chạy như một engine hoặc tác tử phân tích mã độc lập theo cấu hình. Các hướng dẫn SAST trong `integrations/agentgg/aegis-sast-agents/` hỗ trợ xem injection, phân quyền, API và secrets. Adapter cần lưu tên/phiên bản/hash hướng dẫn đã nạp, model và kết quả gốc. Nếu không tải được skill hoặc tác tử thì báo rõ; không âm thầm nói đã dùng. Không cho rằng nhắc đến Semgrep hay skill trong prompt có nghĩa là công cụ đó đã chạy.

**Aegis AI:** chọn skill theo họ lỗi và nhiệm vụ; đề xuất tối thiểu một manifest cho biết tên, nguồn, phiên bản/hash, phạm vi và tác tử được phép dùng. Skill là ngữ cảnh chỉ dẫn, không có quyền vượt chính sách công cụ. Mã nguồn, mô tả lỗ hổng và output engine là dữ liệu không đáng tin cậy; cần giới hạn công cụ và tách chỉ thị hệ thống khỏi dữ liệu.

**Shannon:** đầu vào mục tiêu phải là ứng dụng/URL đang chạy và cấu hình truy cập được cấp phép, kèm liên kết tới snapshot/build nếu chứng minh được. Kết quả động có artifact, thời điểm, môi trường, phiên bản và trạng thái chạy riêng. Nếu ghép với finding tĩnh, lưu lý do liên kết và trạng thái `matched`, `candidate` hoặc `unmatched`; endpoint và dòng mã không tự động xác định chính xác lẫn nhau. Không có kết quả khai thác **không chứng minh không có lỗ hổng**. Không dùng kết quả Shannon như nhãn chuẩn mặc định.

**Ranh giới:** nhánh kiểm thử động chỉ chạy khi người dùng bật và chỉ định mục tiêu/phạm vi được phép; tách khỏi thí nghiệm SAST mặc định. Giữ credential ra khỏi log, báo cáo, prompt và đối số tiến trình khi thiết kế adapter mới. Hiện cần kiểm tra lại cách adapter truyền tham số cho từng phiên bản thực tế.

## 7. Thiết kế benchmark và đối chứng

### 7.1. Hai phép đo khác nhau

| Phép đo | Đầu vào | Các cấu hình | Kết quả cần đo |
|---|---|---|---|
| Phát hiện | Cùng bộ dự án, snapshot và ground truth | Aegis Core; Semgrep độc lập; AgentGG nếu tái lập được; tổ hợp tùy chọn | TP, FP, FN, precision, recall, F1, thời gian, lỗi, phạm vi quét. Tính cả lỗi không có finding. |
| Kiểm duyệt | Cùng tập finding gốc đã đóng băng và cùng nhãn cho từng finding | A: một AI dùng finding gốc; B: cùng AI + evidence; C: cùng AI + evidence + validator | FP còn hiện, FP được ẩn, lỗi thật bị ẩn, ca cần xem, thời gian, token và chi phí khi có số đo. |

Với A/B/C, giữ cùng model, dữ liệu, phiên bản, ngân sách và chính sách đầu ra; chỉ thay đúng thành phần đang nghiên cứu. Nếu B và C khác nhau cả prompt, model, tool và policy thì không thể quy tác động cho validator. Cần bảo đảm mỗi cấu hình thực sự bật/tắt bằng chứng và validator trong đường chạy, chứ không chỉ đổi tên thư mục. Mỗi cấu hình chạy cùng tập ID; ghi riêng các trường hợp lỗi hoặc bị gate bỏ qua, không tính chúng là AI đã phân loại.

Thiết kế này cần một **chế độ nghiên cứu cách ly**: kết quả `đề xuất` của model, validator và policy được lưu riêng, không can thiệp cảnh báo sản phẩm. Policy an toàn triển khai có thể khiến số cảnh báo bị ẩn ở các cấu hình bằng nhau; khi đó phải báo cả đề xuất trước policy lẫn kết quả cuối, không thay đổi policy âm thầm để tạo chênh lệch. Cần đối chiếu nhãn độc lập bởi người có chuyên môn; chia tập phát triển và đánh giá theo repository, tránh dùng ground truth, tên ca hoặc nhãn trong prompt. Ghi rủi ro dữ liệu đã có trong tập huấn luyện model.

Định nghĩa: TP là lỗi thật được phát hiện/giữ theo phép đo đã chọn; FP là cảnh báo sai còn được báo; FN ở phép đo phát hiện gồm lỗi thật không được tìm thấy, còn ở phép đo triage là cảnh báo lỗi thật bị ẩn. Khi có `needs-review`, công bố riêng thay vì gộp tùy tiện; nếu tính theo giả định nó vẫn được hiển thị, ghi rõ. Báo số đếm cùng tỷ lệ, tỷ lệ lỗi và trường hợp thiếu kết quả; lặp có kiểm soát và phân tích ghép cặp khi đủ mẫu. Tổng thời gian từng finding không phải thời gian thực khi chạy song song; chi phí thiếu phải để chưa biết.

**Không cộng nhầm độc lập:** Aegis có thể gọi Semgrep nội bộ và adapter enterprise có thể chạy Semgrep riêng. Phải ghi nguồn và tắt/chỉ rõ phần trùng khi so sánh baseline. Shannon cần môi trường động và đo riêng; không trộn kết quả chạy được và không chạy được thành một mẫu chung.

### 7.2. Đầu ra nghiên cứu cần lưu

Manifest dataset và phân chia; snapshot/hash; lệnh và cấu hình đầy đủ; phiên bản rule, skill, engine, model và prompt; danh sách finding gốc; kết quả từng cấu hình kể cả lỗi; quy tắc ghép finding với nhãn; bảng số đo và ví dụ sai. Cần có một baseline scanner độc lập ít nhất ở phần phát hiện, chẳng hạn Semgrep trên các rule tương đương. Công cụ chấm hiện có là `scripts/compare_triage_runs.py`; nó chưa thực hiện thí nghiệm A/B/C.

## 8. Giao diện web dự kiến

- Trang lượt quét: mục tiêu, phiên bản mã, cấu hình, tiến trình và trạng thái từng engine; lỗi hoặc chạy dở phải nhìn thấy rõ.
- Danh sách cảnh báo: lọc theo loại, mức độ, nguồn, trạng thái và trường hợp cần xem; cảnh báo của engine khác không tự biến mất do AI chỉ xem Aegis.
- Chi tiết: source → các bước → sink theo thông tin có sẵn; giả thuyết; bằng chứng hỗ trợ/phản bác/chưa biết; nhận xét Auditor/Skeptic; validator, Judge và policy. Hiện rõ giới hạn, phiên bản mã và cảnh báo dữ liệu bị cắt.
- Nhánh Shannon: mục tiêu đã cấu hình, môi trường, trạng thái chạy, artifact động và mức chắc chắn khi liên kết với cảnh báo tĩnh.
- Trang nghiên cứu: chọn các kết quả đã chạy và manifest tương ứng; trình bày FP, lỗi thật bị ẩn, trường hợp cần xem, thời gian, token/chi phí nếu có. Không hiện kết quả giả lập như benchmark thực.

## 9. Thứ tự triển khai và tiêu chí hoàn thành

| Giai đoạn | Phần việc | Tiêu chí kiểm tra trước khi chuyển bước |
|---|---|---|
| 1. Cố định đầu vào | Snapshot riêng cho mỗi lượt, manifest, phiên bản, đầu ra gốc và trạng thái engine | Hai engine và validator đọc cùng snapshot; kiểm thử khi mã gốc thay đổi trong lúc chạy; lỗi/timeout không báo sạch. |
| 2. Hợp đồng và bằng chứng | Chuẩn hóa finding, artifact, giả thuyết, output policy và liên kết nguồn | Mỗi kết luận truy được finding gốc và evidence; không có bằng chứng vẫn trả `unknown`; không mất finding do gộp sai. |
| 3. SQL và ngữ cảnh | Chọn AST/DFG theo sink, validator Python qua gán/nhánh/hàm với giới hạn rõ | Có tập kiểm thử an toàn, không an toàn và chưa biết, kể cả liên tệp; đo tách bộ phát triển/đánh giá; chưa tự ẩn khi không đủ chứng cứ. |
| 4. Tích hợp tác tử | Chốt adapter AgentGG, manifest skill, adapter Shannon theo phiên bản và mục tiêu động | Chạy thử thật trong môi trường cho phép, lưu trạng thái và đầu ra gốc; lỗi cài đặt, timeout, thiếu skill được hiển thị. |
| 5. Benchmark | Runner A/B/C thực sự cách ly cấu hình và dùng cùng tập finding; baseline scanner | Tái chạy từ manifest; không lộ nhãn; công bố đếm lỗi thật bị ẩn, FP, chưa biết, lỗi, chi phí và thời gian. |
| 6. Web và trình diễn | Trang lượt quét, chi tiết bằng chứng và so sánh | Kiểm thử từ API đến giao diện, thấy rõ chưa biết, engine lỗi, nguồn và phiên bản; không giả lập kết quả. |

Để phân công: nhóm lõi phụ trách giai đoạn 1–3; nhóm tích hợp phụ trách AgentGG/Shannon và skill; nhóm đánh giá cố định dataset, nhãn và phép đo; nhóm web làm việc trên hợp đồng `Finding`/`Evidence`/`Decision`. Các nhóm thống nhất schema và mẫu đầu ra trước khi phát triển độc lập.

## 10. Nguồn định hướng

- [GraphLedger](https://conf.researchr.org/details/ase-2026/ase-2026-research-track/90/GraphLedger-Repository-Level-Vulnerability-Detection-via-Graph-Based-Compression-and): nén theo đồ thị và kiểm tra giả thuyết; thiết kế Aegis có phần gần với công trình này, cần so sánh kỹ trước khi nhận đóng góp mới.
- [TriVul](https://conf.researchr.org/details/splash-issta-2026/sas-2026-papers/5/TriVul-Improving-Precision-of-Static-Vulnerability-Detection-through-Multi-Agent-Rea): validator theo họ lỗi và cơ chế xem lại trường hợp bị loại.
- [VulTrial](https://arxiv.org/abs/2505.10961): phân vai trong đánh giá lỗ hổng; chỉ thêm tác tử không đủ để chứng minh cải thiện.
- [Sifting the Noise](https://conf.researchr.org/details/issta-2026/issta-2026-research-papers/9/Sifting-the-Noise-A-Comparative-Study-of-LLM-Agents-in-Vulnerability-False-Positive-): sự đánh đổi giữa giảm FP, ẩn lỗi thật và chi phí.

Xem thêm báo cáo đối chiếu nguồn [106](106-ra-soat-codebase-va-nghien-cuu-hybrid-deliberation.md) và trạng thái nền tảng [107](107-nen-tang-bang-chung-sql-va-doi-chung.md). Những bài này là cơ sở thiết kế và so sánh; chưa có phép đo chứng minh Aegis vượt các công trình đó.
