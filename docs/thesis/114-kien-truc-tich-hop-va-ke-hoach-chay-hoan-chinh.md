# Kiến trúc tích hợp Aegis-SAST, AgentGG và Shannon

Ngày rà soát: 13/11/2026. Tài liệu mô tả mã hiện tại và thiết kế cần triển khai để chạy chung. Các phần ghi **đề xuất** chưa được coi là chức năng đã hoạt động. Mục tiêu đầu tiên là một lượt quét nhỏ có thể theo dõi, lưu kết quả và xác định rõ từng bước thành công hay thất bại; chưa đặt mục tiêu tự động kết luận mọi lỗ hổng.

**Cập nhật sau khi viết tài liệu:** Dashboard gửi `parallel_engines=true` để chạy các engine đã chọn song song, tối đa bốn engine. Khi `use_snapshot=true`, điều phối vẫn chạy tuần tự nhằm kiểm tra snapshot giữa các công cụ; kết quả API điều phối ghi `execution` để phân biệt. Các đoạn nói chạy tuần tự bên dưới là hiện trạng trước cập nhật này. Trạng thái từng engine đang chạy được truyền qua sự kiện API; báo cáo tổng hợp vẫn chỉ được lưu sau khi pipeline kết thúc. Nếu một engine lỗi, kết quả các engine còn lại được giữ khi pipeline hoàn tất và gate báo chưa hoàn chỉnh. Parser JSON Shannon không còn tự xác nhận chỉ vì có chuỗi PoC.

Đã thử thật Aegis và Semgrep đồng thời trên `examples/vulnerable_sqli.py`: cả hai báo hoàn tất; Aegis ghi 11 cảnh báo, Semgrep ghi 30, sau ghép còn 12 nhóm. Tổng thời gian khoảng 48 giây, Aegis khoảng 39 giây và Semgrep khoảng 48 giây. Đây là số cảnh báo của một ví dụ, không phải số lỗ hổng xác nhận hay benchmark; `fail_on=none` không chứng minh an toàn. Chưa chạy thành công AgentGG và Shannon trong lượt thử này.

## 1. Bức tranh tổng thể

```mermaid
flowchart LR
    U[Người dùng] --> W[Dashboard Next.js]
    W --> API[FastAPI: tạo và theo dõi lượt quét]
    API --> O[Bộ điều phối]
    O --> S[Chuẩn bị mã nguồn và snapshot tùy chọn]
    S --> A[Aegis: Semgrep bridge + phân tích mã]
    S --> M[Semgrep độc lập]
    S --> G[AgentGG + hướng dẫn SAST]
    S --> H[Shannon: URL ứng dụng + mã nguồn]
    H -.-> T[Ứng dụng thử nghiệm được phép]
    A --> R[Kết quả gốc và trạng thái từng công cụ]
    M --> R
    G --> R
    H --> R
    R --> N[Chuẩn hóa và liên kết cảnh báo]
    A --> AI[AI triage: giả thuyết, Auditor, Skeptic, validator, Judge]
    AI --> N
    N --> P[Chính sách, báo cáo, xuất SARIF]
    P --> W
    R --> B[Benchmark: bộ dữ liệu và nhãn riêng]
```

Sơ đồ thể hiện vai trò và hướng dữ liệu. Trong mã hiện tại, các công cụ **chạy tuần tự** và lớp AI được gọi sau bước ghép; các mũi tên không có nghĩa các công cụ chạy đồng thời. Không dùng kết quả của Shannon hay AgentGG làm nhãn đúng mặc định. Không yêu cầu Shannon để hoàn thành một lượt SAST thuần túy.

## 2. Từng phần chịu trách nhiệm gì?

| Phần | Đầu vào → đầu ra | Mã hiện tại | Ranh giới thực tế |
|---|---|---|---|
| Dashboard | Người dùng chọn đường dẫn, engine, AI và URL → gửi yêu cầu, xem kết quả | `apps/findings-dashboard/src/components/dashboard-shell.tsx`, `src/lib/aegis-api.ts` | Hiện đã gửi các lựa chọn; Settings chỉ lưu ở trình duyệt, chưa điều khiển backend. Cần khởi động lại backend cũ để nhận bản sửa mới. |
| API | Yêu cầu → mã lượt quét; trả trạng thái và báo cáo | `backend/api.py` | Công việc đang chạy bằng luồng trong tiến trình; chưa có hàng đợi và phục hồi công việc sau khi tiến trình dừng. |
| Điều phối | Đường dẫn, lựa chọn và cấu hình → gọi từng engine, ghép, AI, gate | `backend/orchestrator/pipeline.py` | Chạy tuần tự; chỉ ghi kết quả tổng hợp sau khi pipeline kết thúc; một engine lỗi được ghi `INCOMPLETE`. |
| Snapshot | Mã nguồn → bản sao và manifest để các bước đọc cùng đầu vào | `backend/orchestrator/snapshot.py` | Có tùy chọn `use_snapshot`; chưa được hiểu là luôn bật. URL Shannon phải trỏ tới bản dựng tương ứng nếu muốn liên hệ động–tĩnh. |
| Aegis | Mã nguồn → cảnh báo có vị trí, phân loại và ngữ cảnh | `backend/orchestrator/engines.py`, `aegis_sast/orchestration/service.py`, `aegis_sast/analysis/`, `aegis_sast/plugins/` | Adapter enterprise hiện gọi Aegis với `scan_engine="semgrep"`; Aegis không phải một baseline hoàn toàn độc lập với Semgrep trong cấu hình này. Có Tree-sitter/AST, taint và cross-file mạnh nhất ở Python; không mặc định các ngôn ngữ khác tương đương. |
| Semgrep độc lập | Mã nguồn + cấu hình luật → JSON | `backend/orchestrator/engines.py` | Lệnh hiện dùng `--config auto`; cần khóa bộ luật và phiên bản cho benchmark. Kết quả có thể trùng Semgrep bridge bên trong Aegis. |
| AgentGG | Mã nguồn + model + hướng dẫn tác tử → finding Markdown | `backend/orchestrator/engines.py`, `integrations/agentgg/aegis-sast-agents/` | Có profile SAST giới hạn lượt nhưng chưa có trần token/chi phí cứng. Có ghi hash hướng dẫn yêu cầu, nhưng chưa chứng minh tác tử thực sự nạp chúng. |
| Shannon | URL ứng dụng, đường dẫn mã và cấu hình thực thi → báo cáo kiểm thử động | `backend/orchestrator/engines.py` | Đã tách URL khỏi đường dẫn mã. Parser hiện chỉ đọc vài dạng JSON; báo cáo Markdown/PDF chưa chuẩn hóa, nên báo `partial` khi không đọc được finding. Chưa chạy chủ động thành công trong lượt trước. |
| AI triage | Cảnh báo Aegis + ngữ cảnh mã → giả thuyết, ý kiến và kết quả validator | `backend/orchestrator/ai_triage.py`, `ai/nodes/`, `ai/tools/code_tools.py` | Chỉ áp dụng cho finding của Aegis; sáu lượt tự quét trước đều có ít nhất một bước lỗi LLM. Chế độ `shadow` không thay kết quả chính. |
| Chuẩn hóa và ghép | Findings của các engine → nhóm và provenance | `backend/orchestrator/merge.py` | Vị trí gần nhau và cùng loại chỉ là dấu hiệu có thể trùng. Đặc biệt không coi Aegis dùng Semgrep và Semgrep độc lập là hai bằng chứng độc lập. |
| Benchmark | Kết quả riêng + nhãn → TP, FP, FN, thời gian và chi phí khi đo được | `scripts/score_owasp_benchmark.py`, `scripts/compare_triage_runs.py` | Chấm phát hiện tách khỏi chấm triage; chưa có số mới chứng minh AI/AgentGG/Shannon cải thiện hệ thống. |

Điểm cần sửa trước khi tin kết quả động: parser JSON Shannon hiện gán `confirmed` khi trường PoC có nội dung. Một chuỗi PoC chưa chứng minh đã thực thi thành công; cần phân biệt PoC được mô tả với quan sát thực tế và giữ trạng thái cần kiểm tra khi thiếu bằng chứng. Quy tắc an toàn hơn này hiện là **yêu cầu triển khai**, chưa phải hành vi đã sửa.

## 3. Hợp đồng giữa các phần

| Kết nối | Trường đang dùng hoặc dữ liệu hiện có | Cần bổ sung để chạy bền vững |
|---|---|---|
| Web → API | `path`, `engines`, `ai_triage`, `max_depth`, `shannon_target`, `agentgg_local_sast_only`; API cũng hỗ trợ `use_snapshot` | Kiểm tra điều kiện trước khi bắt đầu; hiển thị phạm vi, phiên bản và giới hạn; không đưa khóa vào log hoặc URL. |
| API → điều phối | `ScanRequest` được chuyển thành `EnterpriseOptions`; model ngoài qua `base_url`, `api_key`, `model` hoặc `AEGIS_LLM_*` | Chuẩn hóa nguồn cấu hình và ghi phiên bản cấu hình đã dùng, không ghi bí mật. AI graph hiện lấy cấu hình riêng từ `ai/config.py`. |
| Điều phối → engine | Mã nguồn, thư mục output riêng và tùy chọn engine; Shannon nhận thêm URL | Cố định phiên bản CLI, thời gian, phạm vi; đầu ra riêng theo `scan_id` và engine; chặn lẫn dữ liệu giữa lượt. |
| Engine → chuẩn hóa | `EngineResult`: engine, status, findings, lỗi, thời gian, metadata | Thêm tham chiếu output gốc, phiên bản, phạm vi và thông tin token nếu có. Không thay lỗi bằng danh sách rỗng. |
| Chuẩn hóa → AI | Report gốc của Aegis + thư mục mã/phiên bản → `run_ai_triage` | Mở rộng theo engine chỉ sau khi có hợp đồng bằng chứng tương thích. Trường hợp không đủ ngữ cảnh phải giữ `needs-review`. |
| API → dashboard | `GET /api/v1/scan/{scan_id}/status`, `GET /api/v1/scan/{scan_id}/results` | Cần tiến độ theo từng engine trong lúc chạy, liên kết artifact và hiển thị lỗi từng bước AI. |
| Kết quả → benchmark | Finding gốc, cấu hình, tập dữ liệu, nhãn | Đóng băng đầu vào, model và rule; lưu hash; giữ nhãn ngoài dữ liệu mà tác tử có thể đọc. |

Ví dụ yêu cầu hiện hỗ trợ, chỉ mang tính minh họa; thay đường dẫn và URL bằng ứng dụng thử nghiệm được phép:

```json
{
  "path": "examples/cross_file_rce",
  "engines": ["aegis", "agentgg", "shannon"],
  "ai_triage": true,
  "use_snapshot": true,
  "agentgg_local_sast_only": true,
  "shannon_target": "http://127.0.0.1:3000",
  "fail_on": "none"
}
```

Đây là **cấu trúc API hiện tại**, không phải bằng chứng rằng lệnh đã chạy thành công. `127.0.0.1` có thể trỏ về chính container thay vì máy chủ khi Shannon chạy trong Docker; phải kiểm tra mạng thực tế và dùng địa chỉ mà môi trường Shannon truy cập được. `fail_on: none` không chứng minh không có lỗ hổng. Mục tiêu động phải thật sự tương ứng mã nguồn/snapshot nếu muốn so sánh.

## 4. Một lượt quét nên diễn ra thế nào?

```mermaid
sequenceDiagram
    participant U as Người dùng
    participant W as Dashboard
    participant A as API và điều phối
    participant E as Các engine đã chọn
    participant I as AI triage
    participant R as Kho kết quả
    U->>W: Chọn mã nguồn, engine, AI và URL nếu dùng Shannon
    W->>A: Gửi cấu hình và nhận scan_id
    A->>R: Tạo hồ sơ lượt quét và snapshot nếu được bật
    A->>E: Chạy lần lượt từng engine với output riêng
    E->>R: Lưu trạng thái, lỗi và output gốc
    A->>I: Chuyển cảnh báo Aegis và ngữ cảnh
    I->>R: Lưu giả thuyết, bằng chứng và lỗi theo bước
    A->>R: Chuẩn hóa, liên kết và tính gate
    W->>A: Hỏi trạng thái và tải kết quả
    A-->>W: Trả kết quả đầy đủ hoặc từng phần
```

Đây là luồng **mục tiêu**: hiện trạng chưa lưu bền vững sau từng bước engine, và tiến độ API chưa chi tiết đến từng engine. Dashboard đã có thể hiện trạng thái engine sau khi có kết quả. Không hiển thị `completed` cho riêng một engine nếu parser thất bại; AI bị bỏ qua hoặc lỗi phải được ghi rõ, ngay cả khi các engine tĩnh đã chạy xong.

## 5. Ba cấu hình model không nên nhầm lẫn

| Nơi dùng | Nguồn cấu hình hiện tại | Điều cần kiểm tra |
|---|---|---|
| AgentGG | API dùng `AEGIS_LLM_BASE_URL`, `AEGIS_LLM_API_KEY`, `AEGIS_LLM_MODEL` hoặc trường yêu cầu; adapter chuyển sang biến provider AgentGG | Model được provider hỗ trợ, hạn mức, thư mục AgentGG và các tác tử thật sự được nạp. |
| Shannon | Adapter chuyển base URL/key/model sang `SHANNON_AI_*` và một số biến OpenAI | Phiên bản Shannon thực tế có hỗ trợ các biến và nhà cung cấp này hay không; chưa xác minh end-to-end. |
| AI graph Aegis | `ai/config.py`: `OPENAI_COMPATIBLE_*` hoặc `OPENAI_*`, cùng `AEGIS_MODEL_HYPOTHESIS`, `AEGIS_MODEL_AUDITOR`, `AEGIS_MODEL_SKEPTIC`, `AEGIS_MODEL_JUDGE`, `AEGIS_MODEL_FALLBACK` | Các vai trò có cấu hình hợp lệ; endpoint trả JSON phù hợp; thời gian và số lỗi từng bước. Cấu hình `AEGIS_LLM_*` của API không tự động cấu hình graph này. |

Không lưu khóa API trong báo cáo, ảnh màn hình hoặc Git. Các ngưỡng `AEGIS_MAX_TOKENS`, `AEGIS_TOKEN_BUDGET`, `AEGIS_FINDING_BUDGET_SEC` thuộc graph Aegis, không chứng minh giới hạn được tổng token của AgentGG. Theo adapter hiện tại, thời gian chờ mặc định AgentGG là 900 giây và Shannon là 600 giây; lượt thử trước từng đặt 180 giây. Giới hạn thời gian không phải giới hạn chi phí.

## 6. Mapping chức năng trên web

| Màn hình | Thông tin cần có | Nguồn | Tình trạng |
|---|---|---|---|
| Tạo lượt quét | Đường dẫn, engine, AI; URL khi chọn Shannon | Yêu cầu API | Đã có lựa chọn chính; cần bổ sung snapshot, kiểm tra điều kiện và dự báo ngân sách. |
| Tiến độ | Trạng thái từng engine, thời gian, lỗi và phần chưa chạy | `EngineResult`, sự kiện điều phối | Có trạng thái khi kết quả trả về; chưa có tiến độ chi tiết từng engine theo thời gian thực. |
| Cảnh báo | Loại, mức độ, vị trí, nguồn, trạng thái và liên kết kết quả gốc | `findings`, `provenance` | Có danh sách; cần kiểm tra toàn diện liên kết và phân biệt nguồn phụ thuộc lẫn nhau. |
| Chi tiết bằng chứng | Source → phép gán/gọi → sink, giả thuyết và bằng chứng hỗ trợ/phản bác/chưa rõ | `triage`, AST/DFG, validator | Đã có các thành phần nền; cần kiểm chứng dữ liệu hiển thị từ lượt chạy thật, không dựng đường đi giả. |
| Shannon | URL, thời điểm, báo cáo gốc, kiểm thử nào quan sát được, liên kết cảnh báo nếu đủ căn cứ | Artifact Shannon | Cần parser theo phiên bản và mẫu báo cáo thật; PoC dạng văn bản không tự chứng minh khai thác thành công. |
| Chi phí và giới hạn | Token vào/ra, thời gian, giá nếu có, phần bị cắt | Usage của từng công cụ/model | Chưa tổng hợp đầy đủ; thiếu giá thì ghi không xác định. |
| Benchmark | Dataset, cấu hình, TP/FP/FN, thời gian và chi phí | Các kết quả benchmark đã lưu | Cần bộ chạy đối chứng có cùng đầu vào; không dùng số tự quét repo làm độ chính xác. |

## 7. Thứ tự triển khai để chạy được trước

| Thứ tự | Phần việc và vị trí dự kiến | Kết quả cần kiểm tra |
|---|---|---|
| 1 | Kiểm tra điều kiện thực thi trong `backend/api.py`, `engines.py`: Node/pnpm, Docker daemon, model, phiên bản, quyền truy cập mục tiêu | Thiếu điều kiện thì báo chính xác theo từng engine; không đồng nhất có thư mục/có lệnh với sẵn sàng hoạt động. Kiểm tra kết nối model phải chủ động bật và giới hạn chi phí. |
| 2 | Lưu trạng thái, lỗi và output ngay sau từng engine; mở rộng `pipeline.py` và API | Giả lập một engine timeout: vẫn đọc được kết quả engine trước; khởi động lại tiến trình vẫn đọc được kết quả đã lưu. |
| 3 | Giới hạn AgentGG trong adapter và/hoặc cổng model: thời gian, kích thước ngữ cảnh, số tác tử, số lời gọi và token | Chạy một thư mục mẫu nhỏ; ghi token thật; thử vượt trần thì dừng có kiểm soát. Nếu provider không cung cấp usage đầy đủ thì không nhận là đã chặn chi phí cứng. |
| 4 | Thu thập mẫu báo cáo Shannon đúng phiên bản; viết parser riêng trong `engines.py` hoặc module adapter và giữ artifact gốc | Kiểm thử có finding, không finding, báo cáo lỗi/dở, định dạng lạ; không tự gắn `confirmed` chỉ vì có chuỗi PoC. Chạy thật trên ứng dụng cách ly được phép. |
| 5 | Sửa và thử graph AI trong `ai/nodes/`, `ai/llm/`, `ai_triage.py` | Một finding có đủ trạng thái theo bước, có bằng chứng hoặc lý do thiếu; model trả sai schema/timeout không làm mất cảnh báo. Đo token từng vai trò. |
| 6 | Nối các trạng thái và artifact lên `dashboard-shell.tsx`, chi tiết finding và API | Thử đầy đủ từ web đến backend: một lượt thành công và một lượt lỗi từng phần; màn hình hẹp không tràn, dữ liệu không bịa. |
| 7 | Lượt tích hợp nhỏ trên cùng mã và ứng dụng thử nghiệm | Lưu snapshot/build, cấu hình, log và output của Aegis, AgentGG, Shannon; từng bước phải có trạng thái và thời gian. Nếu thiếu một công cụ thì ghi rõ chưa đạt. |
| 8 | Benchmark sau khi đường chạy ổn định | Chạy phát hiện riêng từng engine và đối chứng triage A/B/C trên cùng tập finding; công bố cả FP, FN, lỗi thật bị ẩn, trường hợp cần xem, token và thời gian. |

Tại máy lúc rà soát có lệnh Node, npx, pnpm, Docker, Semgrep, Python và WSL; Docker daemon đã trả phiên bản. Đây chỉ là kiểm tra sơ bộ, chưa xác nhận Shannon cài đặt đúng, ứng dụng thử nghiệm truy cập được hay model hoạt động.

## 8. Điều kiện nghiệm thu và các quyết định quan trọng

Một lượt chỉ được gọi là **đã hoàn tất đầy đủ** khi tất cả công cụ được chọn thực sự chạy xong, output đọc được, các bước AI được yêu cầu có trạng thái rõ ràng và không có bước bị bỏ qua mà không giải thích. Kết quả động phải ghi rõ môi trường và không mặc định ánh xạ chính xác sang một dòng mã. Kết quả từng phần vẫn phải xem được, nhưng không được hiển thị như kết quả sạch.

Khi bắt đầu triển khai, ưu tiên một lượt nhỏ: Aegis trên thư mục mẫu → AgentGG trên cùng thư mục và giới hạn ngân sách → Shannon trên ứng dụng thử nghiệm tương ứng → AI triage trên một finding. Lưu từng đầu ra và xử lý lỗi trước khi tăng quy mô. Các kết quả trước đây và giới hạn đã quan sát được nằm trong [báo cáo tự quét](112-tu-quet-aegis-va-chay-web.md); kiến trúc nghiên cứu và hợp đồng bằng chứng chi tiết ở [tài liệu 108](108-thiet-ke-he-thong-aegis-agentgg-shannon-benchmark.md).
