# Thiết kế hoàn thiện sản phẩm Aegis-SAST

Tài liệu này tiếp nối bản kế hoạch hoàn thiện số 137 (04/12/2026). Phần lớn hạng mục nền tảng của bản 137 đã được hiện thực: cơ sở dữ liệu cho dự án, lượt quét, nhận xét reviewer và bản vá; luồng tiến độ thời gian thực; hủy lượt quét; Auto-Fix có kiểm chứng; tích hợp CI và webhook GitHub; quản lý người dùng và token. Bản 164 tập trung vào phần còn thiếu để một nhóm phát triển có thể chạy Aegis trên kho mã của họ và tin vào kết quả: danh sách cảnh báo ngắn và đáng tin, mọi cảnh báo bị ẩn đều kiểm tra lại được, chạy được trong CI theo từng thay đổi, và chất lượng được đo liên tục.

## 1. Bốn góc nhìn

| Góc nhìn | Nội dung |
|---|---|
| **Hiện trạng triển khai** | Pipeline đa engine (Semgrep, Bandit, phân tích tuyến Python, polyglot) → kiểm tra tham số hằng → LLM triage có trích dẫn mã (từng finding cho 80 ứng viên ưu tiên, theo lô cho phần còn lại) → PoC witness và kiểm tra lại dismissal bằng thực thi trong Docker → báo cáo JSON, Markdown, SARIF. Dashboard web có Dashboard, Issues, Scans, Autonomous Agent, Source Explorer, CI/CD & Auto-PR, Reports, Team & Access, Settings. |
| **Khoảng trống kỹ thuật** | Detector còn sinh nhiều ứng viên không khai thác được; trạng thái finding chưa phân biệt "chưa được triage" với "cần người xem"; bước thực thi chỉ áp dụng được cho một phần rất nhỏ dismissal; lượt quét chạy trong tiến trình web; finding vẫn lưu ở tệp JSON; API chưa bắt buộc xác thực; chưa có cơ chế đo chất lượng liên tục. |
| **Đóng góp nghiên cứu** | Execution-grounded verification cho dismissal của LLM triage (bài báo 163), cộng với phép đo có khoảng tin cậy trên OWASP BenchmarkPython. Phần hoàn thiện sản phẩm bổ sung dữ liệu thực tế: tỷ lệ dismissal kiểm chứng được bằng thực thi trên dự án thật và nhãn của reviewer làm ground truth. |
| **Giá trị trình diễn** | Quét một dự án thật (langflow-core), danh sách mở giảm từ 2.958 xuống 241 cảnh báo, mỗi cảnh báo bị loại có trích dẫn mã, một phần được kiểm chứng bằng thực thi; reviewer gán nhãn ngay trên giao diện và hệ thống tính precision từ các nhãn đó. |

## 2. Hiện trạng đo được trên dự án thật

Nhóm quét langflow-core (2.723 tệp Python) hai lần, trước và sau khi siết mô hình sink cho CWE-89, CWE-78 và CWE-22.

| Chỉ số | Lần 21/12 | Lần 23/12 |
|---|---:|---:|
| Ứng viên sau khi gộp | 3.431 | 1.938 |
| Ứng viên được LLM đọc | 80 | 1.763 (80 từng finding + 1.683 theo lô) |
| Bị hoãn vì hết ngân sách AI | 2.906 | 0 |
| Bị loại | 473 | 1.697 |
| Còn mở (vulnerability + hotspot) | 2.958 | 241 (89 + 152) |
| LLM kết luận likely | 0 | 19 |
| Thời gian quét | 572 s | 1.112 s |
| PoC witness | không chạy | 15 tuyến, 0 xác nhận |
| Dismissal được kiểm tra lại bằng thực thi | 0 | 30 trên khoảng 1.500 |

Ba nhận xét định hướng thiết kế:

1. **Nhiễu sinh ra từ detector.** Sau khi sửa ba mô hình sink, detector vẫn đưa ra 1.938 ứng viên và LLM loại 1.697 cái. Mỗi ứng viên nhiễu tốn một phần lượt gọi LLM và thời gian; giảm nhiễu ở detector rẻ hơn và có tính quyết định hơn giảm ở triage.
2. **Nhãn trạng thái gây hiểu sai.** Lần 21/12, 2.906 ứng viên chưa hề được đọc vẫn hiện "Needs Review" với confidence 50%. Người dùng hiểu đó là kết luận của AI.
3. **Bước thực thi phủ hẹp.** Đóng góp chính của bài báo chỉ chạm tới khoảng 2% dismissal trên dự án thật. Muốn bước này có giá trị sản phẩm, độ phủ của harness phải tăng và được báo cáo như một chỉ số.

## 3. Mục tiêu và tiêu chí hoàn thành

| Mục tiêu | Tiêu chí đo được |
|---|---|
| Danh sách mở ngắn và đáng tin | Trên langflow-core: ứng viên sau gộp dưới 1.000; precision của nhóm vulnerability mở đạt từ 0,5 trở lên theo nhãn reviewer trên mẫu ngẫu nhiên |
| Mọi cảnh báo bị ẩn đều kiểm tra lại được | 100% finding bị loại có lý do thuộc một trong ba loại: bằng chứng hằng số, trích dẫn mã của LLM, kết quả thực thi; reviewer lật lại được bằng một thao tác |
| Không có trạng thái mơ hồ | Không finding nào hiện "Needs Review" khi chưa được triage; confidence chỉ hiện khi do mô hình hoặc thực thi sinh ra |
| Bước thực thi có độ phủ đo được | Báo cáo mỗi lượt quét nêu tỷ lệ dismissal được thực thi; mục tiêu từ 20% trở lên trên langflow-core cho CWE-22/78/89/94 |
| Chạy được trong CI theo thay đổi | Quét pull request chỉ phân tích tệp thay đổi và vùng gọi liên quan, hoàn tất dưới 5 phút với dự án cỡ langflow; chỉ báo finding mới so với baseline |
| Nền tảng an toàn khi triển khai chung | API bắt buộc xác thực ngoài chế độ local; webhook bắt buộc chữ ký; lượt quét chạy ở worker riêng, khởi động lại web không mất lượt quét |
| Chất lượng được đo liên tục | Mỗi thay đổi engine chạy lại bộ benchmark và chặn merge nếu mất true positive hoặc F1 giảm ngoài khoảng tin cậy |

## 4. Kiến trúc mục tiêu

```mermaid
flowchart TB
    subgraph Client["Client"]
        WEB["Web dashboard"]
        CLI["CLI / GitHub Action"]
        HOOK["Git webhook"]
    end

    subgraph API["API layer"]
        AUTH["AuthN / AuthZ<br/>(session, API token, webhook signature)"]
        REST["REST API + event stream"]
    end

    subgraph Queue["Job queue"]
        Q[("Job table + worker lease")]
    end

    subgraph Worker["Scan worker (separate process, versioned engine)"]
        DET["Multi-engine detection<br/>Semgrep · Bandit · Python route analysis · polyglot"]
        PRE["Deterministic pre-filter<br/>constant proof · sink argument model · baseline match"]
        TRI["LLM triage<br/>per-finding + batch, citation check"]
        EXE["Execution verification<br/>PoC witness · dismissal audit · harness synthesis"]
        REP["Report + SARIF"]
    end

    subgraph Store["Storage"]
        DB[("Relational DB<br/>projects · scans · findings · verdicts · labels · baselines")]
        ART[("Artifact store<br/>SARIF · logs · evidence")]
    end

    subgraph Eval["Quality loop"]
        BENCH["Benchmark suite<br/>OWASP · dismissal bench · CVE pairs"]
        LABEL["Reviewer labels<br/>stratified sample"]
        GATE["Regression gate"]
    end

    WEB --> AUTH --> REST
    CLI --> AUTH
    HOOK --> AUTH
    REST --> Q --> DET --> PRE --> TRI --> EXE --> REP
    REP --> DB
    REP --> ART
    DB --> LABEL --> GATE
    BENCH --> GATE
    GATE -. "chặn phiên bản engine kém hơn" .-> Worker
```

Ba thay đổi cấu trúc so với hiện tại:

- **Worker tách khỏi tiến trình web.** Lượt quét hiện chạy bằng luồng trong tiến trình web, nên khởi động lại web làm mất lượt đang chạy. Engine được nạp một lần lúc web khởi động, nên sửa engine không có hiệu lực nếu web không khởi động lại (lần quét 23/12 phải mở một backend riêng vì lý do này). Worker riêng nhận việc từ bảng job, ghi phiên bản engine (commit) vào từng lượt quét và có thể khởi động lại độc lập.
- **Finding là bản ghi trong cơ sở dữ liệu.** Hiện kết quả nằm trong tệp JSON theo lượt quét, chỉ nhận xét reviewer nằm trong DB. Lưu finding, verdict và nhãn thành bảng cho phép so sánh giữa các lượt quét, tính baseline và tính precision từ nhãn.
- **Vòng chất lượng là một thành phần của sản phẩm.** Benchmark, nhãn reviewer và cổng hồi quy chạy cùng mã nguồn, không phải script nghiên cứu riêng.

## 5. Vòng đời của một finding

Mô hình trạng thái hiện tại gộp nhiều tình huống khác nhau vào "needs-review". Thiết kế mới tách theo nguồn của kết luận.

```mermaid
stateDiagram-v2
    [*] --> Candidate
    Candidate --> DismissedProof: constant proof
    Candidate --> Untriaged: vượt ngân sách / AI tắt
    Candidate --> Triaged: LLM đọc
    Triaged --> DismissedCited: false positive + trích dẫn
    Triaged --> Likely: true positive + trích dẫn
    Triaged --> Undecided: abstain
    DismissedCited --> Overturned: thực thi đưa payload tới sink
    Likely --> Confirmed: PoC witness xác nhận
    Overturned --> Likely
    Untriaged --> Triaged: chạy lại triage
    DismissedProof --> HumanReview
    DismissedCited --> HumanReview
    Likely --> HumanReview
    Undecided --> HumanReview
    Confirmed --> HumanReview
    HumanReview --> TruePositive
    HumanReview --> FalsePositive
    HumanReview --> AcceptedRisk
```

Quy tắc hiển thị:

| Trạng thái | Hiện trong danh sách mở | Nhãn trên giao diện | Confidence |
|---|---|---|---|
| Confirmed | Có, đầu danh sách | Confirmed by execution | Từ PoC |
| Likely | Có | Likely | Từ LLM |
| Undecided | Có | Needs review | Từ LLM |
| Untriaged | Có, nhóm riêng | Not triaged | Không hiện |
| DismissedProof / DismissedCited | Không, có bộ lọc "Dismissed" | Dismissed + lý do | Từ LLM hoặc "proof" |
| Overturned | Có, đánh dấu nổi bật | Dismissal overturned | Từ thực thi |

Nhãn của reviewer (true positive, false positive, accepted risk) gắn với fingerprint ổn định của finding và tự áp dụng cho lượt quét sau. Lượt quét mới chỉ đẩy lên những finding chưa có nhãn hoặc có mã thay đổi tại vị trí đó.

## 6. Thiết kế từng khối

### 6.1 Detector: giảm nhiễu trước khi tốn LLM

Hiện trạng: lượt 23/12 có 651 hotspot (khớp sink nhưng không truy được nguồn) và 908 ứng viên không gán được CWE. Phân tích tuyến Python vẫn sinh tuyến cho sink mà dữ liệu nhiễm không tới được.

Thiết kế:

- **Mô hình đối số mang payload cho mọi sink.** Bản sửa ngày 23/12 áp dụng cho CWE-89, CWE-78 và CWE-22 (đối số nào thật sự mang dữ liệu nguy hiểm, câu lệnh SQLAlchemy có tham số ràng buộc, lệnh dạng list không qua shell). Mở rộng cùng cách cho CWE-94, CWE-918, CWE-601 và CWE-79.
- **Hotspot chỉ sinh khi sink có ý nghĩa độc lập.** Sink cần luồng dữ liệu (SQL, lệnh, đường dẫn) chỉ thành hotspot khi có ít nhất một đối số không phải hằng và không truy được nguồn trong giới hạn số bước gọi; sink kiểm tra tồn tại tệp chỉ báo khi có taint (đã áp dụng).
- **Phân loại vùng mã.** Migration của cơ sở dữ liệu, script tiện ích và mã chỉ chạy lúc cài đặt được gắn nhãn auxiliary; finding ở vùng này xếp sau và không tính vào điểm bảo mật của dự án.
- **Gán CWE cho mọi luật.** Ứng viên "unknown" (908 cái) không vào được bộ lọc theo CWE và không có payload cho bước thực thi. Mỗi luật Semgrep và Bandit được ánh xạ CWE trong cấu hình gói luật.
- **Cổng benchmark cho mọi thay đổi sink.** Mỗi thay đổi mô hình sink chạy lại OWASP BenchmarkPython và không được làm mất true positive nào của nhóm CWE liên quan, như cách bản sửa 23/12 đã kiểm (CWE-22 65/65, CWE-78 13/13, CWE-89 5/5).

### 6.2 LLM triage: ngân sách rõ ràng, trạng thái trung thực

- **Ngân sách theo thời gian và chi phí thay cho số finding.** Người dùng đặt giới hạn token hoặc thời gian; hệ thống ưu tiên tuyến có nguồn, rồi vulnerability, rồi hotspot. Phần vượt ngân sách mang trạng thái Untriaged, không gán confidence.
- **Triage theo lô giữ kiểm tra trích dẫn.** Giữ cơ chế hiện có: mỗi kết luận false positive phải trích dòng mã có thật, kết luận không trích dẫn hạ về Undecided.
- **Ghi đủ dữ liệu vận hành.** Mỗi lượt quét ghi số lời gọi, token, thời gian, tỷ lệ đầu ra lỗi định dạng và lỗi dịch vụ. Lỗi dịch vụ không bao giờ được tính là kết luận an toàn.
- **Tái sử dụng verdict.** Finding có cùng fingerprint và cùng nội dung mã quanh sink với lượt trước dùng lại verdict cũ, chỉ gọi LLM cho phần thay đổi. Đây là điều kiện để quét pull request dưới 5 phút.

### 6.3 Execution verification: tăng độ phủ

Hiện trạng: PoC witness chạy được 15 tuyến và kiểm tra lại 30 dismissal trong lượt 23/12, chủ yếu vì harness chỉ gọi được hàm có tham số đơn giản và không phụ thuộc vào ứng dụng đang chạy.

Thiết kế theo ba mức:

| Mức | Cách gọi hàm | Áp dụng cho |
|---|---|---|
| Hàm thuần | Gọi trực tiếp với payload ở tham số nhiễm | Hàm tiện ích, sanitizer, hàm dựng lệnh hoặc đường dẫn |
| Hàm có phụ thuộc | Tự sinh stub cho tham số kiểu đối tượng (session, request, settings) từ chú thích kiểu và cách hàm dùng chúng | Hàm xử lý yêu cầu FastAPI/Flask gọi qua dependency |
| Endpoint | Dựng ứng dụng bằng test client của framework, gửi yêu cầu HTTP với payload | Route có thể khởi tạo ứng dụng mà không cần dịch vụ ngoài |

Mỗi lượt quét báo cáo tỷ lệ dismissal được thực thi theo từng mức và lý do không thực thi được (không dựng được đối số, thiếu phụ thuộc, hết thời gian). Quy tắc một chiều giữ nguyên: thực thi chỉ khôi phục finding, không bao giờ loại finding.

### 6.4 Reviewer và nhãn làm ground truth

- **Hàng đợi gán nhãn lấy mẫu.** Ngoài danh sách mở, giao diện có chế độ "Evaluate" lấy mẫu ngẫu nhiên phân tầng: toàn bộ finding mở, cộng một mẫu cố định từ nhóm Dismissed (ví dụ 100 cái) để đo số lỗ hổng thật bị loại nhầm.
- **Hai người gán nhãn độc lập.** Hệ thống ẩn nhãn của người kia cho tới khi cả hai gán xong, tính Cohen's kappa và đưa các ca bất đồng ra thảo luận.
- **Báo cáo chất lượng theo dự án.** Từ nhãn, hệ thống tính precision của danh sách mở, tỷ lệ loại nhầm trong nhóm Dismissed kèm khoảng tin cậy bootstrap (cùng phương pháp đã dùng cho bài báo).

Khối này đồng thời giải quyết khoảng trống "case study chưa có ground truth" của bài báo.

### 6.5 Nền tảng

| Hạng mục | Hiện trạng | Thiết kế |
|---|---|---|
| Thực thi lượt quét | Luồng trong tiến trình web | Worker riêng, nhận việc qua bảng job có lease và heartbeat; job mất heartbeat được trả lại hàng đợi |
| Phiên bản engine | Không ghi | Mỗi lượt quét ghi commit engine, phiên bản gói luật, model và tham số triage |
| Lưu finding | Tệp JSON theo lượt quét | Bảng findings, verdicts, labels, baselines; tệp JSON chỉ còn là bản xuất |
| Xác thực | Có bảng user và token, API chưa kiểm | Bắt buộc token hoặc phiên đăng nhập ở mọi API khi không chạy chế độ local; phân quyền admin, analyst, viewer |
| Webhook | Kiểm chữ ký khi có biến môi trường bí mật | Bắt buộc chữ ký; từ chối webhook khi chưa cấu hình bí mật |
| Thực thi mã của người khác | Docker không mạng, chỉ đọc, giới hạn bộ nhớ | Giữ nguyên; thêm giới hạn CPU, thời gian và số tiến trình con cho mỗi harness |
| Dọn dẹp | Có dọn tệp tải lên cũ | Chính sách lưu giữ cho artifact và log theo dự án |

### 6.6 Tích hợp CI

- **Quét theo thay đổi.** Với pull request, worker phân tích tệp thay đổi cùng các hàm gọi tới và được gọi từ vùng thay đổi trong giới hạn số bước của call graph.
- **Baseline theo nhánh chính.** Kết quả trên nhánh chính là baseline; pull request chỉ báo finding mới hoặc finding có mã thay đổi.
- **Cổng chặn có cấu hình.** Chặn merge theo mức độ và trạng thái (ví dụ chỉ chặn Confirmed và Likely mức High trở lên), không chặn vì Untriaged.
- **SARIF cho GitHub Code Scanning** và bình luận tóm tắt trên pull request kèm liên kết về dashboard.

### 6.7 Vòng đo chất lượng liên tục

| Bộ kiểm tra | Chạy khi | Điều kiện đạt |
|---|---|---|
| Unit test của engine và web | Mỗi commit | Toàn bộ đạt |
| OWASP BenchmarkPython, chỉ detector | Mỗi thay đổi detector | Không mất true positive; F1 không thấp hơn cận dưới khoảng tin cậy của bản trước |
| Dismissal benchmark 63 ca | Mỗi thay đổi bước thực thi | 36/36 ca lỗi được xác nhận, 0/27 ca an toàn bị lật |
| Bộ cặp CVE (bản lỗi và bản vá) | Mỗi bản phát hành | Xác nhận đúng bản lỗi, không xác nhận bản vá |
| OWASP với LLM triage | Mỗi thay đổi lời nhắc hoặc model | Recall loss bằng 0; F1 trong khoảng tin cậy của bản trước hoặc tốt hơn |

Lượt chạy có LLM tốn token nên chạy theo lịch hoặc khi thay đổi lời nhắc, không chạy ở mọi commit.

## 7. Lộ trình

| Giai đoạn | Nội dung | Kết quả kiểm tra được |
|---|---|---|
| **G1. Trạng thái trung thực và nhãn reviewer** | Mô hình trạng thái mục 5; nhãn Untriaged; nhãn reviewer áp dụng xuyên lượt quét; chế độ Evaluate có lấy mẫu và kappa | Không còn finding "Needs Review 50%" chưa được đọc; có nhãn cho mẫu langflow-core và precision kèm khoảng tin cậy |
| **G2. Giảm nhiễu detector** | Mô hình đối số payload cho các CWE còn lại; gán CWE cho mọi luật; phân loại vùng auxiliary; cổng benchmark | Ứng viên langflow-core dưới 1.000; OWASP không mất true positive |
| **G3. Nền tảng** | Worker riêng có lease; ghi phiên bản engine; finding vào DB; bắt buộc xác thực và chữ ký webhook | Khởi động lại web giữa lượt quét không mất lượt quét; mọi API trả 401 khi thiếu token ở chế độ triển khai |
| **G4. Độ phủ thực thi** | Harness mức hàm có phụ thuộc và mức endpoint; báo cáo tỷ lệ thực thi | Tỷ lệ dismissal được thực thi trên langflow-core từ 20% trở lên cho CWE-22/78/89/94 |
| **G5. CI theo thay đổi** | Quét theo diff, baseline nhánh chính, tái sử dụng verdict, cổng chặn có cấu hình | Quét một pull request của langflow-core dưới 5 phút và chỉ báo finding mới |
| **G6. Đo liên tục** | Workflow benchmark trong CI với điều kiện đạt ở mục 6.7 | Một thay đổi làm mất true positive bị chặn tự động |

G1 đứng đầu vì chi phí thấp và sửa trực tiếp vấn đề người dùng gặp ở lần quét 21/12; nó cũng tạo ra nhãn mà G2, G4 và bài báo cần để đo. G3 cần làm trước khi cho người khác dùng chung một máy chủ.

## 8. Kịch bản trình diễn

1. Mở dashboard, chọn dự án langflow-core, bấm Run Scan với AI triage bật.
2. Theo dõi sơ đồ tiến trình: detection, constant proof, LLM triage từng finding và theo lô, PoC witness trong sandbox, dismissal audit.
3. Danh sách mở còn 241 cảnh báo; nhóm Confirmed và Likely ở đầu; nhóm Dismissed có trích dẫn mã cho từng cảnh báo.
4. Mở một finding bị loại, xem dòng mã LLM trích dẫn và kết quả thực thi (nếu có); lật lại bằng một thao tác.
5. Chuyển sang chế độ Evaluate, gán nhãn một vài finding, xem precision và khoảng tin cậy cập nhật.
6. Mở pull request trên kho thử nghiệm, xem bình luận của Aegis chỉ liệt kê finding mới.

## 9. Giới hạn của thiết kế

- Phân tích tuyến liên thủ tục và bước thực thi chỉ hỗ trợ Python; Java dừng ở mức tuyến trong phương thức, các ngôn ngữ khác chỉ dùng luật Semgrep.
- Harness mức endpoint chỉ dựng được ứng dụng không cần dịch vụ ngoài khi khởi tạo; ứng dụng phụ thuộc cơ sở dữ liệu hoặc hàng đợi thật vẫn rơi về mức hàm.
- Nhãn reviewer trên một vài dự án không đại diện cho mọi loại mã; precision báo cáo theo từng dự án, không gộp.
- Kết quả LLM thay đổi theo endpoint và phiên bản model; vòng đo liên tục phát hiện thay đổi nhưng không loại bỏ được nó.
