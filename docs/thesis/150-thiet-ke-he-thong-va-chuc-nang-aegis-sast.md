# Thiết kế hệ thống và chức năng Aegis-SAST v3

## 1. Mục tiêu và tác nhân

Aegis-SAST hỗ trợ đọc mã nguồn, phát hiện dấu hiệu lỗi bảo mật, gom bằng chứng để người phân tích ưu tiên xử lý và xuất báo cáo. Sản phẩm khóa luận là nguyên mẫu chạy cục bộ với giao diện web và dòng lệnh. Phạm vi nghiên cứu tập trung vào việc kết hợp bộ dò tĩnh, đề cử tuyến dữ liệu và mô hình ngôn ngữ để phân loại cảnh báo.

| Tác nhân | Nhu cầu | Điểm vào |
|---|---|---|
| Lập trình viên | Quét mã trước khi tích hợp, xem vị trí lỗi và hướng sửa | CLI, trang New Scan |
| Người rà soát bảo mật | Lọc, kiểm tra đoạn mã và tuyến dữ liệu, ghi quyết định, xuất báo cáo | Bảng điều khiển, API |
| Nhà nghiên cứu | So sánh cấu hình trên tập đã gán nhãn, đo sai số và chi phí | Các bộ chạy trong `scripts/`, hồ sơ trong `artifacts/aegis_v3/` |
| Hệ thống CI | Gửi sự kiện hoặc nhận báo cáo cho quy trình tích hợp | Webhook GitHub, mẫu quy trình, SARIF |

Các vai trò trên mô tả mục đích sử dụng. Cơ chế cưỡng chế quyền theo vai trò là yêu cầu khi đưa hệ thống ra môi trường nhiều người dùng.

## 2. Kiến trúc và triển khai

```mermaid
flowchart LR
    U["Người dùng"] --> UI["Bảng điều khiển Next.js"]
    U --> CLI["Dòng lệnh Python"]
    UI -->|"HTTP JSON, SSE"| API["API FastAPI"]
    API --> JOB["Luồng nền trong tiến trình"]
    JOB --> CORE["Bộ quét Web và Pipeline"]
    CLI --> CORE
    SRC["Thư mục, ZIP, Git hoặc đoạn mã"] --> CORE
    CORE --> SG["Semgrep, phân tích tuyến và bộ dò bổ trợ"]
    SG --> IR["Cảnh báo, bằng chứng, kết luận"]
    IR -. "Phân loại tùy chọn" .-> LLM["Dịch vụ mô hình ngôn ngữ"]
    IR --> REP["JSON, Markdown, SARIF"]
    API --> DB[("SQLite mặc định hoặc PostgreSQL theo cấu hình")]
    JOB --> FS[("Thư mục làm việc và báo cáo")]
    REP --> FS
```

| Thành phần | Trách nhiệm và liên kết mã nguồn |
|---|---|
| Next.js | Tạo lượt quét, nhận tiến độ, thích nghi dữ liệu API, xem cảnh báo và tải báo cáo. [Mã giao diện](../../apps/findings-dashboard/src) |
| FastAPI | Kiểm tra đầu vào, quản lý lượt quét và lịch sử, cung cấp API và trang web gọn. [Máy chủ](../../aegis/web/server.py) |
| Quét qua web | Nhận diện ngôn ngữ, chọn bộ luật theo hồ sơ, kết hợp Semgrep và bộ dò bổ trợ, ưu tiên cảnh báo theo mức nghiêm trọng. Khi bật AI, mặc định chuyển tối đa 80 cảnh báo vào triage. Các cảnh báo vượt ngân sách được giữ để rà soát. [Dịch vụ quét](../../aegis/web/scan_service.py) |
| CLI và lõi | CLI chọn luật và chiến lược qua tham số. `Pipeline` phát hiện, chuẩn hóa, gộp trùng, tạo bằng chứng, áp chính sách phân loại. CLI truyền luật bổ sung `--rules` vào cấu hình Semgrep. [CLI](../../aegis/cli.py), [Pipeline](../../aegis/pipeline.py) |
| Phân tích tuyến | Python có đồ thị lời gọi và đề cử tuyến giới hạn qua hàm, tệp. Java dùng Tree-sitter để trích tuyến và nhận diện mẫu trong phương thức. Bộ chạy nghiên cứu Java có thể lấy thêm ngữ cảnh hàm được gọi. Các ngôn ngữ khác chủ yếu dựa trên luật Semgrep và bộ dò bổ trợ. [Phân tích tuyến](../../aegis/trace) |
| Triage | Đọc mã và bằng chứng, ghi nhãn cùng lý do. Với kết luận AI đề nghị bỏ cảnh báo trong chế độ sản phẩm, chính sách yêu cầu căn cứ đạt điều kiện. Lỗi phân loại dẫn đến giữ lại để rà soát. [Chính sách](../../aegis/triage/policy.py) |
| Lưu trữ | SQLAlchemy lưu dự án, trạng thái, đánh giá và bản vá. Báo cáo hoàn chỉnh và dữ liệu phiên có thêm bản lưu trên đĩa. [Kho dữ liệu](../../aegis/db/store.py), [Xuất báo cáo](../../aegis/report.py) |

Máy trình diễn chạy FastAPI trên `127.0.0.1:8000`, Next.js trên cổng 3000 và SQLite trong thư mục làm việc. Trang FastAPI gọn dùng được khi máy thiếu Node.js. Kho mã có cấu hình Docker Compose với PostgreSQL và Redis. Trong mã quét web hiện tại, tiến trình FastAPI tạo luồng nền trực tiếp, Redis chưa làm hàng đợi tác vụ.

## 3. Trình tự quét và xử lý lỗi

```mermaid
sequenceDiagram
    actor U as Người dùng
    participant W as Next.js
    participant A as FastAPI
    participant P as Bộ quét
    participant S as CSDL và tệp
    U->>W: Chọn nguồn mã và cấu hình
    W->>A: POST /api/v1/scan
    A->>S: Lưu lượt quét và trạng thái queued
    A-->>W: Trả scan_id
    A->>P: Phân tích trong luồng nền
    W->>A: Mở luồng SSE
    P-->>A: Tiến độ và thống kê
    A-->>W: Sự kiện trạng thái
    P->>S: Lưu báo cáo và completed
    W->>A: Yêu cầu findings và tệp xuất
    A-->>W: Kết quả theo scan_id
```

- Lượt quét đi từ `queued` sang `running`, sau đó kết thúc ở `completed`, `failed` hoặc `cancelled`. Hủy có hiệu lực tại các điểm kiểm tra trong luồng nền. API kết quả trả 409 khi lượt quét chưa hoàn thành.
- Web gọi các điểm vào `scan`, `scan/upload`, `scan/git`, `scan/snippet` dưới tiền tố `/api/v1`. Theo dõi qua `scan/{sid}/stream` và `scan/{sid}/status`. Lấy JSON qua `results`, tải Markdown hoặc SARIF qua `export/markdown` và `export/sarif`.
- Khi thiếu hoặc lỗi một bộ dò, lõi có thể tiếp tục bằng phần còn lại. Vì vậy, khi kết quả ít hoặc bằng 0, cần đọc số tệp, nguồn cảnh báo và trạng thái bỏ qua trước khi diễn giải.
- Đề cử tuyến tạo ứng viên kèm vị trí nguồn, chặng và điểm sử dụng nhạy cảm trong phạm vi phân tích. Một tuyến hợp lệ hỗ trợ rà soát bằng mã. Mức độ có thể khai thác thực tế còn phụ thuộc đường thực thi và điều kiện của ứng dụng.

## 4. Mô hình dữ liệu

```mermaid
erDiagram
    PROJECT ||--o{ SCAN : "khóa ngoại project_id"
    PROJECT ||--o| CI_INTEGRATION : "tham chiếu project_id"
    SCAN ||--o{ REMEDIATION_PATCH : "tham chiếu scan_id"
    SCAN ||--o{ FINDING_REPORT : "chứa trong JSON"
    FINDING_REPORT }o--o| REVIEW_DISPOSITION : "liên kết bằng fingerprint"
```

| Đối tượng | Thông tin chính |
|---|---|
| `ProjectRow`, `ScanRow` | Nguồn dự án, mã lượt quét, cấu hình, trạng thái, thời gian, tiến độ, tóm tắt và lỗi |
| `Finding`, `EvidencePack`, `Verdict` | Luật, CWE, tệp/dòng, mức nghiêm trọng, đoạn mã, kết luận, lý do và độ tin cậy. Finding được xuất trong báo cáo, không có bảng ORM riêng. |
| `ReviewDispositionRow` | Dấu vân tay cảnh báo, quyết định, ghi chú và thời điểm cập nhật |
| `RemediationPatchRow` | Cảnh báo được sửa, unified diff, trạng thái thẩm định, liên kết Git khi có |
| `CiIntegrationRow` | Kho GitHub, thiết lập gợi ý sửa và mở yêu cầu hợp nhất |
| `UserRow`, `ApiTokenRow`, `AuditLogRow` | Người dùng, băm mã truy cập và nhật ký thao tác. Việc có bảng lưu chưa chứng minh API đã áp quyền theo vai trò. |

Tên, quan hệ và kiểu trường đối chiếu tại [mô hình ORM](../../aegis/db/models.py) và [mô hình dữ liệu lõi](../../aegis/ir/models.py).

## 5. Danh mục chức năng và phạm vi nghiệm thu

| Chức năng | Hiện trạng | Điều kiện hoặc giới hạn |
|---|---|---|
| Nhận mã và quét tĩnh | Luồng chính qua CLI và web. Web nhận thư mục, ZIP, Git và đoạn mã. | Thư mục phải nằm trên máy chạy bộ quét. Git cần kết nối và công cụ phù hợp. |
| Xem lịch sử và cảnh báo | Danh sách dự án, lượt quét, chi tiết mã và tuyến; phân loại thủ công theo dấu vân tay. | Độ đầy đủ của bằng chứng phụ thuộc bộ dò, cấu hình và ngôn ngữ. |
| Xuất báo cáo | JSON, Markdown, SARIF 2.1.0. | Tương thích với trình tiêu thụ CI bên ngoài cần xác nhận riêng. |
| Phân loại AI và hỏi đáp | Triage S1 trên web; CLI có các chiến lược khác, gồm hội đồng và phân loại nhiều tầng. Web có API hỏi đáp theo ngữ cảnh. | Cần máy chủ mô hình tương thích và cấu hình truy cập. Lượt quét tĩnh dùng được khi tắt AI. |
| Đề xuất sửa và tích hợp CI | Có tạo bản vá, bước kiểm tra, xuất diff, cấu hình tích hợp và webhook. | Trình diễn qua xem bản vá và trạng thái kiểm tra. Quy trình tự động trên GitHub cần quyền và cấu hình riêng. |
| Điều phối nhiều tác tử | Nhánh tùy chọn có lập kế hoạch, đồ thị mã, sổ theo dõi vùng đã rà và lưu phiên. | Chi phí và độ phủ thay đổi theo mô hình, ngân sách và kích thước kho. |
| Phân tích biến thể từ bản vá | Nhánh nghiên cứu với chữ ký rút từ diff và cơ chế so khớp ứng viên Python, Java, PHP. | Có thêm thông tin đầu vào từ bản vá. Kết quả được báo riêng với quét mù. |
| Quản trị và triển khai | Có giao diện, API lưu người dùng, mã truy cập và lịch sử thao tác. | Chỉ dùng bản trình diễn trong môi trường cục bộ, có kiểm soát. Cần bổ sung xác thực, cưỡng chế quyền và cách ly tác vụ trước khi triển khai công khai. |

## 6. Quyết định thiết kế và giới hạn kỹ thuật

- **Giữ bằng chứng cùng cảnh báo.** Người đọc lần ngược được từ kết luận đến mã. Mã nguồn và đầu ra mô hình là dữ liệu đầu vào cần kiểm tra. Bật AI có thể gửi đoạn mã đến máy chủ mô hình.
- **Dùng chung quy tắc và kiểu dữ liệu.** CLI và web dùng chung lõi, nhưng chọn bộ dò, chiến lược và phạm vi khác nhau. Bộ chạy benchmark còn cố định cách lấy tuyến và cách khớp nhãn. Khi so sánh phải ghi cụ thể đường chạy và cấu hình.
- **Ưu tiên triển khai đơn máy cho khóa luận.** Luồng nền và SQLite giúp cài đặt gọn. Hàng đợi bền vững, khôi phục sau khi dừng máy, giới hạn tài nguyên và giám sát tải là bước tiếp theo cho triển khai nhiều người dùng. Chưa có số đo tải để cam kết thông lượng.
- **Báo riêng phép đo sản phẩm và phép đo nghiên cứu.** Kiểm thử chức năng kiểm tra hệ thống chạy đúng hợp đồng. Benchmark kiểm tra khả năng phát hiện và phân loại trên dữ liệu có nhãn. [Kịch bản báo cáo và bảng số liệu](151-kich-ban-bao-cao-va-nghiem-thu.md)
