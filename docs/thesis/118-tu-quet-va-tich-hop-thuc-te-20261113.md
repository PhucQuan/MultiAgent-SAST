# Kết quả tự kiểm tra hệ thống Aegis — 13/11/2026

## Phạm vi và cách đọc

Lượt chạy dùng cây mã đang làm việc, có thay đổi chưa commit, không phải ảnh chụp bất biến. Bảy khu vực được đưa vào là `aegis_sast`, `ai`, `backend`, `scripts`, `ui`, `apps/findings-dashboard` và `tests`. Các kết quả là cảnh báo cần kiểm tra, không phải số lỗ hổng đã xác nhận. Không dùng lượt này để tính độ chính xác benchmark hay kết luận tốt hơn Semgrep.

```mermaid
flowchart LR
    A[Mã nguồn từng khu vực] --> B[Aegis: quy tắc và phân tích]
    A --> C[Semgrep: quét độc lập]
    A --> D[AgentGG: bốn tác tử SAST]
    B --> E[Chuẩn hóa và gom cảnh báo]
    C --> E
    D --> E
    E --> F[AI: Auditor, Skeptic, Judge]
    F --> G[Kết quả và trạng thái hoàn tất]
    H[Bản sao dashboard trong Docker] --> I[Shannon trong WSL và Docker]
    J[Cấu hình mô hình tương thích OpenAI] --> F
    J --> D
    J --> I
```

Shannon trong lượt này được chạy riêng trên bản sao dashboard; sơ đồ thể hiện cách các thành phần liên quan, không khẳng định toàn bộ công cụ đã hoàn tất trong một lượt điều phối duy nhất.

## Tự quét mã

| Khu vực | Aegis | Semgrep độc lập | AgentGG có giới hạn |
|---|---:|---:|---:|
| aegis_sast | Hoàn tất, 21 cảnh báo | Lỗi, vẫn thu được 2 | Chưa đủ phạm vi, 0 |
| ai | Hoàn tất, 0 | Hoàn tất, 0 | Chưa đủ phạm vi, 0 |
| backend | Hoàn tất, 3 | Hoàn tất, 0 | Chưa đủ phạm vi, 3 |
| scripts | Hoàn tất, 18 | Lỗi, vẫn thu được 4 | Chưa đủ phạm vi, 0 |
| ui | Hoàn tất, 0 | Lỗi bảng mã ở lượt chạy cũ | Không xác nhận được tệp đã quét |
| apps/findings-dashboard | Hoàn tất, 0 | Lỗi, vẫn thu được 1 | Chưa đủ phạm vi, 0 |
| tests | Chưa hoàn tất, 9 | Không phân tích được tệp | Chưa đủ phạm vi, 0 |

Tổng kết hợp có 61 mục, bao gồm kết quả từ lượt có lỗi và các cảnh báo chưa được xác minh. Một số quy tắc trong `--config auto` yêu cầu khả năng Semgrep Pro; ngoài ra xuất hiện lỗi quyền đối với tệp tạm và hết thời gian ở một số quy tắc. Không xem các kết quả thiếu là bằng chứng mã an toàn. Với khu vực `tests`, Aegis dùng phương án dự phòng vì Semgrep không hoàn tất.

AI được chạy ở chế độ quan sát, tối đa một cảnh báo cho mỗi khu vực có cảnh báo. Với `aegis_sast`, bước Judge còn lỗi định dạng; ở `backend`, `scripts` và `tests` có kết quả phân tích cần người xem. Đây không phải AI xử lý toàn bộ 61 mục. Một phép thử riêng trên một cảnh báo OWASP đã thực sự chạy đủ Auditor, Skeptic và Judge sau khi sửa cơ chế thử lại; chưa có benchmark AI đầy đủ để kết luận hiệu quả.

Lệnh chạy chính:

```powershell
python -X utf8 scripts/self_scan.py --engines aegis,semgrep,agentgg `
  --trees aegis_sast,ai,backend,scripts,ui,apps/findings-dashboard,tests `
  --ai-triage --ai-triage-limit 1 --agentgg-local-sast-only `
  --configured-llm-for-engines --agentgg-max-batches 2 `
  --agentgg-max-turns 2 --agentgg-concurrency 1 --agentgg-timeout 120 `
  --output-dir reports/self_scan_full_20261113
```

Lượt này bật chế độ quan sát và tắt suy luận mở rộng của mô hình qua biến môi trường cục bộ. AgentGG được giới hạn hai lô cho mỗi khu vực, vì vậy các lượt đó được đánh dấu chưa đủ phạm vi.

## AgentGG trên bản sao dashboard

Chạy riêng bốn tác tử SAST trên bản sao không chứa `node_modules`, không giới hạn số lô, tối đa hai lượt hội thoại mỗi tác tử và một tác tử đồng thời. Báo cáo ghi đã quét 39 tệp, mất 445,69 giây và đưa ra bốn nhận định. Công cụ tự đánh giá hai nhận định là dương tính giả; hai nhận định còn lại chưa chắc chắn, đều liên quan API không xác thực. Tên cảnh báo nói đến thực thi lệnh hoặc đọc tệp tùy ý không đồng nghĩa việc đó đã được chứng minh; chính phần xác minh của AgentGG nêu bằng chứng chưa đủ cho các khẳng định đó.

AgentGG ghi 1.763.730 token đầu vào, 17.785 token đầu ra và 70 lần gọi. Giá trị chi phí bằng 0 do công cụ không có bảng giá phù hợp, không có nghĩa lượt chạy miễn phí. Bộ điều phối có ghi tên và mã băm của các tệp kỹ năng được yêu cầu, nhưng chưa chứng minh được mô hình đã tải từng tệp.

Dashboard chưa có lớp xác thực được xác nhận cho các API quét và đọc báo cáo. Cần đánh giá ranh giới mạng, bổ sung xác thực và phân quyền trước khi triển khai cho nhiều người; không công bố cổng dashboard ra Internet như một dịch vụ tin cậy.

## Shannon và Docker

Đã khôi phục Ubuntu, xác nhận Docker trong WSL hoạt động, khởi động bản sao dashboard trong mạng Docker riêng và nhận HTTP 200. Shannon 3.5.1 không nhận tên Qwen trong danh mục mặc định; tạo cấu hình mô hình tùy chỉnh không chứa khóa đã giúp kiểm tra trước chạy thành công cả mô hình lẫn địa chỉ dashboard. Sau đó bắt đầu kiểm thử chủ động trên bản sao, không dùng tammi.vn. Lượt này hết giới hạn 900 giây khi Shannon vẫn đọc mã ở bước khảo sát đầu, chưa hoàn thành 13 bước và chưa có báo cáo cuối. Tác tử còn chạy nền được dừng sau khi hết thời gian. Kiểm tra trước chạy thành công không phải báo cáo lỗ hổng.

Bộ điều phối đã có tùy chọn chạy qua WSL trên Windows. Các biến cấu hình sau chỉ là ví dụ; tệp `models.json` phải mô tả đúng nhà cung cấp và không chứa khóa thật:

```powershell
$env:AEGIS_SHANNON_WSL_DISTRO = 'Ubuntu-24.04'
$env:AEGIS_SHANNON_WSL_USER = 'aegisscan'
$env:AEGIS_SHANNON_MODELS_CONFIG = 'C:\duong-dan\models.json'
$env:AEGIS_SHANNON_MODEL = 'ten-nha-cung-cap:ten-mo-hinh'
```

Địa chỉ ứng dụng phải thực sự truy cập được từ mạng Docker của Shannon; `localhost` trên máy chủ và trong container là hai nơi khác nhau. Đường chạy WSL mới đã được kiểm thử bằng mô phỏng, chưa có một lượt điều phối đầu-cuối thành công qua giao diện. Bộ đọc báo cáo Shannon vẫn cần hoàn thiện; nếu không chuẩn hóa được báo cáo, trạng thái phải là chưa hoàn tất, không phải không có lỗ hổng.

## Sửa đổi và kiểm chứng

- Auditor thử lại yêu cầu kết quả có cấu trúc bằng lịch sử sạch khi lần gọi sau công cụ không trả được định dạng; giới hạn số lần gọi công cụ vẫn được giữ. Đây không bảo đảm mọi mô hình luôn trả đúng cấu trúc.
- Có thể cấu hình thời gian, số lô, số lượt và mức song song AgentGG; lượt giới hạn số lô được ghi là chưa đủ phạm vi.
- Semgrep không còn làm mất trạng thái do lỗi giải mã thông báo trên Windows; báo cáo JSON hỏng vẫn là lỗi.
- Cập nhật `package-lock.json`: bản sao được kiểm tra bằng `npm ci` trong Docker Node 22, cài được 415 gói; dashboard chạy được và trả HTTP 200.
- Bộ kiểm thử sau các thay đổi: 554 đạt, 1 bỏ qua. Kiểm tra TypeScript dashboard đạt.

## Việc cần làm tiếp

1. Hoàn thiện luồng Shannon qua bộ điều phối, theo dõi tiến độ và đọc báo cáo Markdown, sau đó chạy lại đầu-cuối trên ứng dụng cách ly.
2. Bổ sung xác thực, phân quyền và giới hạn thư mục được phép quét cho API; kiểm tra riêng các cảnh báo AgentGG bằng chứng cứ cụ thể.
3. Ghim bộ quy tắc Semgrep OSS tương thích, xử lý lỗi tệp tạm và đo lại trên cùng một tập benchmark có nhãn; không trộn kết quả bị lỗi vào điểm số.
4. Đo và giới hạn token theo từng lượt, từng cảnh báo; kiểm tra lại số liệu sử dụng AI vì một số kết quả hiện ghi số token bằng 0 dù có gọi mô hình.
5. Chạy đối chứng AI không bằng chứng, AI có bằng chứng, AI có bằng chứng và validator trên cùng dữ liệu; ghi rõ độ phủ, lỗi thật bị ẩn, thời gian và chi phí thực.
