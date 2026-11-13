# Tự quét Aegis-SAST và kiểm tra web

Ngày 13/11/2026. Đây là lượt tự quét mã trong workspace, không phải kiểm toán toàn bộ hay bằng chứng sản phẩm không có lỗ hổng. Tập mã thay đổi trong lúc rà soát và không dùng snapshot cho lượt này; kết quả mô tả phiên bản đã được từng engine đọc ở thời điểm chạy.

## 1. Web đã chạy

- Backend FastAPI theo hướng dẫn của dự án: `http://127.0.0.1:8000/legacy-ui`, kiểm tra HTTP 200.
- Dashboard Next.js: `http://127.0.0.1:3000/`, kiểm tra HTTP 200.
- Hai dịch vụ được chạy trực tiếp trên máy Windows, không phải container Docker. Lúc kiểm tra, Docker không có container web Aegis đang chạy; Dockerfile tại gốc chạy CLI. Không thực hiện kiểm thử tấn công chủ động bằng Shannon trong lượt này.
- Backend được khởi động trước một số thay đổi cuối lượt; cần khởi động lại khi muốn dùng đầy đủ mã mới.
- Đã gửi lượt quét `backend` qua `POST /api/v1/scan`, nhận trạng thái `completed` và lấy được ba cảnh báo `COMMAND_INJECTION` qua API kết quả. Gate `PASS` trong lượt này dùng `fail_on=none`, không có nghĩa ba cảnh báo đã được bác bỏ.

## 2. Lượt tự quét thực tế

Lệnh chạy `scripts/self_scan.py` với engine `aegis`, gồm Semgrep cấu hình trong Aegis và các bước phân tích tiếp theo; AI chạy ở chế độ `shadow`, giới hạn tối đa hai finding mỗi khu vực. Lưu tại [self_scan_result.json](../../reports/self_scan_aegis_core_20261113/self_scan_result.json).

| Khu vực | Cảnh báo Aegis | Số tệp theo báo cáo |
|---|---:|---:|
| `aegis_sast` | 21 | 76 |
| `ai` | 0 | 75 |
| `backend` | 3 | 8 |
| `scripts` | 18 | 60 |
| `ui` | 0 | 1 |
| `apps/findings-dashboard` | 0 | 49 |
| Tổng | **42** | **269** |

Số tệp trên là số do báo cáo của lần chạy ghi; các đường đếm có thể khác nhau theo định dạng và bộ luật. Phạm vi không gồm toàn bộ dependencies, `integrations`, dữ liệu, tệp bí mật hoặc mọi cấu hình. Kết quả gồm 28 cảnh báo path traversal, 8 command injection và 6 SSRF; 34 mức medium và 8 mức high theo scanner. Chúng là **cảnh báo**, chưa phải 42 lỗ hổng đã xác nhận.

Chế độ `fail_on=none` trả `PASS` vì không đặt ngưỡng chặn, không có nghĩa là đã chứng minh an toàn. Báo cáo gốc giữ 27 `needs-review`, 14 `likely` và một `suppressed` theo code lúc quét; sau đó đã sửa một nhánh workflow để không tự ẩn finding Semgrep-bridge chỉ từ tín hiệu phòng vệ chưa được chứng minh. Đã quét lại đúng tệp có finding từng bị ẩn: finding này chuyển sang `needs-review`; chưa quét lại toàn bộ sáu khu vực sau bản sửa.

### Các mẫu đã xem tay

- Ba cảnh báo high tại `backend/orchestrator/engines.py` quanh các lệnh `subprocess.run`: mã truyền danh sách đối số và không bật `shell=True`. Điều này làm giảm cơ sở kết luận injection qua shell, nhưng vẫn cần rà quyền chọn chương trình, tham số và ranh giới đầu vào trước khi đóng cảnh báo.
- Sáu cảnh báo SSRF nằm trong hai script kiểm tra API và dùng URL `localhost:8000`; chưa thấy chúng chứng minh SSRF từ người dùng bên ngoài. Đây là nhận xét cho các vị trí cụ thể, không áp cho mọi lời gọi HTTP của dự án.
- Cảnh báo đọc tệp luật `aegis_sast/analysis/rule_engine.py` nằm tại chức năng mở tệp quy tắc. Cần lần ngược đường truyền `rules_path` và quyền của API/CLI trước khi kết luận có thể đọc tệp ngoài phạm vi.
- Các vị trí và dòng là của mã tại thời điểm quét; sau chỉnh sửa có thể dịch dòng.

Detector tích hợp của Aegis chạy riêng trên `aegis_sast` (72 tệp), `ai` (61), `backend` (8) và `scripts` (58), mỗi khu vực báo 0 finding. Không diễn giải kết quả này thành an toàn; nó cho thấy hai cấu hình có độ bao phủ và cảnh báo khác nhau.

## 3. AI và AgentGG

Trong lượt tự quét chính, sáu finding được gửi qua graph AI; cả sáu ghi `llm_failed=true` ở ít nhất một bước. Một số lượt Judge có văn bản, nhưng Auditor/Skeptic không hoàn thành đầy đủ. Chưa coi sáu lượt này là kết luận AI thành công; mode `shadow` cũng không thay trạng thái đầu ra chính.

Kiểm tra model nhỏ cho thấy có trường hợp model dùng hết token trước khi xuất nội dung và có trường hợp trả giả thuyết bằng chuỗi thay vì schema. Đã bổ sung tùy chọn `AEGIS_DISABLE_THINKING=true` cho endpoint hỗ trợ `chat_template_kwargs`, và chấp nhận giả thuyết dạng chuỗi dưới trạng thái `unknown`. Thử lại một finding vẫn có `llm_failed=true`; bước tạo giả thuyết riêng đã có một lượt trả JSON hợp lệ, nhưng chưa chứng minh toàn bộ Auditor–Skeptic–Judge ổn định. Đã thêm mã lỗi theo bước trong graph mới; cần kiểm thử lại graph thật.

AgentGG đã được gọi thật trên backend với bốn tác tử SAST, nhưng timeout sau 180 giây và chưa có báo cáo finding hoàn chỉnh. Trạng thái trung gian của lượt đó ghi khoảng 1.248.632 token đầu vào, 3.725 token đầu ra và 3 lời gọi; không có bảng giá tin cậy để suy ra chi phí. Lượt thử riêng một tệp API cũng chưa có báo cáo hoàn chỉnh. Không coi timeout hay trạng thái trung gian là kết quả sạch hoặc kết luận bảo mật. Đã giới hạn số lượt và cho phép tắt recon ở profile bốn tác tử để thử nghiệm tiếp có kiểm soát.

## 4. Các lỗi tích hợp đã sửa khi chạy thật

1. Snapshot trong thư mục Git bị bỏ qua khiến Semgrep trả 0 finding; chế độ snapshot nay yêu cầu Semgrep bỏ qua `.gitignore` và ghi số tệp thực sự, đồng thời không báo hoàn thành khi không quét tệp nào. Đã kiểm tra thật một tệp snapshot sau sửa.
2. Nếu Semgrep fallback hoặc phân tích liên tệp lỗi, enterprise ghi trạng thái một phần thay vì lặng lẽ nhận thành công.
3. Sửa AgentGG trên Windows: chạy `tsx` bằng Node nếu có, đường dẫn tác tử SAST tương đối đúng, dùng cấu hình provider qua biến môi trường và không đưa API key vào đối số tiến trình. Các thay đổi này đã được thử đến bước model thực, nhưng AgentGG chưa kết thúc thành công.
4. Sửa cấu trúc lệnh Shannon theo CLI trong mã nguồn: tách URL, đường dẫn repository và thư mục output. Parser hiện chưa chuẩn hóa được báo cáo Markdown/PDF nên nếu không có JSON finding thì ghi `partial`; chưa thực hiện pentest Shannon trong lượt này.
5. Cảnh báo Semgrep-bridge không còn bị workflow cũ ẩn chỉ vì heuristic phòng vệ; nhánh workflow cho detector khác vẫn cần rà riêng.

## 5. Việc tiếp theo

Chạy lại self-scan trên snapshot ổn định sau các bản sửa và xác minh cross-file thật sự hoàn tất; thu thập nguyên nhân lỗi theo từng bước AI; thử AgentGG trên phạm vi nhỏ hơn với ngân sách được ghi rõ. Sau đó có thể tạo môi trường web thử nghiệm cách ly để chạy Shannon mà không tác động dữ liệu của app đang dùng. Nếu cần benchmark, chấm lại tách riêng scanner, AI và tác tử ngoài, không lấy số finding trên chính repo làm điểm chính xác.
