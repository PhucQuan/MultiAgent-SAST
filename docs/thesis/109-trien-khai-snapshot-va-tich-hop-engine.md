# Tiến độ triển khai snapshot và tích hợp engine

Ngày 13/11/2026. Tài liệu ghi những gì đã triển khai theo thiết kế [108](108-thiet-ke-he-thong-aegis-agentgg-shannon-benchmark.md), không thay cho kết quả benchmark hay kiểm thử Shannon thực tế.

## 1. Bản sao dùng chung cho lượt quét

API `POST /api/scan` và `POST /api/v1/scan` nhận tùy chọn `use_snapshot`. Khi bật, backend tạo một bản sao riêng và đưa cùng đường dẫn bản sao cho các engine quét mã, discovery và AI triage. Manifest có hash theo tệp và thư mục, cùng hash tổng; kiểm tra được thực hiện trước/sau engine và sau các bước tiếp theo. Nếu phát hiện bản sao thay đổi, hệ thống không tiếp tục các engine sau, không áp dụng kết luận triage cho đầu ra và trả gate `INCOMPLETE`.

Ví dụ nội dung yêu cầu API, thay đường dẫn theo máy:

```json
{
  "target": "C:/du-an-cua-ban",
  "engines": ["aegis", "semgrep"],
  "use_snapshot": true,
  "ai_triage": false
}
```

`use_snapshot` mặc định là `false` để giữ tương thích; cần bật tường minh. Bản sao và đầu ra engine được đặt trong thư mục kết quả riêng, không dùng lại output của lượt snapshot trước. API trả `snapshot`, `source_version`, kết quả đã gộp và `raw_findings` trước gộp. `raw_findings` là finding đã adapter đọc và chuẩn hóa sơ bộ, **không phải** toàn bộ output nguyên bản của từng engine. Với Aegis, đường dẫn báo cáo gốc nằm trong metadata khi engine tạo được báo cáo.

### Giới hạn cần biết

- Snapshot chiếm dung lượng và thời gian sao chép, được lưu trong thư mục kết quả cùng mã nguồn; cần quản lý quyền truy cập và vòng đời dữ liệu theo môi trường triển khai.
- `.git` và chính thư mục kết quả nếu nằm trong dự án được bỏ qua và ghi trong manifest. Vì vậy đây không phải bản sao lịch sử Git; không dùng snapshot này thay cho phép quét lịch sử secrets.
- Liên kết tượng trưng, junction và tệp đặc biệt không được sao chép: quá trình báo lỗi, gate `INCOMPLETE`. Kiểm thử tạo symlink trên Windows có thể bị bỏ qua nếu tài khoản không có quyền.
- Kiểm tra hash phát hiện thay đổi tồn tại ở những thời điểm kiểm tra; nó không ngăn engine sửa rồi khôi phục tệp giữa hai lần kiểm tra. Chưa có cơ chế mount chỉ đọc hoặc vùng chạy cách ly.
- Việc sao chép nhiều tệp không phải một giao dịch atomic. Có kiểm tra kích thước và thời điểm sửa của từng tệp trong lúc chép, nhưng không chứng minh toàn bộ các tệp được lấy cùng một thời điểm. `atomic_capture` luôn ghi `false`.
- Khi tạo snapshot không thành công, một thư mục sao chép dở có thể còn trong thư mục kết quả; gate báo `INCOMPLETE`. Cần có chính sách dọn dữ liệu theo vòng đời sau này.

## 2. Mục tiêu riêng cho Shannon

`target` tiếp tục là đường dẫn mã nguồn. Nếu chọn engine `shannon`, truyền thêm `shannon_target` là URL HTTP(S) của ứng dụng đang chạy. Không đưa tên người dùng hay mật khẩu vào URL.

```json
{
  "target": "C:/du-an-cua-ban",
  "engines": ["aegis", "shannon"],
  "use_snapshot": true,
  "shannon_target": "http://127.0.0.1:3000"
}
```

Thiếu URL hợp lệ thì engine Shannon báo lỗi và gate `INCOMPLETE`; URL không còn bị đổi thành đường dẫn tệp. Đường gọi adapter và parser hiện tại vẫn cần kiểm thử với phiên bản Shannon thực tế. Trong lượt này chỉ kiểm thử sự truyền URL bằng engine giả, chưa thực hiện pentest, chưa xác nhận môi trường ứng dụng và snapshot mã tương ứng cùng một build. Chỉ chạy trên mục tiêu được phép kiểm thử.

## 3. Ghi nhận skill AgentGG

Khi adapter AgentGG chọn được catalog cục bộ và các tác tử SAST của Aegis, metadata ghi danh sách template được yêu cầu và hash các tệp hướng dẫn `.md`. Trường `loaded_by_agent_verified` vẫn là `false`: yêu cầu CLI chọn không chứng minh tác tử thực tế đã nạp hoặc tuân theo hướng dẫn. Nếu catalog chưa có, metadata không giả nhận các skill đã dùng. Chưa có kiểm thử AgentGG thực tế với model trong lượt này.

## 4. Giả thuyết SQL và evidence

`StructuredHypothesis` cho phép model chọn mã nhận định chuẩn `sql_literal_or_local_literal_with_separate_argument`. Khi nhận kết quả model, hệ thống đặt lại trạng thái kiểm chứng về `unknown` và xóa các ID bằng chứng do model tự khai. Validator chỉ liên kết kết quả với giả thuyết có cùng mã nhận định; trạng thái và ID artifact sau đó được xuất trong kết quả triage, cảnh báo gộp và ngữ cảnh Judge.

Trạng thái áp dụng cho **ý nghĩa cố định của mã nhận định**, không tự xác nhận mọi nội dung trong câu chữ tự do do model viết. Quan sát này cũng không chứng minh ứng dụng an toàn SQL hay cho phép tự ẩn cảnh báo. Những giả thuyết chưa có mã hoặc validator phù hợp vẫn là `unknown`. Cần mở rộng hợp đồng để biểu đạt source–sink, điều kiện nhánh và các nhận định liên tệp trước khi tuyên bố kiểm chứng giả thuyết tổng quát.

## 5. Việc còn lại

1. Snapshot chỉ đọc hoặc cơ chế cách ly mạnh hơn, chính sách dọn dữ liệu và xác định chính xác snapshot khi mã nguồn đổi đồng thời.
2. Khóa phiên bản engine/rule/model/skill và lưu đầy đủ đường dẫn đầu ra gốc; hợp đồng finding–giả thuyết–evidence và kiểm tra giao diện.
3. Kiểm thử AgentGG và Shannon thật trên môi trường phù hợp, xác minh cách nạp skill và phiên bản CLI.
4. Mở rộng validator SQL và ngữ cảnh DFG/call graph; xây bộ đối chứng A/B/C thực sự và chạy cùng tập có nhãn. Không lấy kết quả kiểm thử giả lập làm số benchmark.
