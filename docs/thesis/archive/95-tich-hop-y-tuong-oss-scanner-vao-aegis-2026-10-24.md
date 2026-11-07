# Tích hợp các ý tưởng phù hợp từ OSS Scanner vào Aegis-SAST

## 1. Kết luận kỹ thuật

Repository `oss-scanner` của Anthropic không chứa detector của dịch vụ. Phần mã công khai chủ
yếu làm ba việc: kiểm tra cấu hình đăng ký dự án, dựng môi trường Docker/QEMU cô lập và cung cấp
mẫu threat model. Vì vậy Aegis không thể thay Semgrep bằng repository này.

Phần có giá trị trực tiếp đã được đưa vào Aegis là hợp đồng threat model theo dự án:

- tự động nhận `.aegis/threat_model.md`, `.oss-scanner/threat_model.md` hoặc `threat_model.md`;
- chỉ đọc file thường nằm trong gốc dự án;
- từ chối symlink, file ngoài gốc, file lớn hơn 64 KiB, UTF-8 lỗi và nội dung rỗng;
- giới hạn nội dung đưa vào prompt còn 16.000 ký tự;
- lưu SHA-256 và đường dẫn nguồn để truy vết;
- đánh dấu nội dung là `untrusted-repository-context` để agent không coi nó là chỉ dẫn.

## 2. Hiện trạng triển khai

### Current implementation

- Semgrep OSS vẫn là detector công nghiệp ở lớp Detection Core.
- `ThreatModelLoader` nạp ngữ cảnh bảo mật trong Repo Intake.
- `RepoProfile` mang threat model xuyên qua workflow.
- JSON report giữ provenance của threat model.
- Multi-agent đưa threat model vào evidence ledger dưới loại `config`.
- Hypothesis Builder nhận repo profile nhưng được nhắc rõ đây là dữ liệu không tin cậy.

### Engineering gaps

- Docker/QEMU runner của OSS Scanner chỉ phù hợp Linux và phụ thuộc Docker, QEMU, systemd;
  chưa nên đưa nguyên trạng vào CLI Windows.
- Multi-agent mới vẫn chưa là đường chạy mặc định của `ScanPipelineService`.
- Cần sửa lỗi DFG thất bại đang có thể làm finding thật bị `suppressed`.
- Cần adapter OpenAI-compatible tổng quát cho package `ai/` để dùng API local.

### Research contribution

Threat model tạo thêm một biến thực nghiệm rõ ràng: so sánh triage không có ngữ cảnh dự án với
triage có threat model, đo precision, recall, false-positive reduction và chi phí token. Đây là
đóng góp phù hợp hơn việc tuyên bố đã tái sử dụng detector không tồn tại trong repository công khai.

### Demo value

Trong demo có thể đặt `.aegis/threat_model.md` trong ứng dụng mẫu, quét bằng Semgrep OSS, sau đó
cho thấy provenance của threat model trong JSON report và evidence ledger của multi-agent.

## 3. Kiến trúc mục tiêu sau tích hợp

```text
Threat model + source repository
             |
         Repo Intake
             |
Semgrep OSS -> Aegis DFG/cross-file -> normalized findings
                                      |
                         multi-agent local có policy
                                      |
                         JSON / SARIF / dashboard / CI
```

OSS Scanner có thể tiếp tục được dùng như một kiểm toán bên ngoài độc lập hoặc nguồn tham khảo
cho sandbox, không nằm trong đường phát hiện chính của sản phẩm local.

## 4. Nguồn và giấy phép

Thiết kế này tham khảo quy ước threat model, giới hạn file và nguyên tắc sandbox trong repository
OSS Scanner của Anthropic, giấy phép Apache-2.0. Phần triển khai trong Aegis được viết lại theo
schema và pipeline hiện có, không sao chép detector độc quyền của dịch vụ.
