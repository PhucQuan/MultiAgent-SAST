# Sơ đồ kiến trúc và tiến độ

Vẽ ngày 28/11/2026 bằng hai công cụ: Archify (sơ đồ đẹp) và Floorplan (bản đồ tương tác sinh từ mã thật).

| Tệp | Nội dung | Cách xem |
|---|---|---|
| `aegis-architecture.html` (và `.svg`) | Kiến trúc hiện tại: người duyệt, bảng điều khiển, máy chủ web, pipeline, các bước đề cử tuyến, kỹ năng, bằng chứng, lọc LLM, chính sách, báo cáo | Mở bằng trình duyệt; bản `.svg` để chèn vào báo cáo |
| `aegis-features.html` (và `.svg`) | Cây tính năng kèm trạng thái: Hoàn thành, Một phần, Chưa làm | Mở bằng trình duyệt |
| `aegis-floorplan.html` | Bản đồ tương tác của mã: 90 tệp, 17 endpoint, các luồng "Một lượt quét" và "Chấm benchmark", mục Health và Recent work | Mở bằng trình duyệt, bấm Start here để xem hướng dẫn |
| `nguon/*.json` | Mô tả nguồn của hai sơ đồ Archify | Sửa rồi vẽ lại bằng Archify |

Sơ đồ Archify đã qua đủ bốn cổng kiểm tra của công cụ (hợp lệ, xuất, kiểm tra nghiêm ngặt, kiểm tra trên trình duyệt thật). Các tệp `*.finalize*.json`, `*.browser-check.json`, `*.delivery.json` là biên nhận của các lần kiểm tra đó.

Bản đồ Floorplan sinh từ một bản sao rút gọn của repo (lõi `aegis`, bảng điều khiển, script, test), bỏ thư mục playbook và mã cũ. Mục Health liệt kê các endpoint và vị trí secret nên chỉ chia sẻ cho người tin cậy.

## Phát hiện khi vẽ
- Máy chủ web không endpoint nào kiểm tra người gọi (Floorplan, 17 endpoint). Với công cụ chạy cục bộ thì chấp nhận được, nhưng không nên mở ra mạng.
- Dịch vụ quét của web cố định ngôn ngữ Python nên web chưa quét được Java.
- Trang Integrations của bảng điều khiển vẫn hiển thị lệnh gọi gói cũ `aegis_sast` đã gỡ.
