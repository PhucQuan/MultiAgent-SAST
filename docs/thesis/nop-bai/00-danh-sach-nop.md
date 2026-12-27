# Danh sách hạng mục nộp trên hệ thống quản lý đề tài

Cập nhật 26/12/2026. Mỗi tệp trong thư mục này ứng với một hạng mục trên hệ thống. Tệp đính kèm tối đa 5 MB (pdf, doc, docx, zip, ppt, pptx, xlsx).

| Hạng mục trên hệ | Hạn | Tệp | Trạng thái |
|---|---|---|---|
| Mục tiêu của đề tài | 30/12 | `01-muc-tieu.md` | GVHD đã xác nhận, không nộp lại |
| Phạm vi thực hiện của đề tài | 30/12 | `02-pham-vi.md` | GVHD đã xác nhận, không nộp lại |
| Bản cam kết sản phẩm cuối cùng và bộ metric | 30/12 | `04-cam-ket-metric.md` | GVHD đã xác nhận, không nộp lại |
| Báo cáo cuối cùng của đề tài | 31/12 09:54 | Báo cáo tiểu luận (PDF) | Cần xuất PDF dưới 5 MB |
| Bảng phân công công việc theo từng thành viên | 31/12 16:48 | `03-phan-cong.md` | Sẵn sàng |
| Link repository (Git) | 31/12 16:50 | `05-repository.md` | Sẵn sàng sau khi đẩy các commit còn ở máy |
| Nhật ký sử dụng AI | 31/12 22:32 | `06-nhat-ky-ai.md` | Cần hai thành viên điền mục 5 |
| Tài liệu SRS/SDD kèm sơ đồ | 31/12 22:33 | `07-srs-sdd.md` + `diagrams/` | Sẵn sàng |
| Phân tích tĩnh, quét secret, coding convention | 31/12 22:34 | `08-phan-tich-tinh-secret-convention.md` | Sẵn sàng |
| Kế hoạch kiểm thử, test case, độ phủ, defect | 31/12 22:34 | `09-kiem-thu.md` | Sẵn sàng |
| Pipeline, lịch sử chạy, môi trường | 31/12 22:35 | `10-pipeline-moi-truong.md` | Sẵn sàng; môi trường chỉ chạy cục bộ theo cam kết |
| Báo cáo thực nghiệm người dùng | 31/12 22:35 | `11-thuc-nghiem-nguoi-dung.md` | Chưa có dữ liệu; cần người tham gia thật |
| Danh mục tài liệu tham khảo | 31/12 22:36 | `12-tai-lieu-tham-khao.md` | Sẵn sàng |
| Minh chứng kết quả nổi bật | 31/12 22:36 | `13-ket-qua-noi-bat.md` | Sẵn sàng (CVE-2026-59344 trong Spring AI; chưa có bài báo, giải thưởng) |

## Việc nhóm phải tự làm

1. Đẩy các commit còn ở máy lên GitHub để link commit trong hồ sơ mở được.
2. Đổi khóa API của máy chủ LLM (khóa từng xuất hiện trong phiên trò chuyện với trợ lý AI).
3. Điền mục 5 của nhật ký AI (phần dùng AI trước 15/11, gồm báo cáo tuần 7).
4. Nộp lại tệp báo cáo tuần 9, 11, 12 đang bị mất trên hệ; ghi chú việc tuần 1 và 2 dùng chung tệp `BaoCaoTienDoThang9.pdf`.
5. Chạy thực nghiệm người dùng với người tham gia thật nếu kịp trước hạn; nếu không, nộp hạng mục 11 ở trạng thái hiện tại.
6. Xuất báo cáo cuối ra PDF dưới 5 MB (nén ảnh trước khi xuất).
