# 132. Dữ liệu kiểm chứng trên lỗ hổng thật (tập thí điểm)

Tập thí điểm phục vụ RQ5 của thuyết minh và giai đoạn 0 của kế hoạch 131: kiểm chứng Aegis ngoài benchmark tổng hợp. Quy tắc chọn và thay thế được viết trong script trước khi chạy hệ thống trên dữ liệu này; chưa có lượt quét nào chạy trên tập thí điểm.

## 1. Nguồn

| Nguồn | Nội dung | Ghi chú |
|---|---|---|
| [OSV PyPI](https://osv.dev) (bản tải 25/11/2026) | 27.082 advisory cho hệ sinh thái PyPI | Lọc lấy advisory GHSA chưa rút, có mã CVE, thuộc nhóm CWE web, có đúng một commit vá trên GitHub |
| [CWE-Bench-Java](https://github.com/iris-sast/iris) (kho IRIS, ICLR 2025) | 213 CVE Java trong 135 repo, có commit lỗi và commit vá | Có sẵn kết quả CodeQL và IRIS để so sánh |

Nhóm CWE web dùng khi lọc: 22, 23, 73, 77, 78, 79, 80, 89, 94, 95, 502, 601, 611, 918, 1336.

## 2. Ứng viên Python

Sau khi lọc còn **1.099 CVE** trong 473 repo (`datasets_manifest/cve_python_candidates.json`). Phân bố CWE: 22 (295), 79 (214), 918 (134), 94 (122), 502 (117), 78 (70), 601 (55), 89 (47), các nhóm khác ít hơn. Phân bố năm công bố lệch về gần đây: 452 CVE năm 2026.

## 3. Quy tắc chọn tập thí điểm

**Python, 40 CVE** (`scripts/datasets/fetch_pilot.py`):
- Hạn ngạch theo CWE: 22 (6), 79 (6), 89 (5), 78 (4), 94 (4), 502 (4), 918 (4), 77 (2), 611 (2), 601 (2), 95 (1).
- Trong mỗi CWE, khoảng một nửa công bố **trước 01/07/2025** (nhóm "old") và một nửa **từ 01/03/2026** (nhóm "new"), để đo nguy cơ mô hình đã thấy CVE trong dữ liệu huấn luyện. Thực tế được 21 "old" và 19 "new", vì một nhóm không đủ ứng viên mới.
- Xáo trộn với seed 2027; mỗi repo tối đa một CVE.
- Thay thế: CVE không tải được trên Windows thì lấy ứng viên kế tiếp cùng tầng theo thứ tự xáo trộn. Có 4 CVE bị thay vì lỗi mạng khi tải hoặc tên tệp không hợp lệ trên Windows (ví dụ thư mục `aux`), ghi trong `rejected` của manifest.

**Java, 20 CVE** (`scripts/datasets/fetch_java_pilot.py`): hạn ngạch CWE-22 (6), CWE-79 (5), CWE-94 (3), CWE-78 (3), CWE-502 (2), CWE-611 (1); seed 2027; mỗi repo tối đa một CVE; cùng quy tắc thay thế (không có CVE nào phải thay).

## 4. Nội dung tải về

Mỗi CVE có hai bản mã:
- `vulnerable`: Python là commit cha của commit vá; Java là `buggy_commit_id` của CWE-Bench-Java.
- `fixed`: commit vá (Java: commit vá cuối trong `fix_commit_ids`).

Chỉ tải hai commit đó (`git fetch --depth`), không tải lịch sử. Dữ liệu nằm ngoài kho mã, trong thư mục làm việc (`D:\aegis_work\datasets\`); kho mã chỉ chứa script và manifest. Chưa chạy hay build mã nào của các dự án này.

## 5. Cách dùng khi đánh giá (khóa trước khi chạy)

- **Recall:** quét bản `vulnerable`; tính "tìm đúng" khi có cảnh báo cùng CWE (hoặc cùng họ CWE) chạm hàm hoặc tệp nằm trong commit vá.
- **False positive:** quét bản `fixed`; báo lại đúng lỗ hổng đó (cùng CWE, cùng vị trí đã sửa) thì tính là false positive.
- **Chống ghi nhớ:** không đưa mã CVE, tên dự án hay thông điệp commit vào lời nhắc; báo cáo riêng hai nhóm "old" và "new".
- **Xác nhận thủ công:** hai thành viên đánh giá độc lập các báo cáo nằm ngoài vị trí vá; đo mức đồng thuận.
- Tập thí điểm dùng để kiểm tra quy trình và ước lượng sơ bộ. Kết luận chính cần tập lớn hơn theo kế hoạch 131.
