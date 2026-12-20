# Bộ công cụ thực nghiệm người dùng

Thư mục này chỉ chứa công cụ, chưa chứa dữ liệu. Dữ liệu phải đến từ người tham gia thật; tệp `ghi-du-lieu.csv` và phiếu đã ký được thêm vào sau mỗi buổi.

| Tệp | Dùng để |
|---|---|
| `tao-du-an-mau.py` | Tạo hai bộ mã mẫu (mỗi bộ 12 ca OWASP Python thuộc tập test: 6 lỗ hổng thật, 6 báo nhầm) và tệp đáp án |
| `mau-ghi-du-lieu.csv` | Mẫu bảng ghi số liệu; chép thành `ghi-du-lieu.csv` rồi điền |
| `phan-tich.py` | Tính thời gian, số phân loại sai, điểm SUS theo từng điều kiện, in ra bảng Markdown |

## 1. Thiết kế

- **Người tham gia:** ít nhất 5 người, tốt nhất 6–8, biết đọc Python, không thuộc nhóm làm đề tài. Ẩn danh bằng mã U1, U2…
- **Hai điều kiện:**
  - A: danh sách cảnh báo thô của Semgrep (tệp SARIF hoặc trang kết quả khi tắt triage);
  - B: giao diện Aegis đầy đủ (evidence, verdict của AI, đường đi taint).
- **Hai bộ mã:** mỗi người làm điều kiện A trên một bộ và điều kiện B trên bộ còn lại, nên không gặp lại ca nào hai lần.
- **Đổi thứ tự (counterbalancing):** chia đều bốn kiểu sau để thứ tự và độ khó của bộ không làm lệch kết quả.

  | Kiểu | Lượt 1 | Lượt 2 |
  |---|---|---|
  | 1 | A trên bộ 1 | B trên bộ 2 |
  | 2 | B trên bộ 1 | A trên bộ 2 |
  | 3 | A trên bộ 2 | B trên bộ 1 |
  | 4 | B trên bộ 2 | A trên bộ 1 |

## 2. Chuẩn bị (một lần)

```powershell
python -I -X utf8 tao-du-an-mau.py D:/BenchmarkPython D:/aegis_study
```

- Nén `bo-1` và `bo-2` thành zip để tải lên giao diện.
- Quét trước cả hai bộ ở điều kiện A để có sẵn danh sách thô.
- **Không** để `dap-an.csv` trên màn hình người tham gia.
- Chuẩn bị đồng hồ bấm giờ và bản in phiếu đồng ý tham gia.

## 3. Kịch bản một buổi (khoảng 35 phút)

1. **Giới thiệu (3 phút).** Đọc nguyên văn: "Đây là buổi đánh giá công cụ, không phải đánh giá bạn. Bạn có thể dừng bất cứ lúc nào. Bọn mình chỉ ghi thời gian và câu trả lời, không ghi tên." Người tham gia ký phiếu đồng ý.
2. **Làm quen (2 phút).** Cho xem giao diện với một dự án khác (ví dụ `examples/cross_file_rce`). Không giải thích ca nào trong bộ thật.
3. **Lượt 1, rồi lượt 2.** Mỗi lượt gồm ba tác vụ:
   - **T1.** Tải zip lên và chạy quét (với điều kiện A: mở danh sách đã quét sẵn). Bấm giờ từ lúc bắt đầu đến khi thấy danh sách kết quả.
   - **T2.** Với 12 ca, ghi "thật" hay "nhầm". Bấm giờ đến khi người tham gia nói xong. Ghi câu trả lời theo dạng `BenchmarkTest00189=real;BenchmarkTest00268=fp;…`.
   - **T3.** Chọn một lỗ hổng mà người tham gia cho là thật, mô tả cách sửa, rồi xuất báo cáo SARIF. Bấm giờ.
   - Trong lúc làm, đếm **lỗi thao tác**: bấm nhầm, hỏi "chức năng X ở đâu", phải quay lại màn hình trước.
4. **Phiếu SUS (3 phút).** Phát phiếu ở mục 4 cho điều kiện B. Nếu đủ thời gian, phát cả cho điều kiện A.
5. **Câu hỏi mở (3 phút).**
   - "Điều gì khiến bạn tin hoặc không tin một kết luận của công cụ?"
   - "Chỗ nào làm bạn mất thời gian nhất?"

   Ghi gần nguyên văn vào cột `notes`.

Người điều phối không gợi ý đáp án, không giải thích cảnh báo. Khi người tham gia hỏi thì chỉ trả lời: "Bạn cứ làm theo cách bạn nghĩ."

## 4. Phiếu SUS (System Usability Scale, Brooke 1996)

Thang điểm 1 = rất không đồng ý, 5 = rất đồng ý.

1. Tôi nghĩ tôi sẽ muốn dùng hệ thống này thường xuyên.
2. Tôi thấy hệ thống phức tạp một cách không cần thiết.
3. Tôi thấy hệ thống dễ dùng.
4. Tôi nghĩ tôi cần người kỹ thuật hỗ trợ mới dùng được hệ thống này.
5. Tôi thấy các chức năng của hệ thống được gắn kết hợp lý.
6. Tôi thấy hệ thống có quá nhiều chỗ không nhất quán.
7. Tôi nghĩ hầu hết mọi người sẽ học dùng hệ thống này rất nhanh.
8. Tôi thấy hệ thống rất rườm rà, khó thao tác.
9. Tôi thấy tự tin khi dùng hệ thống.
10. Tôi phải học nhiều thứ trước khi dùng được hệ thống này.

Cách tính điểm nằm trong `phan-tich.py`: câu lẻ lấy (điểm − 1), câu chẵn lấy (5 − điểm), cộng lại rồi nhân 2,5, ra thang 0–100.

## 5. Sau buổi

```powershell
python -I -X utf8 phan-tich.py ghi-du-lieu.csv D:/aegis_study/dap-an.csv
```

- Dán bảng kết quả vào hạng mục 11 của hồ sơ nộp bài.
- Lưu phiếu đã ký (ảnh chụp hoặc bản scan) làm minh chứng, che tên nếu cần.
- Với mỗi phản hồi dẫn tới thay đổi trong sản phẩm, ghi một dòng gồm: phản hồi, thay đổi đã làm, link commit.

## 6. Cách báo cáo trung thực

- Báo đủ số người. Ai bỏ dở thì ghi rõ, không loại âm thầm.
- Với 5–8 người, chỉ mô tả xu hướng (trung bình ± độ lệch chuẩn). Không viết "có ý nghĩa thống kê".
- Nếu điều kiện B không tốt hơn A ở một chỉ số nào đó, vẫn ghi đúng như vậy kèm nhận xét của người dùng. Hội đồng tin số liệu có cả mặt xấu hơn số liệu toàn mặt tốt.
