# Kịch bản báo cáo và nghiệm thu Aegis-SAST

## 1. Trình bày trong 10 phút

| Thời gian | Nội dung cần trình bày | Tài liệu |
|---|---|---|
| 0:00–1:00 | Bộ dò tĩnh tạo danh sách ứng viên. Người rà soát cần ngữ cảnh để biết vì sao cảnh báo xuất hiện và nên xử lý thế nào. | Mục tiêu đề tài |
| 1:00–3:00 | Sơ đồ hệ thống, từ Next.js và FastAPI đến Semgrep, phân tích tuyến, kho dữ liệu và báo cáo. Trình bày nơi có thể gọi mô hình và vì sao chế độ tĩnh chạy độc lập. | [Kiến trúc và dữ liệu](150-thiet-ke-he-thong-va-chuc-nang-aegis-sast.md) |
| 3:00–4:30 | Giải thích `Finding → EvidencePack → Verdict`. Python minh họa đường đi qua các hàm/tệp. Điều kiện bỏ cảnh báo do AI đề nghị được kiểm tra bằng mã. | [Chính sách kết luận](../../aegis/triage/policy.py) |
| 4:30–7:30 | Tạo lượt quét tĩnh trên mã mẫu. Mở chi tiết một cảnh báo, đối chiếu tệp/dòng và tải SARIF. | Các bước demo ở mục 2 |
| 7:30–9:00 | Trình bày hai bảng. OWASP đo phân loại trên mã benchmark. CVE thực đo khả năng định vị theo tệp/dòng. | Các số liệu ở mục 3 |
| 9:00–10:00 | Nêu ba giới hạn làm thay đổi kết luận. Độ sâu chưa đồng đều giữa các ngôn ngữ, kết quả CVE còn ít, và phân tích tĩnh có thể thiếu dữ kiện về đường chạy thực tế. | Các câu hỏi ở mục 4 |

**Câu mở đầu gợi ý** — “Em xây dựng một hệ thống phân tích mã nguồn tĩnh hỗ trợ người rà soát đi từ cảnh báo đến đoạn mã và đường đi dữ liệu. Em đánh giá riêng khả năng phát hiện trên benchmark và khả năng định vị lỗi trong kho mã thật.”

## 2. Demo trên Windows

Chạy từ gốc kho mã. Sau khi cài thư viện, có thể chạy luồng tĩnh khi thiếu khóa mô hình. Dùng thư mục làm việc riêng để tìm lại báo cáo của buổi trình diễn.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
npm.cmd --prefix apps/findings-dashboard ci
$env:AEGIS_WORK = Join-Path $env:TEMP 'aegis-demo-khoa-luan'
scripts\chay_web.cmd
```

1. Mở `http://localhost:3000` và chọn **New Scan → Local Folder**.
2. Dán đường dẫn tuyệt đối tới `examples/cross_file_rce`. Chọn Python, tắt AI và bắt đầu quét. Có thể lấy đường dẫn bằng `(Resolve-Path examples/cross_file_rce).Path`.
3. Mở kết quả. Chọn cảnh báo có **Taint Flow**. Đọc các vị trí nguồn, chặng chuyển tiếp và điểm sử dụng nhạy cảm. Đổi thẻ tệp để đối chiếu mã liên tệp. Trong lượt quét tĩnh, cảnh báo là ứng viên để người dùng rà soát.
4. Mở phần báo cáo hoặc nút xuất của lượt quét. Tải một tệp SARIF và một báo cáo Markdown. Chỉ ra rằng SARIF giữ vị trí phục vụ tích hợp công cụ, còn Markdown thuận tiện khi đọc và bàn giao.

Nếu cần dùng trang web gọn, chạy `python -m aegis serve` rồi mở `http://127.0.0.1:8000`. Có thể quét qua CLI để chuẩn bị trước bộ ba tệp dự phòng. Lệnh dùng bộ luật cục bộ.

```powershell
$baoCao = Join-Path $env:TEMP 'aegis-demo-cli'
python -m aegis scan examples/cross_file_rce --strategy S0 --language python --trace-routes --config rules/semgrep-oss-full -o $baoCao
Get-ChildItem $baoCao
```

Tệp dự kiến gồm `aegis-report.json`, `aegis-report.md` và `aegis.sarif`. Khi kiểm tra trước buổi báo cáo, mở từng tệp và đối chiếu cùng một cảnh báo theo CWE, đường dẫn tương đối và dòng mã.

### Nghiệm thu cục bộ ngày 17/12/2026

- FastAPI nhận lượt quét tĩnh mẫu Python, trả trạng thái hoàn thành, lưu vào lịch sử và trả một cảnh báo `CWE-78` có nguồn từ bộ đề cử tuyến. Tải được Markdown và SARIF 2.1.0 có một kết quả.
- Microsoft Edge mở được trang chi tiết của lượt quét thật, hiển thị tuyến dữ liệu và các thẻ tệp, đổi được giao diện sáng/tối.
- Bộ kiểm thử Python có 126 ca đạt và 1 ca bỏ qua.
- Giao diện qua 12/12 kiểm thử Node.js. Bản dựng Next.js thành công và còn cảnh báo Turbopack về thư mục gốc suy ra do có nhiều tệp khóa.
- Luồng nghiệm thu dùng SQLite và tắt AI. Docker Desktop chưa chạy trong phiên kiểm tra, nên chưa kiểm chứng triển khai Compose và PostgreSQL. Chưa thực hiện gọi mô hình trực tiếp hoặc mở yêu cầu hợp nhất trên GitHub cho lượt nghiệm thu này.

## 3. Số liệu để đưa vào bài trình bày

| Phép đo | Số liệu | Phạm vi diễn giải |
|---|---|---|
| OWASP Python, 887 ca | F1 0,916. Semgrep với cùng bộ luật đạt 0,361. | Lượt chạy bằng bộ chọn tuyến đã sửa. Tập Python từng được sử dụng để chẩn đoán lỗi rò rỉ nhãn của bộ chạy cũ. Gọi đây là phép đo trên tập thử nghiệm đã tiếp xúc. [Hồ sơ OWASP](129-tong-ket-nghiem-thu-giam-false-positive.md) |
| OWASP Java, 1.931 ca | F1 0,840, Precision 0,741, Recall 0,971. | Cấu hình của bộ chạy Java chuyên biệt. [Hồ sơ OWASP](129-tong-ket-nghiem-thu-giam-false-positive.md) |
| OWASP Python và Java, mẫu cân bằng 20 ca `seed=99` | Semgrep 0,500, Aegis có căn cứ 0,857, tác tử ReAct đối chứng 0,900 theo F1. | Mẫu nhỏ cho thấy hiệu quả trong cấu hình và ca đã lấy mẫu. Báo riêng với hai lượt OWASP quy mô lớn. [Kết quả gốc](../../artifacts/aegis_v3/owasp_heldout_seed99/summary.md) |
| 10 CVE công khai ở kho thật | Aegis nhiều tác tử trúng tệp 8/10, trúng vùng ±30 dòng 7/10 khi chấp nhận mọi CWE, và trúng vùng kèm CWE 3/10. | Ba tiêu chí khớp có độ chặt khác nhau. Đây là kiểm toán mù theo giao thức thực nghiệm. [Kết quả gốc](../../artifacts/aegis_v3/real_cve_vs_harness/summary.md) |
| Cùng 10 CVE, phân tích biến thể có diff | Trúng vùng và CWE 7/10; còn báo trên 6/10 bản đã vá. | Có thông tin bản vá. Báo số bản đã vá còn cảnh báo và chi phí cùng số trúng. [Kết quả gốc](../../artifacts/aegis_v3/real_cve_vs_harness/summary.md) |

Việc chấm dùng TP, FP, TN và FN theo ca benchmark. F1 là trung bình điều hòa giữa Precision và Recall. Score OWASP dùng TPR trừ FPR. Ở phép đo CVE, đơn vị là CVE/kho và độ khớp vị trí, nên trình bày bằng số ca thay vì đưa vào cùng cột F1. Các điểm từ lần chạy cũ có rò rỉ nhãn đã được rút khỏi kết luận. Số thời gian, token và lỗi lấy từ đúng hồ sơ của từng cấu hình. Danh sách trên là kết quả đã lưu, không phải số benchmark chạy lại trong lần nghiệm thu chức năng.

## 4. Câu hỏi phản biện

**Vì sao cần mô hình khi đã có Semgrep?** Semgrep quét trước để khoanh vùng. Mô hình đọc ngữ cảnh cho từng cảnh báo, có thể đề nghị giữ, cần rà soát hoặc báo nhầm. Chính sách kiểm tra trích dẫn của đề nghị loại và giữ các cảnh báo nghiêm trọng thuộc phạm vi bảo vệ.

**Có thể khẳng định đã tìm được lỗi khi thấy tuyến nguồn–đích không?** Tuyến cho thấy cách dữ liệu có thể đi theo mô hình phân tích. Để kết luận về tác động, người phân tích còn phải kiểm tra điều kiện gọi, nhánh điều khiển và biện pháp làm sạch. Khi thiếu dữ kiện, hệ thống giữ cảnh báo để rà soát.

**Kết quả trên Java và Python khác nhau ở đâu?** Python có đề cử qua hàm và tệp với giới hạn độ sâu. Java ở đường sản phẩm chủ yếu có thuật toán trong phương thức. Bộ chạy nghiên cứu Java có thể lấy thêm mã của hàm được gọi làm ngữ cảnh. Kết quả của chế độ nghiên cứu đo riêng.

**Đóng góp của khóa luận nằm ở đâu?** Quy trình đề cử ứng viên bằng phân tích tĩnh, đóng gói bằng chứng, dùng mô hình để phân loại và kiểm tra kết luận theo chính sách là phần đã triển khai. Kết quả benchmark cho biết cấu hình nào làm giảm báo nhầm hoặc tăng độ phủ trên từng tập. Thí điểm CVE giúp chỉ ra giới hạn khi mở rộng sang kho mã thật.

**Có thể đưa lên máy chủ dùng chung ngay không?** Kiến trúc hiện phù hợp minh họa đơn máy. Triển khai rộng cần đánh giá xác thực và phân quyền, cách ly kho tải lên, hàng đợi bền vững và giới hạn ngân sách mô hình. Các tham số này ảnh hưởng khả năng chịu tải và phục hồi sau sự cố.
