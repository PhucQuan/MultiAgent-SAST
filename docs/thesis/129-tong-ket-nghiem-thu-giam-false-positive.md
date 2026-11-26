# 129. Tổng kết nghiệm thu: giảm báo nhầm so với SAST truyền thống

Tài liệu này dùng cho buổi nghiệm thu. Mọi số đo là kết quả **sơ bộ trên tập phát triển** của OWASP Benchmark Python (343 ca, 130 ca có lỗ hổng thật, 213 ca an toàn). Không số nào là kết quả giữ kín; xem mục 5.

## 1. Mục tiêu và ý tưởng chính

Công cụ SAST truyền thống như Semgrep so khớp mẫu mã nên báo nhiều cảnh báo sai và bỏ sót lỗi cần theo dõi luồng dữ liệu qua nhiều hàm. Aegis-SAST kết hợp bộ dò tĩnh với các bước phân tích và mô hình ngôn ngữ để **giữ độ phủ cao nhưng loại bớt cảnh báo sai**. Điểm khác biệt nằm ở bốn kỹ thuật:

1. **Đề cử tuyến bằng phân tích cấu trúc mã.** Dựng đồ thị lời gọi giữa các hàm và tệp, tìm các tuyến từ chỗ nhận dữ liệu người dùng tới điểm nguy hiểm theo từng loại lỗi, rồi xếp hạng. Bước này tìm được lỗi mà so khớp mẫu không thấy, và là nguồn của độ phủ.
2. **Phân loại có bằng chứng.** Mỗi cảnh báo được đóng gói cùng đoạn mã, lời gọi liên quan, dấu hiệu làm sạch dữ liệu và tri thức của loại lỗi. Mô hình chỉ được kết luận "báo nhầm" khi trích dẫn được bằng chứng có thật trong gói; kết luận thiếu căn cứ bị hạ thành "chưa đủ bằng chứng" và cảnh báo vẫn được giữ. Nguyên tắc: **không bao giờ loại cảnh báo chỉ vì mô hình nói vậy**.
3. **Kiểm tra đường đi bằng mã.** Khi mô hình khai đường đi của dữ liệu, một bộ kiểm tra không dùng mô hình xác minh từng chặng. Hiện chỉ dùng để bổ sung bằng chứng, chưa dùng để loại cảnh báo, vì thử loại cứng làm độ phủ rơi xuống 0,346.
4. **Hội đồng nhiều vai chọn lọc.** Với cảnh báo mô hình kém chắc chắn, nhiều vai (bên buộc tội, bên bào chữa, trọng tài) tranh luận có bằng chứng. Đây là tùy chọn; chưa có số đo riêng trong quy trình chống rò rỉ, nên không tính vào kết quả bên dưới.

## 2. Kết quả so với SAST truyền thống (tập phát triển, 0 lỗi gọi dịch vụ)

Cách chấm: một ca được coi là "bị báo" khi có cảnh báo đúng loại lỗi của ca đó, đối chiếu với nhãn chuẩn chỉ sau khi quét xong.

| Cấu hình | Báo đúng | Báo nhầm | Bỏ sót | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Semgrep, không lọc (SAST truyền thống) | 50 | 51 | 80 | 0,495 | 0,385 | 0,433 |
| Semgrep + lọc bằng mô hình | 50 | 10 | 80 | 0,833 | 0,385 | 0,526 |
| Semgrep + tuyến Python, không lọc | 130 | 117 | 0 | 0,526 | 1,000 | 0,690 |
| **Aegis: Semgrep + tuyến Python + lọc có bằng chứng** | **130** | **26** | **0** | **0,833** | **1,000** | **0,909** |

Đọc kết quả:
- **Giảm báo nhầm:** bộ lọc có bằng chứng giảm báo nhầm 80% khi lọc riêng Semgrep (51 → 10) và 78% khi lọc kết hợp (117 → 26), mà không làm mất lỗ hổng thật nào.
- **Tăng độ phủ:** tuyến từ phân tích cấu trúc nâng độ phủ từ 0,385 lên 1,000. Phần lớn độ phủ tăng đến từ nhóm băm yếu, mà Semgrep gắn nhãn loại lỗi lệch với nhãn chuẩn (CWE-327 so với CWE-328).
- **Tổng hợp:** F1 từ 0,433 lên 0,909 trên cùng tập, cùng cách chấm.

Điều kiện: cấu hình Aegis ở dòng cuối dùng cách chọn tuyến "mỗi loại lỗi trong mỗi ca" (cờ `--routes-per-cwe`), được chọn sau khi xem kết quả tập phát triển. Với cách chọn "một tuyến mỗi ca" ban đầu, F1 là 0,835 (Recall 0,838). Cả hai cách đều không đọc nhãn chuẩn khi chọn tuyến.

## 3. Phân tích lỗi còn lại (tập phát triển)

Báo nhầm tập trung ở duyệt đường dẫn (10/27 ca an toàn), XXE (4/8), XPath (4/33), XSS (4/18), LDAP (3/3). Nguyên nhân chính là các kiểu làm sạch dữ liệu mà mô hình chưa nhận ra: chuẩn hóa đường dẫn rồi kiểm tra thư mục gốc, truy vấn có tham số, danh sách giá trị cho phép, giá trị bị ghi đè ở nhánh điều kiện.

## 4. Những gì hệ thống làm được và chưa làm được

Làm được: quét thư mục mã Python, tìm cảnh báo bằng luật và tuyến, phân loại có bằng chứng, gộp cảnh báo trùng, xuất báo cáo JSON, Markdown và SARIF. Chạy thử trên ví dụ lỗi chèn lệnh nhiều tệp cho đúng 1 cảnh báo, đúng vị trí.

Chưa làm được: phân tích liên tệp chỉ có cho Python; cổng loại cảnh báo theo đường đi chưa dùng được; hội đồng nhiều vai chưa có số đo độc lập; chưa kiểm chứng trên mã thật.

## 5. Mối đe dọa tới tính hợp lệ (cần nói thẳng với hội đồng)

- **Tập thi cũ đã bị dùng để dò lỗi phương pháp.** Các số F1 0,872 và tương tự trước đây đã bị rút vì bộ chạy cũ dùng nhãn loại lỗi để chọn tuyến. Không dùng lại tập này làm đánh giá giữ kín.
- **Chọn cấu hình sau khi xem tập phát triển.** Cách chọn tuyến theo loại lỗi được chọn nhờ kết quả dev, nên số 0,909 có thể lạc quan. Chỉ số giữ kín mới có giá trị khẳng định.
- **OWASP Benchmark là mã sinh tự động**, cấu trúc lặp lại; kết quả có thể tốt hơn so với mã thật.
- **Mô hình ngôn ngữ không tất định hoàn toàn** và phụ thuộc máy chủ; hồ sơ chạy ghi mô hình, phiên bản mã và dấu vân tay dữ liệu.
- **So sánh với Semgrep dùng bộ luật của dự án**, không phải mọi bộ luật thương mại.

## 6. Việc cần làm để có kết luận khoa học vững

1. Khóa cấu hình, rồi đo **một lần** trên bộ dữ liệu chưa từng dùng: khoảng 20–30 lỗ hổng Python thật (CVE) có bản vá công khai, theo thiết kế ở tài liệu 126, kèm cặp mã trước và sau vá để đo cả báo nhầm.
2. Đo riêng hội đồng nhiều vai và bộ kiểm tra đường đi theo cặp trên tập phát triển trước khi tuyên bố đóng góp.
3. Bổ sung kiến thức về kiểu làm sạch cho duyệt đường dẫn và XPath.

## 7. Tái lập

Lệnh chấm tập phát triển: `python scripts/run_trace_e2e.py dev --benchmark-root <thư mục benchmark> --routes-per-cwe`. Lệnh in bảng theo nhóm lỗi và ghi hồ sơ cấu hình. Nếu có lỗi gọi dịch vụ, lượt chạy bị đánh dấu không hợp lệ.

## 8. Kết quả trên tập held-out test (cập nhật 26/11/2026)

Cấu hình được chọn trên tập dev theo quy tắc ghi trước khi chạy: dùng đặc tả taint theo dự án nếu F1 dev cao hơn khi không dùng. Cả hai ngôn ngữ đều thỏa (Python 0,919 → 0,932; Java 0,809 → 0,828), nên tập test chạy một lần với cấu hình có đặc tả. Cả hai lượt đều 0 lỗi gọi dịch vụ. Khoảng tin cậy 95% tính bằng bootstrap 2.000 lần.

**Python, 887 ca (322 có lỗ hổng thật):**

| Cấu hình | False positive | False negative | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| Semgrep, không lọc | 150 | 218 | 0,409 | 0,323 | 0,361 |
| Semgrep + LLM triage | 27 | 218 | 0,794 | 0,323 | 0,459 |
| Semgrep + phân tích taint, không lọc | 326 | 6 | 0,492 | 0,981 | 0,656 |
| **Aegis: taint + đặc tả theo dự án + LLM triage** | **52** | **6** | **0,859** (0,82–0,89) | **0,981** (0,97–0,99) | **0,916** (0,89–0,94) |

So với Semgrep cùng bộ luật, false positive giảm từ 150 xuống 52 (−65%) trong khi recall tăng từ 0,323 lên 0,981. LLM triage loại 84% false positive do phân tích taint sinh ra (326 → 52) và không làm mất lỗ hổng thật nào. Sáu false negative còn lại đều thuộc XPath injection.

**Java, 1.931 ca (1.005 có lỗ hổng thật):** Precision 0,741 (0,72–0,76), Recall 0,971 (0,96–0,98), F1 **0,840** (0,82–0,86). Bốn nhóm quyết bằng luật (cipher, hash, random, cookie) đúng toàn bộ. False positive tập trung ở SQL injection (117), XSS (82) và path traversal (73); false negative chủ yếu ở command injection (20 trên 79 ca thật).

**Lưu ý khi trích dẫn:**
- Tập test Python từng được dùng để phát hiện lỗi rò rỉ nhãn của bộ chạy cũ, nên kết quả Python không hoàn toàn là đánh giá giữ kín. Tập test Java chưa từng được chạy trước lượt này.
- OWASP Benchmark là mã sinh tự động; luật cho nhóm mật mã đạt 100% nhiều khả năng một phần nhờ cấu trúc lặp lại của bộ dữ liệu.
- Kiểm chứng trên lỗ hổng thật dùng tập thí điểm ở tài liệu 132.


## 9. Bảng scorecard theo chuẩn OWASP Benchmark (tập test)

Score = TPR − FPR theo từng loại lỗi, tính bằng `scripts/owasp_scorecard.py` từ `summary.json` của lượt chấm gốc.

#### OWASP Benchmark Python, tập test

| Loại lỗi | TP | FN | TN | FP | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|
| CODE_INJECTION | 14 | 0 | 21 | 4 | 100.0% | 16.0% | +84.0% |
| COMMAND_INJECTION | 9 | 0 | 5 | 0 | 100.0% | 0.0% | +100.0% |
| INSECURE_DESERIALIZATION | 12 | 0 | 25 | 2 | 100.0% | 7.4% | +92.6% |
| LDAP_INJECTION | 10 | 0 | 10 | 0 | 100.0% | 0.0% | +100.0% |
| OPEN_REDIRECT | 6 | 0 | 15 | 1 | 100.0% | 6.2% | +93.8% |
| PATH_TRAVERSAL | 48 | 0 | 57 | 19 | 100.0% | 25.0% | +75.0% |
| SECURE_COOKIE | 15 | 0 | 12 | 0 | 100.0% | 0.0% | +100.0% |
| SQL_INJECTION | 3 | 0 | 6 | 0 | 100.0% | 0.0% | +100.0% |
| TRUST_BOUNDARY | 14 | 0 | 13 | 3 | 100.0% | 18.8% | +81.2% |
| WEAK_CRYPTO | 50 | 0 | 53 | 0 | 100.0% | 0.0% | +100.0% |
| WEAK_RANDOM | 73 | 0 | 165 | 0 | 100.0% | 0.0% | +100.0% |
| XPATH_INJECTION | 37 | 6 | 90 | 12 | 86.0% | 11.8% | +74.3% |
| XSS | 19 | 0 | 31 | 9 | 100.0% | 22.5% | +77.5% |
| XXE | 6 | 0 | 10 | 2 | 100.0% | 16.7% | +83.3% |
| **Tổng** | 316 | 6 | 513 | 52 | 98.1% | 9.2% | **+88.9%** |

Precision 0.859, Recall 0.981, F1 0.916; 887 ca; Score = TPR − FPR (chuẩn OWASP).

#### OWASP Benchmark Java, tập test

| Loại lỗi | TP | FN | TN | FP | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|
| COMMAND_INJECTION | 59 | 20 | 52 | 30 | 74.7% | 36.6% | +38.1% |
| CRYPTO | 95 | 0 | 81 | 0 | 100.0% | 0.0% | +100.0% |
| LDAP_INJECTION | 22 | 0 | 6 | 17 | 100.0% | 73.9% | +26.1% |
| PATH_TRAVERSAL | 99 | 5 | 25 | 73 | 95.2% | 74.5% | +20.7% |
| SECURE_COOKIE | 22 | 0 | 23 | 0 | 100.0% | 0.0% | +100.0% |
| SQL_INJECTION | 197 | 0 | 50 | 117 | 100.0% | 70.1% | +29.9% |
| TRUST_BOUNDARY | 56 | 0 | 11 | 14 | 100.0% | 56.0% | +44.0% |
| WEAK_CRYPTO | 95 | 0 | 76 | 0 | 100.0% | 0.0% | +100.0% |
| WEAK_RANDOM | 148 | 0 | 192 | 0 | 100.0% | 0.0% | +100.0% |
| XPATH_INJECTION | 10 | 0 | 5 | 9 | 100.0% | 64.3% | +35.7% |
| XSS | 173 | 4 | 63 | 82 | 97.7% | 56.6% | +41.2% |
| **Tổng** | 976 | 29 | 584 | 342 | 97.1% | 36.9% | **+60.2%** |

Precision 0.741, Recall 0.971, F1 0.840; 1931 ca; Score = TPR − FPR (chuẩn OWASP).


**Giới hạn khi diễn giải.**
- Java đạt Score +60,2%, thấp hơn nhiều so với Python (+88,9%): các loại cần theo dõi luồng dữ liệu (SQL, path, LDAP, XSS) có FPR từ 56% đến 75%, vì phân tích Java hiện chỉ theo dõi trong phạm vi một phương thức.
- Các loại kiểm tra bằng luật (crypto, hash, random, cookie) đạt 100%; nhiều khả năng luật khớp đúng mẫu mã của benchmark nên không suy ra được cho dự án thật.
- Trên CVE thật, Aegis chỉ phát hiện 2/16 CVE Python sau triage (xem tài liệu 132), nên điểm OWASP là hiệu năng trên benchmark, không phải năng lực tổng quát.

**Kiểm tra tái lập.** Chạy lại tập test với đúng cấu hình đã khóa (không chỉnh gì): Python TP 316, FP 51, FN 6, TN 514, F1 0,917, Score +89,1% (gốc: FP 52, F1 0,916, +88,9%); Java TP 975, FP 340, FN 30, TN 586, F1 0,841, Score +60,3% (gốc: TP 976, FP 342, F1 0,840, +60,2%). Chênh lệch tối đa 2 ca, do mô hình ngôn ngữ không hoàn toàn tất định. Bảng ở trên giữ số của lượt chấm gốc. Lượt chạy lại chỉ kiểm tra tái lập, không phải đo khả năng tổng quát hóa.
