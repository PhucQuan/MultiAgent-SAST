# Nhiều engine SAST chạy song song và tool gọi SAST cho agent

Ngày: 22/12/2026.

## 1. Vì sao

Một engine SAST không bao giờ phủ hết. Mỗi bộ luật mạnh ở một nhóm lỗi và bỏ sót nhóm khác. Thay vì phụ thuộc một mình Semgrep, Aegis chạy thêm engine thứ hai song song và gộp kết quả trước khi triage. Mục tiêu đúng với yêu cầu: tăng độ phủ ở tầng phát hiện, rồi để tầng AI + kiểm chứng bằng thực thi lọc false positive phía sau.

## 2. Tầng phát hiện đa engine

Tầng detect đã có sẵn một trừu tượng detector: mỗi engine có một tên, một hàm chạy nhận thư mục trả về danh sách finding, và một ngoại lệ "backend không khả dụng" để bỏ qua êm khi công cụ chưa cài. Nhờ vậy thêm engine mới không phải sửa pipeline.

Các engine hiện có:
- **Semgrep** — engine chính, đa ngôn ngữ, chạy bộ luật đóng gói theo ngôn ngữ.
- **Bandit** — engine thứ hai cho Python (giấy phép Apache-2.0), chạy song song khi mã là Python. Bandit soi AST Python, bắt tốt những thứ bộ luật Semgrep hay bỏ: subprocess với shell, hash yếu, mật khẩu ghi cứng, bind mọi giao diện, `assert` trong production.
- **Phân tích tuyến nguồn–đích** dựa trên call graph tree-sitter (liên tệp cho Python, trong một method cho Java).
- **Bộ quét polyglot** cho secret và tệp hạ tầng.
- **CodeQL** — đã tích hợp nhưng ở dạng tùy chọn, làm backend truy vấn cho Hunt agent (bật bằng `--hunt`). Không bật mặc định vì cần tải CLI nặng, phải build database tốn RAM, và giấy phép chỉ cho nghiên cứu/OSS.

Finding từ mọi engine được **gộp trùng theo bộ ba (tệp, dòng, CWE)**, rồi đi qua đúng một đường chuẩn hóa, phân tầng, triage và kiểm chứng. Hai engine báo cùng một lỗi thì không bị đếm hai lần; chỉ phần một engine tìm ra mà engine kia bỏ sót mới làm tăng độ phủ.

### Số liệu đo được

Quét cây mã glances (bản lỗi của GHSA-73wf-9vmv-5pv9) bằng Semgrep + Bandit:

- Semgrep: 136 finding; Bandit: 32 finding.
- Sau khi gộp trùng theo dòng, phần **chỉ Bandit tìm ra** gồm: CWE-78 (lệnh hệ thống) ×6, CWE-89 (SQL) ×2, CWE-605 (bind mọi giao diện) ×2, CWE-259 (mật khẩu ghi cứng) ×7, cùng một số CWE-703.

Nghĩa là engine thứ hai bổ sung thật, không chỉ lặp lại Semgrep. Thiếu Bandit thì engine tự bỏ qua, lượt quét vẫn chạy với các engine còn lại và được ghi là quét thiếu.

## 3. Tool gọi SAST cho agent

Agent triage (và biến thể phản biện cho tuyến đã chứng minh) vốn có sẵn vài tool đọc mã: đọc đoạn, cắt lát theo dòng ảnh hưởng, tìm nơi gọi hàm, lấy thân hàm, grep. Nay thêm một tool **gọi một engine SAST khác (Bandit) trên đúng một tệp** để lấy ý kiến độc lập. Khi model nghi ngờ một cảnh báo, thay vì chỉ đọc code, nó có thể hỏi một bộ luật khác rồi đưa kết quả vào bằng chứng và trích dẫn.

Nguyên tắc giữ nguyên: tool chỉ cung cấp thêm bằng chứng, còn verdict vẫn phải trích dẫn ref có trong bằng chứng (kể cả bằng chứng từ tool), và bước kiểm chứng bằng thực thi vẫn là lưới an toàn cuối cùng. Tool chặn đường dẫn ra ngoài thư mục quét.

## 4. Giới hạn

- Bandit là engine Python. Các ngôn ngữ khác vẫn chỉ có Semgrep (và polyglot khớp mẫu), đúng như giới hạn đã nêu ở các tài liệu trước.
- CodeQL mạnh hơn về phân tích luồng liên thủ tục nhưng nặng; để nó ở dạng opt-in là lựa chọn cân nhắc tài nguyên, không phải thiếu sót.
- Gộp trùng hiện theo (tệp, dòng, CWE). Hai engine báo cùng một lỗi nhưng lệch dòng hoặc lệch nhãn CWE có thể lọt qua thành hai mục; triage phía sau thường dọn phần này.

## 5. Minh chứng

- Engine Bandit: `aegis/detect/bandit.py`; nối vào pipeline ở `aegis/pipeline.py`; test ở `tests_v3/test_bandit.py`.
- Tool SAST cho agent: hành động `sast` trong `aegis/triage/strategies/agent_tools.py`.
- Chạy lại nhanh: `python -X utf8 -c "from aegis.detect.bandit import BanditDetector; print(len(BanditDetector().run('<thư mục python>')))"`.
