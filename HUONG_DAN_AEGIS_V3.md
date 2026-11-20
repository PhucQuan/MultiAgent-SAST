# Hướng dẫn chạy Aegis v3 (quét và chấm benchmark)

Gói `aegis/` chạy bằng dòng lệnh, không cần backend riêng. Mọi bước đều chạy lại được trên máy khác.

## 1. Cài đặt (một lần)

```bash
pip install -r requirements-aegis.txt
python -m pytest tests_v3 -q
```

Bộ test không cần LLM và không cần mạng, nên chạy được ngay sau khi cài. 39 test phải qua hết.

## 2. Cấu hình LLM (một lần)

Tạo file `.env.local` ở thư mục gốc, **không commit file này**. Hỏi nhóm trưởng để lấy địa chỉ và khóa:

```
OPENAI_COMPATIBLE_BASE_URL=http://<máy chủ>:<cổng>/v1
OPENAI_COMPATIBLE_API_KEY=<khóa>
OPENAI_COMPATIBLE_MODEL=Qwen/Qwen3.8-27B-FP8
AEGIS_WORK=D:/aegis_work
```

`AEGIS_WORK` là nơi ghi bộ nhớ đệm LLM và file tạm của Semgrep. Đặt sang ổ còn nhiều chỗ trống. Có bộ nhớ đệm thì chạy lại cùng dữ liệu không tốn thêm lượt gọi LLM và cho kết quả y hệt.

## 3. Quét một thư mục

```bash
python -m aegis --mode research scan D:/duong/dan/repo --strategy S1 --config rules/semgrep-oss-full -o D:/aegis_work/ket_qua_quet
```

Ra ba file: `aegis-report.json` (đầy đủ, có biên bản lập luận), `aegis.sarif` (cảnh báo bị loại có `suppressions` kèm lý do) và `aegis-report.md`.
Các cách lọc: `S0` không lọc, `S1` một LLM, `S2` LLM có công cụ, `S3` hội đồng, `S4` hội đồng có ngưỡng, `S5` S1 trước rồi hội đồng cho ca chưa chắc (`--theta`, mặc định 0,8, chọn trên tập luyện).

## 4. Chấm OWASP Benchmark Python

Cần thư mục benchmark có `testcode/` và `expectedresults-*.csv`.

```bash
python -m aegis --mode research --workers 8 bench owasp-python --root D:/BenchmarkPython --strategies S0 S1 S5 --theta 0.8 --split test --limit 120 -o D:/aegis_work/ket_qua_benchmark
```

- Chưa có kết quả Semgrep thì lệnh tự chạy Semgrep trên `testcode/` (khoảng 1 đến 3 phút) và lưu `semgrep.sarif`. Lần sau dùng lại.
- Tập dữ liệu chia sẵn thành tập luyện và tập thi theo băm tên ca. Chỉ báo cáo trên `--split test`. Đừng chỉnh tham số trên tập thi.
- `--limit 120` lấy mẫu phân tầng theo loại lỗi. Bỏ `--limit` để chạy toàn bộ tập thi (254 cảnh báo, lâu hơn nhiều vì hội đồng cần 5 lượt gọi LLM mỗi cảnh báo).
- Kết quả: `results.md`, `results.json` và thư mục `verdicts/` (từng kết luận của từng cảnh báo).

Trên Windows có thể dùng lệnh tắt: `scripts\chay_aegis.cmd test`, `scripts\chay_aegis.cmd scan <thư mục>`, `scripts\chay_aegis.cmd bench D:\BenchmarkPython`.

## 5. Cách đọc kết quả

| Cột | Nghĩa |
|---|---|
| P | Tỉ lệ cảnh báo đúng trong số cảnh báo còn lại |
| FP-red | Tỉ lệ cảnh báo sai được loại |
| Recall-loss | Tỉ lệ lỗi thật bị loại nhầm (càng thấp càng tốt) |
| Abstain | Tỉ lệ ca chuyển cho người xem |
| Tok/finding | Token LLM mỗi cảnh báo |

Cột R (Recall) trong bảng tính trên mẫu con nên không so sánh được với Recall của cả bộ benchmark. Recall đầu cuối tính riêng: Recall của Semgrep trên tập thi nhân với (1 trừ tỉ lệ lỗi thật bị loại nhầm).

## 6. Lỗi thường gặp

- **"No space left on device" hoặc Semgrep chạy rất chậm, ra kết quả rỗng:** ổ đĩa đầy. Đặt `AEGIS_WORK` sang ổ khác.
- **"semgrep không có trong PATH":** `pip install semgrep`, rồi mở lại cửa sổ dòng lệnh.
- **Nhiều ca "LLM trả về không parse được":** mô hình dùng hết token để suy luận. Tăng `--max-tokens` (mặc định 8192).
- **Đường dẫn trên Windows:** dùng `D:/duong/dan` hoặc `D:\duong\dan`, đừng dùng kiểu `/tmp/...` của Git Bash vì Semgrep và Python bản Windows không hiểu.
