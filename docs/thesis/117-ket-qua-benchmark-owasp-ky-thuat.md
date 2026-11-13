# Kết quả benchmark kỹ thuật OWASP Python

Ngày 13/11/2026. Commit mã: 493e09b. Bộ dữ liệu OWASP Benchmark Python gồm 1.230 ca; nhãn được đọc từ expectedresults-0.1.csv.
- SHA-256 tệp nhãn: `0c5ae0f9a8cdcb49549c459a25651cc058c7b17d621fc064ade2bd942dad80b8`.
- Snapshot: `verified`; số tệp `1230`; hash `sha256:f4f3ca8ca21120c5cf1254201c54497f267718c9ca1ba32206b138c6e13f9d6f`. Snapshot không atomic.
- Aegis: `completed`, 143.46 giây; số tệp `1230`.
- Gate: `INCOMPLETE: ai_triage`; AI mode `shadow`; số finding đưa qua AI `1`, lỗi LLM `1`, bị gate AI bỏ qua `0`.
- Cấu hình: chỉ chọn engine Aegis, AI shadow tối đa 1 finding, một worker; Aegis enterprise sử dụng Semgrep bridge. Không chạy AgentGG hoặc Shannon.
- Trước sửa rule ID: TP=171, FP=201, FN=281; sau sửa là các số trong bảng dưới. Đây là hai lần quét khác nhau trên cùng bộ dữ liệu, không phải AI đối chứng.
- Lỗi theo bước AI: hypothesis_builder: structured_output_failed, judge: structured_output_failed. Trước đó lỗi chuyển đổi ngôn ngữ đã được sửa và kiểm tra lại.
- Ca thử Semgrep đối chứng ba rule trùng ID: tùy chọn cũ trả 0 finding; dùng ID theo đường dẫn trả 1 finding trên cùng một tệp. Hai lần quét đầy đủ có 37 TP WEAK_HASH chênh lệch; cần kiểm thử trên dữ liệu khác trước khi tổng quát hóa.
- Đây là phép đo trên ca–họ có nhãn, không phải xác nhận lỗ hổng thực tế. Không được coi cảnh báo ngoài họ là FP chắc chắn.

## Kết quả trong nhóm có nhãn

TP=208, FP=201, FN=244, precision=0.5086, recall=0.4602, F1=0.4832; ngoài nhóm chưa có nhãn=535.

| Họ lỗi | Ca dương | TP | FP trong nhóm | FN | Ngoài nhóm chưa có nhãn |
|---|---:|---:|---:|---:|---:|
| CODE_INJECTION | 20 | 20 | 33 | 0 | 0 |
| COMMAND_INJECTION | 13 | 13 | 7 | 0 | 0 |
| INSECURE_COOKIE | 24 | 24 | 15 | 0 | 81 |
| INSECURE_DESERIALIZATION | 18 | 18 | 12 | 0 | 0 |
| LDAP_INJECTION | 16 | 4 | 2 | 12 | 0 |
| OPEN_REDIRECT | 13 | 7 | 4 | 6 | 0 |
| PATH_TRAVERSAL | 65 | 34 | 49 | 31 | 280 |
| SQL_INJECTION | 5 | 5 | 0 | 0 | 0 |
| TRUST_BOUNDARY | 18 | 0 | 0 | 18 | 0 |
| WEAK_HASH | 71 | 54 | 0 | 17 | 0 |
| WEAK_RANDOMNESS | 99 | 0 | 0 | 99 | 0 |
| XPATH_INJECTION | 51 | 13 | 38 | 38 | 0 |
| XSS | 31 | 8 | 21 | 23 | 117 |
| XXE | 8 | 8 | 20 | 0 | 57 |

Chế độ AI shadow không thay đổi kết quả đầu ra chính; không dùng lượt một finding này để kết luận hiệu quả AI. Artifact thô trong reports/ bị Git bỏ qua; tóm tắt này có thể đưa lên Git.

Lệnh chạy:

```powershell
$env:AEGIS_FINDING_BUDGET_SEC='60'
$env:AEGIS_TIMEOUT_SEC='20'
$env:AEGIS_MAX_RETRIES='1'
$env:AEGIS_AI_MODE='shadow'
python -X utf8 scripts/run_enterprise_owasp_full.py --target D:/BenchmarkPython/testcode --expected-results D:/BenchmarkPython/expectedresults-0.1.csv --output-dir reports/benchmark/ky_thuat_sau_sua_20261113 --engines aegis --ai-limit 1 --workers 1
```
