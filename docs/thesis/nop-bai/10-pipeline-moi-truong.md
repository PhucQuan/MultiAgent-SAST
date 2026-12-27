# Tệp cấu hình pipeline, lịch sử chạy và môi trường triển khai

## 1. Tệp cấu hình pipeline

Tệp: [`.github/workflows/ci.yml`](https://github.com/PhucQuan/MultiAgent-SAST/blob/main/.github/workflows/ci.yml). Pipeline chạy trên GitHub Actions mỗi khi đẩy mã lên `main` và khi mở pull request. Có 7 job (job `test` chạy với hai phiên bản Python):

| Job | Việc làm | Đầu ra |
|---|---|---|
| `lint` | Ruff kiểm tra quy chuẩn mã Python trong `aegis`, `tests_v3`, `scripts` | Đạt hoặc lỗi |
| `frontend` | `npm ci`, ESLint, kiểm tra kiểu TypeScript, biên dịch Next.js | Bản dựng giao diện |
| `docker-config` | Kiểm tra cú pháp `docker-compose.yml` | Đạt hoặc lỗi |
| `test (3.10)`, `test (3.12)` | Chạy `pytest tests_v3` kèm đo độ phủ | `coverage.xml` (lưu thành artifact) |
| `secret-scan` | gitleaks quét secret trên toàn bộ lịch sử commit | Đạt hoặc lỗi |
| `self-scan` | Semgrep quét chính mã nguồn của dự án | `self-scan.sarif` (artifact) |

Bước ESLint được đặt `continue-on-error` vì còn 4 lỗi đã biết ở giao diện (xem hạng mục phân tích tĩnh). Vì vậy, khi xem một lần chạy cần xem cả trạng thái của từng job, không chỉ trạng thái chung.

## 2. Lịch sử các lần chạy

Link: https://github.com/PhucQuan/MultiAgent-SAST/actions

Workflow CI chạy 28 lần từ 26/11 đến 23/12/2026: 11 lần đạt, 17 lần lỗi. Bảy lần gần nhất (lần 22 đến 28, từ 20/12 đến 23/12) đều đạt cả 7 job.

| Lần | Ngày (UTC) | Commit | Kết quả | Job lỗi |
|---|---|---|---|---|
| [1](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/45844671277) | 26/11 15:00 | 1cc6136 | Đạt | |
| [2](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/45849830590) | 26/11 15:30 | 709b838 | Lỗi | test |
| [3](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/45854802423) | 26/11 16:01 | 88c26fe | Đạt | |
| [4](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/45856148841) | 26/11 16:09 | dc18f19 | Đạt | |
| [5](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/46104225814) | 28/11 03:43 | 5605df0 | Lỗi | test |
| [6](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/46109276093) | 28/11 04:49 | 98200fd | Lỗi | test |
| [7](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/46114683670) | 28/11 06:01 | 22cb0b0 | Đạt | |
| [8](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/47741219362) | 07/12 03:16 | c36b6d7 | Lỗi | test, secret-scan |
| [9](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/47742567493) | 07/12 03:27 | e1e8ba5 | Lỗi | test |
| [10](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/47744931908) | 07/12 03:48 | d8bf026 | Lỗi | test |
| [11](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/47749493795) | 07/12 04:28 | a8ad13e | Lỗi | test |
| [12](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/47975538847) | 08/12 03:01 | 35f13c2 | Lỗi | test |
| [13](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/48563507475) | 10/12 14:04 | edb9fb4 | Lỗi | test |
| [14](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/48565751706) | 10/12 14:16 | b107f86 | Lỗi | test |
| [15](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/48719459332) | 11/12 05:16 | 874b6a7 | Lỗi | test, secret-scan, docker-config |
| [16](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/48733209032) | 11/12 07:03 | 9e63375 | Lỗi | test, docker-config |
| [17](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/49237345037) | 14/12 07:41 | d4b9dc5 | Lỗi | test, secret-scan, docker-config |
| [18](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/49253013242) | 14/12 09:19 | 84430b2 | Lỗi | test, secret-scan, docker-config |
| [19](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/50276160910) | 18/12 10:27 | cf4e846 | Lỗi | test |
| [20](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/50277500307) | 18/12 10:36 | b65a644 | Lỗi | test, lint |
| [21](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/50607012294) | 20/12 09:21 | 71e0d33 | Lỗi | test |
| [22](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/50608256595) | 20/12 09:34 | d323b59 | Đạt | |
| [23](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/50993478234) | 22/12 06:46 | 819e6d5 | Đạt | |
| [24](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/50994141419) | 22/12 06:50 | f02dba6 | Đạt | |
| [25](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/50996244076) | 22/12 07:03 | 24c5c06 | Đạt | |
| [26](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/51010240379) | 22/12 08:25 | e92cb26 | Đạt | |
| [27](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/51035938472) | 22/12 10:37 | 4ea57ac | Đạt | |
| [28](https://github.com/PhucQuan/MultiAgent-SAST/actions/runs/51261177669) | 23/12 05:58 | 1b2e493 | Đạt | |

Từ lần 15, pipeline có thêm các job `lint`, `frontend`, `docker-config` (từ 4 lên 7 job). Khi một bản `test` lỗi, bản còn lại bị hủy theo mặc định của GitHub Actions (`fail-fast`).

Các job lỗi và lần chạy hết lỗi (đối chiếu giữa lịch sử chạy và lịch sử commit):

| Job | Lỗi ở lần | Hết lỗi từ lần | Commit liên quan |
|---|---|---|---|
| `test` | 2, 5–6, 8–21 | 22 | `d323b59` "fix(ci): commit fixes with a fallback identity when git has none": máy chạy của GitHub chưa đặt tên Git nên ca kiểm thử tạo commit tự động bị lỗi; sửa bằng tên dự phòng |
| `docker-config` | 15–18 | 19 | `35efa54` viết lại `docker-compose.yml` |
| `secret-scan` | 8, 15, 17, 18 | 19 | Chưa đối chiếu được nguyên nhân từ log chi tiết; từ lần 19 trở đi gitleaks đạt trên toàn bộ lịch sử commit |
| `lint` | 20 | 21 | `55229a3` "fix(cli,ci): … lint fixes" |

Log chi tiết của từng lần xem ở link của lần chạy trong bảng trên.

Một bản ghi tĩnh của bảng trên nằm ở `minh-chung/lich-su-ci.csv`.

## 3. Môi trường triển khai

Theo bản cam kết sản phẩm đã được GVHD xác nhận, môi trường cam kết là Local (chạy cục bộ), không có URL công khai. Lý do: mỗi lượt quét cần máy chủ LLM với khóa riêng, Semgrep và Docker, nên chưa đưa lên máy chủ công khai.

Cách dựng môi trường:

```powershell
docker compose up -d
```

Lệnh này khởi động ba dịch vụ: giao diện Next.js, dịch vụ phân tích FastAPI và cơ sở dữ liệu PostgreSQL. Khóa LLM truyền bằng biến môi trường lúc chạy, không nằm trong repo. Cách khác không cần Docker là `scripts\chay_web.cmd`.

Kết quả một lượt kiểm tra trên máy cục bộ (ghi trong Phụ lục G của báo cáo cuối):
- Dịch vụ phân tích và cơ sở dữ liệu sẵn sàng sau khoảng 14 giây.
- Giao diện trả về HTTP 200 trong khoảng 0,07 giây.
- API nhận một lượt quét S0, hoàn tất sau khoảng 21 giây (đã gồm độ trễ hỏi trạng thái mỗi 3 giây) và lưu một phiên cùng một cảnh báo.

Chưa có: URL môi trường công khai và số liệu thời gian hoạt động. Khi bảo vệ, nhóm demo trực tiếp trên máy cục bộ.
