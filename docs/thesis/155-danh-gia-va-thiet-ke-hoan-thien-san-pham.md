# Đánh giá và thiết kế hoàn thiện sản phẩm MultiAgent-SAST

Rà soát ngày 18/12/2026 trên commit 35efa54 cộng các thay đổi chưa commit (thanh điều hướng, logo). Tài liệu này nối tiếp tài liệu 152 (rà soát 17/12) và 153. Một số điểm của 152 đã được sửa; phần dưới chỉ ghi những gì còn đúng ở thời điểm này, mỗi điểm có vị trí trong mã để kiểm tra lại.

## 1. Kết luận ngắn

Sản phẩm đã chạy trọn luồng: nhận mã → quét → thẩm định → xem luồng taint → sinh bản vá → xuất SARIF, và có agent tự trị. Đủ để bảo vệ như một nguyên mẫu chạy trên máy của một người.

Để gọi là sản phẩm hoàn thiện (nhiều người dùng, chạy trên máy chủ chung, gắn vào CI thật), còn thiếu ba thứ theo thứ tự quan trọng:

1. **Xác thực và phân quyền.** Hiện API không kiểm tra danh tính ở bất kỳ endpoint nào. Màn hình Team & Access lưu người dùng, vai trò và token nhưng không có chỗ nào dùng chúng để chặn yêu cầu. Với một công cụ bảo mật, đây là lỗ hổng phải đóng trước tiên.
2. **Kết quả dùng được trên kho thật.** Trên OWASP rất tốt (F1 0,916), nhưng trên kho thật thì giới hạn 80 ứng viên làm rơi phần lớn lỗi đúng (9/16 có ứng viên đúng, chỉ 2/16 được thẩm định và giữ), và trung bình 25,9 cảnh báo mỗi kho. CI cũng chưa có chế độ "chỉ báo lỗi mới trong Pull Request" nên sẽ rất ồn.
3. **Làm đúng góp ý buổi 11/12.** Trực quan hóa tiến trình bằng node (bấm node xem log, xong thì xanh) và tự chỉnh model, ngân sách theo kích thước kho.

## 2. Hiện trạng: phần đã ổn

| Phần | Trạng thái | Bằng chứng |
|---|---|---|
| Pipeline quét S0/S1, chính sách trích dẫn, fail-open | Chạy, có kiểm thử | `aegis/triage/policy.py`, 136 ca pytest, độ phủ 81,2% |
| Truy vết Python liên tệp, Java trong phương thức | Chạy | Hình 5.4, OWASP Python/Java |
| Agent tự trị, Knowledge Graph, RunChat, lưu phiên | Chạy | Hình 5.5, 5.6 |
| Bản vá + cổng cú pháp/mẫu, commit nhánh cục bộ | Chạy | Hình 5.7, VCNAPP 9/9 |
| Docker Compose 3 container, có Git trong image, volume `/data` | Chạy | `docker-smoke.log` 18/12 |
| Mẫu GitHub Actions cài Aegis vào `.aegis-tool`, tải SARIF | Đã sửa so với 152 | `aegis/ci/gitbot.py:164-224` |
| Trạng thái quét thiếu bộ dò, vượt ngân sách AI | Đã ghi vào `health.reasons` | `aegis/web/scan_service.py:154-158, 284` |

## 3. Khoảng trống còn lại

### 3.1 P0 – Bảo mật của chính sản phẩm (chặn mọi việc triển khai chung)

| # | Vấn đề | Vị trí | Hậu quả |
|---|---|---|---|
| S1 | Không endpoint nào kiểm tra danh tính. Token API được tạo và băm SHA-256 nhưng không có hàm nào tra cứu `token_hash` để xác thực. | `aegis/web/server.py:1400-1421`; `aegis/db/models.py:112` | Ai gọi được cổng 8000 đều làm được mọi việc: quét, đọc mã, tạo admin, cấp token, áp bản vá. |
| S2 | Vai trò `admin/analyst/developer/viewer` chỉ được kiểm tra là chuỗi hợp lệ khi lưu, không được dùng để chặn thao tác. | `server.py:1344, 1367` | Màn hình Team & Access đang là "trang trí". |
| S3 | Quét theo đường dẫn nhận bất kỳ thư mục nào tiến trình đọc được. | `server.py:300-308` (`_target`) | Kết hợp S1: đọc được mã/tệp ngoài dự án qua Source Explorer. |
| S4 | Webhook GitHub chấp nhận mọi yêu cầu khi chưa đặt `AEGIS_WEBHOOK_SECRET` (fail-open). | `aegis/ci/gitbot.py:15-16` | Người ngoài kích hoạt quét tùy ý. Tiểu luận Chương 7 nói "sai chữ ký bị từ chối 401" — chỉ đúng khi đã đặt secret, cần ghi rõ. |
| S5 | Không giới hạn số lượt quét chạy cùng lúc. | `server.py` (luồng nền, không có semaphore) | Gửi nhiều yêu cầu là làm treo máy chủ. |

### 3.2 P1 – Chất lượng kết quả trên kho thật

| # | Vấn đề | Vị trí / số liệu | Hướng xử lý |
|---|---|---|---|
| Q1 | Ngân sách AI cố định 80 ứng viên, cắt theo thứ tự mức nghiêm trọng rồi vị trí. | `scan_service.py:104, 204` ; CVE 9/16 → 2/16 | Ngân sách theo kích thước kho + xếp hạng ứng viên tốt hơn (mục 4.3). |
| Q2 | Ồn: 25,9 finding/kho; 6/10 bản đã vá vẫn còn cảnh báo gần chỗ vá. | Bảng 6.6 | Gộp cảnh báo cùng sink/cùng root cause thành một "issue"; ẩn ứng viên mức thấp chưa thẩm định khỏi mặc định. |
| Q3 | CI quét cả kho mỗi lần, không so với nhánh gốc. | Không có chế độ diff trong `aegis/ci` | Chế độ PR: chỉ báo finding mới so với lần quét main gần nhất (mục 4.4). |
| Q4 | Fingerprint phụ thuộc số dòng nên quyết định duyệt mất khi mã dịch dòng. | `server.py:181` | Fingerprint theo (tệp, rule/CWE, hàm bao quanh, đoạn mã đã chuẩn hóa). |
| Q5 | Kho trộn Python + Java chỉ truy vết một ngôn ngữ. | `scan_service.py:105` | Chạy truy vết cho mọi ngôn ngữ có hỗ trợ, chia ngân sách theo tỉ lệ. |

### 3.3 P2 – Góp ý buổi 11/12 chưa làm xong

| # | Góp ý | Hiện trạng |
|---|---|---|
| U1 | Trực quan hóa tiến trình bằng node, bấm node xem log, xong thì xanh. | Màn hình quét có cây giai đoạn dạng danh sách dọc, bấm để lọc log (`scan-console.tsx`). Agent có Knowledge Graph và Exploration Lineage. Chưa có đồ thị tiến trình dạng node có trạng thái màu. `@xyflow/react` đã có sẵn trong dự án. |
| U2 | Điều chỉnh model theo độ lớn bài toán. | Agent dùng cùng `max_steps=14`, cùng model cho mọi kho. |

### 3.4 P3 – Mở rộng phân tích và bằng chứng (làm sau)

- Java liên thủ tục (ít nhất 1–2 chặng qua phương thức trong cùng lớp/gói).
- Cổng bản vá chạy kiểm thử của dự án đích trong container cô lập.
- Phân trang/giới hạn bộ nhớ khi kho rất lớn; nâng cấp lược đồ CSDL (Alembic) thay cho `create_all`.
- Bằng chứng còn thiếu cho tiểu luận: URL GitHub Actions, UAT/SUS, chạy Claude Code khi có credit.

## 4. Thiết kế chi tiết các hạng mục nên làm

### 4.1 Xác thực và phân quyền (S1–S5)

**Mục tiêu:** mọi yêu cầu tới `/api/v1/*` (trừ `/status` và webhook) phải có danh tính; mọi thao tác ghi phải đúng vai trò.

**Cách làm:**

- Hai kiểu danh tính:
  - Người dùng giao diện: đăng nhập bằng email + mật khẩu (băm bằng `argon2`/`bcrypt`), nhận cookie phiên `HttpOnly; SameSite=Lax` ký bằng `AEGIS_SESSION_SECRET`.
  - Máy (CI, script): header `Authorization: Bearer aegis_<prefix>_<secret>`; tra `token_hash` trong bảng `api_tokens`, kiểm `revoked_at`, cập nhật `last_used_at`.
- Một dependency FastAPI `current_principal()` dùng cho mọi router; `require(role)` cho từng endpoint.
- Ma trận quyền:

| Thao tác | viewer | developer | analyst | admin |
|---|---|---|---|---|
| Xem dashboard, finding, báo cáo | ✓ | ✓ | ✓ | ✓ |
| Tạo lượt quét, chạy agent | | ✓ | ✓ | ✓ |
| Ghi quyết định TP/FP | | | ✓ | ✓ |
| Sinh/duyệt bản vá, mở PR | | ✓ (sinh) | ✓ (duyệt) | ✓ |
| Quản lý người dùng, token, CI | | | | ✓ |

- Quét theo đường dẫn: chỉ cho phép thư mục nằm dưới `AEGIS_ALLOWED_ROOTS` (mặc định chỉ thư mục upload và workspace); trả 403 nếu ngoài.
- Webhook: nếu chưa đặt secret thì trả 503 "webhook chưa được cấu hình" thay vì chấp nhận.
- Giới hạn đồng thời: `AEGIS_MAX_CONCURRENT_SCANS` (mặc định 2) bằng semaphore; vượt thì xếp `queued`.
- Chế độ chạy một mình: `AEGIS_AUTH=off` chỉ được phép khi máy chủ bind `127.0.0.1`, để giữ trải nghiệm demo hiện tại.
- Audit log: ghi đúng người thực hiện thay cho chuỗi cố định `"admin"` (hiện `server.py:1361, 1420, 1428`).

**Nghiệm thu (pytest):** không có token → 401; viewer tạo quét → 403; token đã thu hồi → 401; path `/etc` → 403; webhook không secret → 503; 3 quét cùng lúc với giới hạn 2 → cái thứ ba `queued`.

**Ước lượng:** 2–3 ngày, phần lớn là kiểm thử và màn hình đăng nhập.

### 4.2 Đồ thị tiến trình dạng node (U1)

**Mục tiêu:** đúng góp ý của thầy — nhìn vào là biết hệ thống đang ở bước nào, bấm vào bước nào thì xem log bước đó, bước xong thì xanh, lỗi thì đỏ.

**Dữ liệu:** dùng lại luồng sự kiện SSE đã có. Mỗi sự kiện đã có `stage`; bổ sung `node_id`, `parent_id`, `status` (`pending/running/done/failed/skipped`), `started_at`, `finished_at`, `tokens`.

- Pipeline quét: node cố định theo 7 bước của Hình 4.3; bước 3 tách nhánh con theo bộ dò (Semgrep, taint Python, taint Java, IaC/secret); bước 6 có node con theo lô thẩm định (vd. "AI 40/80").
- Agent tự trị: mỗi intent của Planner là một node, nối theo thứ tự; Investigator sinh node con cho từng ứng viên với nhãn kết quả (confirmed/likely/needs-review/dismissed).

**Giao diện:** component `ProcessGraph` dùng `@xyflow/react` (đã cài), bố cục từ trái sang phải.

- Màu: xám (chờ), xanh dương nhấp nháy (đang chạy), xanh lá (xong), đỏ (lỗi), vàng (bỏ qua/vượt ngân sách).
- Mỗi node ghi tên bước, thời gian, số ứng viên hoặc số token.
- Bấm node → panel bên phải hiện log đã lọc theo `node_id` (tận dụng bộ lọc trong `scan-console.tsx`).
- Đặt ở màn hình Scans (thay cây dọc, giữ cây dọc làm chế độ thu gọn) và tab mới "Process" ở Autonomous Agent.

**Nghiệm thu:** chạy quét `cross_file_rce`, ảnh chụp đồ thị lúc đang chạy và lúc xong; tắt Semgrep để thấy node đỏ; giới hạn AI = 2 để thấy node vàng. Kiểm thử hợp đồng: SSE luôn có `node_id` và `status`.

**Ước lượng:** 2 ngày. Giá trị demo cao nhất trong danh sách.

**Trạng thái (18/12/2026): đã làm, chưa commit.** Khác với thiết kế ở trên:

- Mỗi sự kiện chỉ thêm trường `node`; trạng thái node do giao diện suy ra từ thứ tự sự kiện, mức log và trạng thái lượt quét, nên backend không phải theo dõi thêm. Lượt quét cũ không có `node` được ánh xạ lại theo `stage` và nội dung thông điệp.
- Pipeline quét được vẽ thành chuỗi dọc 8 node (intake → profile → Semgrep + taint → secrets/IaC → merge → evidence → triage → report), vì các bước này chạy tuần tự chứ không song song. Phần vượt ngân sách AI là nhánh phụ màu vàng cạnh node triage.
- Agent tự trị: đồ thị dựng hoàn toàn ở giao diện từ nhật ký bước đã lưu, nên các run cũ cũng xem được. Tool call, cập nhật đồ thị tri thức và dispatch được gắn vào intent đã sinh ra chúng.
- Chưa có số token theo node, vì sự kiện hiện chưa mang thông tin token.
- Đã kiểm chứng: quét `cross_file_rce` lúc đang chạy và lúc xong; mở run agent có 31 bước; bấm node để lọc log. Bộ test web có thêm kiểm tra rằng mọi sự kiện pipeline đều mang `node` (25/25 test đạt).

### 4.3 Ngân sách và model theo kích thước kho (Q1, U2)

**Mục tiêu:** kho nhỏ thì nhanh và rẻ, kho lớn thì không bỏ rơi lỗi đúng vì cắt cứng ở 80.

**Thiết kế:**

- Sau bước lập hồ sơ, tính `size_class` từ số tệp mã và số ứng viên:
  - S (< 50 tệp, < 60 ứng viên): thẩm định hết, model nhỏ, agent tối đa 8 bước.
  - M (< 500 tệp): ngân sách 150, agent 14 bước.
  - L: ngân sách 300, chia lô; ứng viên High/Critical dùng model mạnh, còn lại dùng model nhỏ; agent 20 bước.
- Xếp hạng ứng viên trước khi cắt ngân sách bằng điểm: mức nghiêm trọng + có tuyến taint đủ source→sink + gần điểm vào web + số bộ dò cùng báo − nằm trong thư mục test/vendor. Thay cho thứ tự hiện tại (mức nghiêm trọng, vị trí).
- Cấu hình bằng `AEGIS_MODEL_SMALL`, `AEGIS_MODEL_LARGE`; nếu chỉ có một model thì dùng chung.
- Ghi `size_class`, ngân sách, model đã dùng vào `health` và báo cáo.

**Nghiệm thu:** chạy lại 16 CVE thí điểm, mục tiêu chuyển từ 2/16 lên ít nhất 5/16 "được thẩm định và giữ", số token mỗi kho được báo cáo. Đây cũng là một thí nghiệm có thể đưa vào bài báo.

**Ước lượng:** 2 ngày code + 1 ngày chạy lại CVE.

### 4.4 Chế độ Pull Request: chỉ báo lỗi mới (Q3, Q4)

**Mục tiêu:** khi gắn vào CI, mỗi PR chỉ nhận những cảnh báo do chính PR đó tạo ra.

**Thiết kế:**

- Fingerprint ổn định: băm (đường dẫn, CWE/rule, tên hàm bao quanh, dòng mã sink đã bỏ khoảng trắng). Giữ fingerprint cũ làm khóa phụ để không mất quyết định đã lưu.
- CLI: `aegis scan --baseline <sarif|scan_id> --changed-files <list>`; chỉ chạy truy vết trên tệp thay đổi và các tệp gọi tới chúng (lấy từ call graph), sau đó lọc ra finding có fingerprint chưa có trong baseline.
- Mẫu GitHub Actions: lấy SARIF của lần quét main gần nhất làm baseline; job fail nếu có finding mới mức High/Critical chưa có quyết định.
- Giao diện: cột "New in this PR" và bộ lọc tương ứng ở Issues.

**Nghiệm thu:** kho thử có commit thêm một lỗi SQLi → chỉ 1 finding mới; commit chỉ dời dòng → 0 finding mới và quyết định cũ vẫn còn.

**Ước lượng:** 3 ngày.

### 4.5 Gộp cảnh báo thành issue (Q2)

- Gộp các finding cùng sink (cùng tệp, cùng dòng sink) và cùng CWE thành một issue, liệt kê các tuyến/nguồn bên trong.
- Mặc định danh sách Issues chỉ hiện: đã xác nhận, likely, needs-review mức ≥ Medium. Ứng viên mức thấp chưa thẩm định để ở tab riêng.
- Đo lại trên 10 kho CVE: số issue mỗi kho, tỉ lệ chạm đúng không được giảm.

**Ước lượng:** 1–2 ngày.

## 5. Lộ trình đề xuất

| Đợt | Nội dung | Thời gian | Giá trị |
|---|---|---|---|
| 1 | 4.2 Đồ thị tiến trình node | 2 ngày | Làm đúng góp ý của thầy, demo đẹp nhất |
| 2 | 4.1 Xác thực, phân quyền, giới hạn quét, webhook | 2–3 ngày | Đóng lỗ hổng nghiêm trọng nhất; Team & Access thành chức năng thật |
| 3 | 4.3 Ngân sách/model theo kích thước + chạy lại CVE | 3 ngày | Làm đúng góp ý thứ hai; có số liệu mới cho tiểu luận/bài báo |
| 4 | 4.5 Gộp issue, 4.4 chế độ PR | 4–5 ngày | Dùng được thật trong CI |
| 5 | P3: Java liên thủ tục, cổng bản vá chạy test, Alembic | theo thời gian còn lại | Nghiên cứu, độ bền |

Song song (không cần code): chụp URL GitHub Actions, tổ chức buổi UAT 5–10 người theo Chương 8, chạy Claude Code khi tài khoản có credit.

## 6. Không nên làm lúc này

- Thêm tác tử mới hoặc thêm ngôn ngữ chỉ có luật: không làm kết quả tốt hơn, chỉ thêm chỗ có thể lỗi.
- Đổi sang hàng đợi ngoài (Redis/Celery) trước khi có xác thực và giới hạn đồng thời: chưa cần với quy mô hiện tại.
- Tự động mở PR không qua người duyệt: cổng bản vá chưa chạy kiểm thử dự án.

## 7. Liên hệ với tiểu luận

- Đoạn về secret và webhook ở Chương 7 nên thêm câu: chữ ký HMAC chỉ được kiểm khi đã đặt secret; khi chưa đặt, bản hiện tại chấp nhận yêu cầu (đã ghi vào hướng phát triển).
- Phần hạn chế ở Chương 9 nên thêm: API chưa có xác thực; Team & Access mới lưu dữ liệu, chưa áp quyền.
- Nếu làm xong đợt 1 và 3 trước hạn nộp: thêm một hình đồ thị tiến trình vào Chương 5 và một dòng kết quả CVE mới vào Bảng 6.6.
