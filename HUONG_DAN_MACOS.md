# Hướng dẫn cài và quét dự án trên macOS

Hướng dẫn này dành cho máy Mac. Làm lần lượt phần Aegis, sau đó cài AgentGG. Shannon là bước riêng, chỉ cần khi muốn kiểm thử ứng dụng đang chạy.

**Nhánh cần dùng:** `codex/aegis-integration-report-20261113`. Đây là nhánh có dashboard chọn Aegis, Semgrep, AgentGG và Shannon. Không dùng `main` nếu muốn thử đúng bản tích hợp này.

**Đã kiểm tra ngày 14/11/2026 trên Windows:** cài phụ thuộc dashboard bằng `npm ci`, chạy web và API, quét tệp mẫu qua API thành công; cài AgentGG theo đúng thư mục và bước build bên dưới, sau đó chạy thử với mô hình trên 5 tệp. Lượt AgentGG này cố ý giới hạn 1 lô nên chỉ kiểm tra tích hợp, không phải quét toàn bộ. **Chưa trực tiếp thử hướng dẫn trên macOS.** Shannon mới kiểm tra kết nối thành công trong lượt trước; lượt quét 15 phút chưa ra báo cáo cuối.

> Chỉ quét mã nguồn và kiểm thử ứng dụng mà bạn sở hữu hoặc được phép kiểm tra. Shannon có thể tương tác với ứng dụng; dùng môi trường thử nghiệm, không dùng dữ liệu thật.

## 1. Cài công cụ cần thiết

Mở **Terminal** và kiểm tra:

```bash
git --version
python3.12 --version
node --version
npm --version
```

- Nếu thiếu Git, làm theo hướng dẫn cài Command Line Tools của macOS.
- Nếu thiếu Python 3.12, tải từ [python.org](https://www.python.org/downloads/).
- Cài [Node.js](https://nodejs.org/) phiên bản **22 trở lên**. AgentGG cần Node.js 20 trở lên; Shannon cần 22 trở lên.
- Đóng và mở lại Terminal sau khi cài, rồi kiểm tra lại các lệnh trên.

## 2. Tải và cài Aegis

```bash
git clone --branch codex/aegis-integration-report-20261113 https://github.com/PhucQuan/MultiAgent-SAST.git
cd MultiAgent-SAST
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-ai.txt semgrep
```

Nếu đã tải dự án trước đó, vào thư mục dự án rồi chạy `git fetch origin`, `git switch codex/aegis-integration-report-20261113` và `git pull --ff-only`. Nếu Git báo có thay đổi chưa lưu, giữ nguyên và xử lý trước khi đổi nhánh.

`requirements-ai.txt` đã bao gồm `requirements.txt` và các thư viện AI. Lệnh trên cài thêm Semgrep để có thể chọn công cụ này trên web. Có thể kiểm tra bằng `python -m aegis_sast.cli --help` và `semgrep --version`.

### Cấu hình AI

Nếu cần AI của Aegis hoặc muốn backend dùng mô hình AI của nhóm cho AgentGG/Shannon, tạo tệp cấu hình riêng:

```bash
test -e .env.local || cp .env.example .env.local
chmod 600 .env.local
```

Mở `.env.local` và điền `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_API_KEY`, cùng `AEGIS_MODEL_HYPOTHESIS`, `AEGIS_MODEL_AUDITOR`, `AEGIS_MODEL_SKEPTIC`, `AEGIS_MODEL_JUDGE` và `AEGIS_MODEL_FALLBACK`. Các tên mô hình phải thực sự có trên dịch vụ của nhóm; nếu chỉ dùng một mô hình thì có thể điền cùng một ID cho các vai trò. Không gửi hoặc đưa tệp này lên Git. Cài xong thư viện chưa có nghĩa mô hình đã kết nối: phải chạy thử và xem trạng thái AI.

Các lệnh bên dưới chạy từ thư mục `MultiAgent-SAST`. Mỗi khi mở Terminal mới, vào lại thư mục này và chạy:

```bash
source .venv/bin/activate
```

## 3. Quét mã nguồn bằng Aegis

Chạy thử tệp mẫu có sẵn:

```bash
python -m aegis_sast.cli scan examples/vulnerable_sqli.py \
  --engine builtin --no-ai --fail-on none \
  --output json --output markdown \
  --output-dir reports/kiem-tra-cai-dat
```

Nếu thành công, Terminal hiển thị kết quả và tạo báo cáo trong `reports/kiem-tra-cai-dat/`. Tệp mẫu cố ý chứa lỗi nên có cảnh báo là bình thường.

Quét dự án khác trên máy:

```bash
python -m aegis_sast.cli scan "/duong-dan/du-an-can-quet" \
  --engine builtin --no-ai --fail-on none \
  --output json --output markdown --output sarif \
  --output-dir reports/du-an-cua-ban
```

Thay `/duong-dan/du-an-can-quet` bằng đường dẫn thật. Có thể kéo thư mục từ Finder vào Terminal để lấy đường dẫn. Lệnh này chạy **Aegis Core**, chưa chạy AgentGG hoặc Shannon và không cần Docker hay khóa AI.

## 4. Cài AgentGG đi kèm dự án

AgentGG cần mô hình AI hoặc nhà cung cấp AI có quyền sử dụng. Quét tĩnh thông thường không bắt buộc Docker; kiểm thử động tùy chọn cần Docker.

Tại thư mục gốc `MultiAgent-SAST`, chạy:

```bash
npm install -g pnpm@9.15.4
pnpm --version
cd integrations/agentgg
pnpm install --frozen-lockfile
pnpm --filter @agentgg/core build
pnpm agentgg --version
cd ../..
```

Nếu `npm install -g` báo lỗi quyền, kiểm tra cách cài Node.js hoặc dùng trình quản lý phiên bản Node; không vội chạy lệnh bằng `sudo`.

Phải chạy `pnpm install` **bên trong** `integrations/agentgg`: thử dùng `pnpm --prefix` từ thư mục gốc đã không cài đủ gói con và khi chạy báo thiếu `commander`.
Sau khi cài, phải chạy bước build `@agentgg/core`; nếu bỏ qua, AgentGG có thể báo không tìm thấy `@agentgg/core/dist/index.js`.

### Cấu hình mô hình và tải danh mục tác tử

Vẫn ở thư mục gốc dự án:

```bash
export AGENTGG_HOME="$PWD/integrations/agentgg/agentgg-home"
export AEGIS_PROJECT_DIR="$PWD"
cd integrations/agentgg
pnpm agentgg init
pnpm agentgg agents update
pnpm agentgg agents list
cd "$AEGIS_PROJECT_DIR"
```

Trong bước `init`, chọn nhà cung cấp, mô hình và nhập thông tin được cấp theo hướng dẫn trên màn hình. Nếu dùng mô hình nội bộ của nhóm, hỏi người quản trị để lấy cấu hình đang hoạt động. Không đưa khóa API vào Git, tài liệu hoặc tin nhắn.

Hai lệnh `export` lưu thư mục dự án và cấu hình AgentGG cho Terminal hiện tại. Khi mở Terminal mới để dùng AgentGG trực tiếp, vào thư mục gốc dự án và chạy lại hai lệnh đó.

## 5. Quét dự án bằng AgentGG

Đầu tiên, thử với thư mục mẫu có sẵn của Aegis:

```bash
cd "$AEGIS_PROJECT_DIR/integrations/agentgg"
pnpm agentgg scan \
  "$AEGIS_PROJECT_DIR/test_projects" \
  -o "$AEGIS_PROJECT_DIR/reports/agentgg-thu" \
  --concurrency 3
```

Sau khi chạy, xem kết quả:

```bash
pnpm agentgg status "$AEGIS_PROJECT_DIR/reports/agentgg-thu"
```

Mở `reports/agentgg-thu/summary.md` và thư mục `findings/` để xem chi tiết. Có thể mở giao diện xem riêng của AgentGG bằng:

```bash
pnpm agentgg view "$AEGIS_PROJECT_DIR/reports/agentgg-thu"
```

Để quét dự án khác, thay đường dẫn mẫu bằng đường dẫn thật:

```bash
pnpm agentgg scan \
  "/duong-dan/du-an-can-quet" \
  -o "$AEGIS_PROJECT_DIR/reports/agentgg-du-an" \
  --concurrency 3
```

AgentGG có thể gọi mô hình nhiều lần, mất thời gian và phát sinh chi phí. Nếu lỗi `401`, `403`, `model not found` hoặc bị giới hạn yêu cầu, kiểm tra nhà cung cấp, quyền và mô hình đã chọn; không gửi khóa khi nhờ hỗ trợ. Dùng thư mục đầu ra mới nếu muốn bắt đầu lần quét mới thay vì tiếp tục trạng thái cũ.

Sau khi dùng AgentGG trực tiếp, chạy `cd "$AEGIS_PROJECT_DIR"` để về thư mục gốc trước khi bắt đầu phần tiếp theo.

Trên nhánh tích hợp có bốn tệp hướng dẫn SAST trong `integrations/agentgg/aegis-sast-agents/`. Backend có thể yêu cầu AgentGG dùng bộ này; kết quả hiện chỉ ghi nhận tệp được chọn và mã băm, chưa chứng minh mô hình đã tải từng tệp. Lệnh AgentGG trực tiếp ở trên dùng cấu hình AgentGG của bạn, không mặc định chứng minh bốn tệp được dùng.

## 6. Chạy Aegis và AgentGG qua web

Sau khi hoàn thành bước cài và cấu hình AgentGG, mở **Terminal 1** ở thư mục gốc dự án:

```bash
source .venv/bin/activate
python -m uvicorn backend.api:app --port 8000
```

Kiểm tra backend tại [http://127.0.0.1:8000/api/v1/status](http://127.0.0.1:8000/api/v1/status). Giữ Terminal 1 mở. Backend dùng thư mục cấu hình `integrations/agentgg/agentgg-home` khi chạy AgentGG, nên cần hoàn thành bước `init` ở phần 4.

Mở **Terminal 2** để chạy dashboard:

```bash
cd /duong-dan/MultiAgent-SAST/apps/findings-dashboard
npm ci
npm run dev
```

Mở [http://localhost:3000](http://localhost:3000). Chọn thư mục `test_projects` bằng đường dẫn đầy đủ, chọn Aegis và AgentGG; có thể chọn thêm Semgrep. Bật AI nếu đã cấu hình mô hình. Nếu chọn Shannon, nhập URL ứng dụng thử nghiệm đang chạy. Bắt đầu quét và xem trạng thái của từng công cụ trong phần tiến độ và kết quả.

**Giới hạn đường dẫn:** mặc định API chỉ cho quét trong thư mục dự án Aegis. Muốn quét một dự án khác, dừng backend rồi đặt `AEGIS_ALLOWED_SCAN_ROOTS` thành thư mục gốc được phép quét trước khi chạy lại backend; dùng đường dẫn thật, không mở quyền quét toàn bộ máy khi không cần. CLI Aegis ở phần 3 có thể nhận đường dẫn dự án khác trực tiếp.

**Đọc kết quả:** `completed` nghĩa là công cụ báo đã chạy xong, không có nghĩa mọi cảnh báo là lỗ hổng thật. `partial`, `error`, `timeout` hoặc gate `INCOMPLETE` nghĩa là còn bước chưa hoàn tất. AI trả lỗi hoặc bị bỏ qua không được tính là AI đã phân tích đầy đủ.

## 7. Cài Docker và chạy Shannon nếu cần

1. Chạy `uname -m`: `arm64` là Apple silicon; `x86_64` là Intel.
2. Tải đúng bản [Docker Desktop cho Mac](https://docs.docker.com/desktop/setup/install/mac-install/), kéo vào Applications và mở Docker Desktop.
3. Đợi Docker khởi động hoàn tất, rồi kiểm tra:

```bash
docker --version
docker info
docker run --rm hello-world
```

Nếu `docker info` báo không kết nối được daemon, mở Docker Desktop và chờ khởi động; `docker --version` thành công chưa chứng minh Engine đang chạy.

Cấu hình Shannon:

```bash
npx @keygraph/shannon@3.5.1 setup
```

Chọn nhà cung cấp AI theo hướng dẫn. Khi đã có **ứng dụng thử nghiệm đang chạy** và mã nguồn tương ứng, chạy:

```bash
npx @keygraph/shannon@3.5.1 start \
  -u http://host.docker.internal:PORT \
  -r "/duong-dan/ma-nguon-ung-dung"
```

Thay `PORT` và đường dẫn bằng thông tin thực tế. `host.docker.internal` giúp container truy cập ứng dụng trên máy Mac; cần kiểm tra ứng dụng thực sự đang chạy và chấp nhận kết nối. Nếu mô hình không nằm trong danh mục Shannon, cần mô tả mô hình bằng `models.json` và truyền `--models-config` theo [hướng dẫn mô hình Shannon](integrations/shannon/docs/ai-providers.md). Có thể thêm `--validate-model` để thử kết nối trước; bước này chưa phải kết quả quét. Kết quả Shannon bản `npx` thường nằm trong `~/.shannon/workspaces/`.

Lượt thử ngày 13/11/2026 trên máy Windows đã kết nối được Shannon với mô hình và dashboard thử nghiệm, nhưng hết 900 giây khi còn ở bước khảo sát, chưa tạo báo cáo cuối. Hướng dẫn macOS này chưa được chạy thử trên máy Mac của bạn; nếu Shannon lỗi hoặc hết thời gian, ghi rõ bước lỗi và không coi như đã quét xong.

## 8. Nếu vẫn bị lỗi

- **`command not found`**: kiểm tra lại Git, Python, Node, pnpm hoặc Docker và mở Terminal mới.
- **`No module named ...`**: vào đúng thư mục, bật `.venv` và cài lại `requirements.txt`.
- **Không kết nối được Docker**: mở Docker Desktop, đợi chạy xong và thử `docker info`.
- **Không tải được gói hoặc Docker image**: kiểm tra mạng, DNS, VPN hoặc proxy; ghi lại tên bước bị lỗi.
- **Không kết nối được mô hình**: kiểm tra nhà cung cấp, tên mô hình, quyền và kết nối; không gửi khóa API.
- **Không kết nối được ứng dụng thử**: kiểm tra cổng, ứng dụng đã chạy và `host.docker.internal`.

Khi cần hỗ trợ, gửi tên bước, loại chip, kết quả `docker --version`, `docker info` và thông báo lỗi đã xóa token, khóa, địa chỉ nội bộ và dữ liệu nhạy cảm.
