# Hướng dẫn cài và quét dự án trên macOS

Hướng dẫn này dành cho máy Mac. Làm lần lượt phần Aegis, sau đó cài AgentGG. Shannon là bước riêng, chỉ cần khi muốn kiểm thử ứng dụng đang chạy.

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
git clone https://github.com/PhucQuan/MultiAgent-SAST.git
cd MultiAgent-SAST
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Nếu đã tải dự án trước đó, vào thư mục dự án rồi chạy `git pull origin main` thay cho `git clone`. Nếu Git báo có thay đổi chưa lưu, đừng xóa chúng; hỏi người phụ trách trước khi xử lý.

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
pnpm --prefix integrations/agentgg install --frozen-lockfile
```

Nếu `npm install -g` báo lỗi quyền, kiểm tra cách cài Node.js hoặc dùng trình quản lý phiên bản Node; không vội chạy lệnh bằng `sudo`.

### Cấu hình mô hình và tải danh mục tác tử

Vẫn ở thư mục gốc dự án:

```bash
export AGENTGG_HOME="$PWD/integrations/agentgg/agentgg-home"
pnpm --prefix integrations/agentgg agentgg init
pnpm --prefix integrations/agentgg agentgg agents update
pnpm --prefix integrations/agentgg agentgg agents list
```

Trong bước `init`, chọn nhà cung cấp, mô hình và nhập thông tin được cấp theo hướng dẫn trên màn hình. Nếu dùng mô hình nội bộ của nhóm, hỏi người quản trị để lấy cấu hình đang hoạt động. Không đưa khóa API vào Git, tài liệu hoặc tin nhắn.

Lệnh `export` giúp AgentGG dùng cùng thư mục cấu hình mà Aegis dùng khi gọi AgentGG. Lệnh này chỉ có hiệu lực trong Terminal hiện tại; khi mở Terminal mới, vào thư mục gốc dự án và chạy lại `export` trước khi dùng AgentGG trực tiếp.

## 5. Quét dự án bằng AgentGG

Đầu tiên, thử với thư mục mẫu có sẵn của Aegis:

```bash
pnpm --prefix integrations/agentgg agentgg scan \
  "$PWD/test_projects" \
  -o "$PWD/reports/agentgg-thu" \
  --concurrency 3
```

Sau khi chạy, xem kết quả:

```bash
pnpm --prefix integrations/agentgg agentgg status "$PWD/reports/agentgg-thu"
```

Mở `reports/agentgg-thu/summary.md` và thư mục `findings/` để xem chi tiết. Có thể mở giao diện xem riêng của AgentGG bằng:

```bash
pnpm --prefix integrations/agentgg agentgg view "$PWD/reports/agentgg-thu"
```

Để quét dự án khác, thay `"$PWD/test_projects"` bằng đường dẫn thật:

```bash
pnpm --prefix integrations/agentgg agentgg scan \
  "/duong-dan/du-an-can-quet" \
  -o "$PWD/reports/agentgg-du-an" \
  --concurrency 3
```

AgentGG có thể gọi mô hình nhiều lần, mất thời gian và phát sinh chi phí. Nếu lỗi `401`, `403`, `model not found` hoặc bị giới hạn yêu cầu, kiểm tra nhà cung cấp, quyền và mô hình đã chọn; không gửi khóa khi nhờ hỗ trợ. Dùng thư mục đầu ra mới nếu muốn bắt đầu lần quét mới thay vì tiếp tục trạng thái cũ.

> Bốn tác tử SAST Aegis bổ sung đang là thay đổi cục bộ, chưa có trên nhánh `main` tại thời điểm viết. Hướng dẫn trên dùng bản AgentGG và danh mục đã có thể tải từ kho; không mặc định có bốn tác tử đó.

## 6. Chạy Aegis và AgentGG qua web

Sau khi hoàn thành bước cài và cấu hình AgentGG, mở **Terminal 1** ở thư mục gốc dự án:

```bash
source .venv/bin/activate
python -m uvicorn backend.api:app --port 8000
```

Mở [http://127.0.0.1:8000/legacy-ui](http://127.0.0.1:8000/legacy-ui), nhập `test_projects` ở ô thư mục, chọn **AgentGG** và bấm **Start Scan**. Có thể chọn thêm **Aegis Core**. Giữ Terminal 1 mở trong lúc quét.

Backend tự dùng thư mục cấu hình `integrations/agentgg/agentgg-home`, vì vậy phải hoàn thành bước `init` ở phần 4. Nếu kết quả thiếu hoặc công cụ báo lỗi, kiểm tra thông báo trong Terminal và trạng thái công cụ; không coi một lần quét lỗi là không có lỗ hổng.

Muốn chạy dashboard riêng, mở **Terminal 2**:

```bash
cd /duong-dan/MultiAgent-SAST/apps/findings-dashboard
npm ci
npm run dev
```

Mở [http://localhost:3000](http://localhost:3000). Đây là giao diện xem báo cáo; khả năng chọn từng công cụ cần kiểm tra theo màn hình và phiên bản đang dùng.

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
npx @keygraph/shannon@latest setup
```

Chọn nhà cung cấp AI theo hướng dẫn. Khi đã có **ứng dụng thử nghiệm đang chạy** và mã nguồn tương ứng, chạy:

```bash
npx @keygraph/shannon@latest start \
  -u http://host.docker.internal:PORT \
  -r "/duong-dan/ma-nguon-ung-dung"
```

Thay `PORT` và đường dẫn bằng thông tin thực tế. `host.docker.internal` giúp container truy cập ứng dụng trên máy Mac; cần kiểm tra ứng dụng thực sự đang chạy và chấp nhận kết nối. Kết quả Shannon bản `npx` thường nằm trong `~/.shannon/workspaces/`. Xem thêm [hướng dẫn nền tảng của Shannon](https://github.com/KeygraphHQ/shannon/blob/main/docs/platforms.md).

## 8. Nếu vẫn bị lỗi

- **`command not found`**: kiểm tra lại Git, Python, Node, pnpm hoặc Docker và mở Terminal mới.
- **`No module named ...`**: vào đúng thư mục, bật `.venv` và cài lại `requirements.txt`.
- **Không kết nối được Docker**: mở Docker Desktop, đợi chạy xong và thử `docker info`.
- **Không tải được gói hoặc Docker image**: kiểm tra mạng, DNS, VPN hoặc proxy; ghi lại tên bước bị lỗi.
- **Không kết nối được mô hình**: kiểm tra nhà cung cấp, tên mô hình, quyền và kết nối; không gửi khóa API.
- **Không kết nối được ứng dụng thử**: kiểm tra cổng, ứng dụng đã chạy và `host.docker.internal`.

Khi cần hỗ trợ, gửi tên bước, loại chip, kết quả `docker --version`, `docker info` và thông báo lỗi đã xóa token, khóa, địa chỉ nội bộ và dữ liệu nhạy cảm.
