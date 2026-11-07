---
name: aegis-frontend-design
description: Enterprise Cybersecurity UI Design Skill — thiết kế giao diện vận hành chuẩn doanh nghiệp (SecOps / SAST / DevSecOps Workbench), chống "AI slop" (1 màu, tím neon, sáo rỗng), triệt tiêu mock data, note ít chữ, lấy cảm hứng từ Linear, Grafana và Elastic Security. Use when designing, building, or modifying any UI screen or component in apps/findings-dashboard or frontend clients.
---

# Enterprise Cybersecurity UI Design Skill

## 1. Design Philosophy

Design production-grade enterprise cybersecurity software, not a SaaS landing page, concept dashboard, or AI-generated UI showcase.

The interface must feel like a mature operational platform used daily by security engineers, SOC analysts, and system administrators.

**Core principles:**
- **Clarity over decoration:** Every visible pixel must be DATA or ACTION.
- **Operational efficiency over visual novelty:** Zero layout gimmicks that slow down triage.
- **Information density without visual clutter:** High data density, clean alignment, compact margins.
- **Consistency without monotony:** Unified token hierarchy across all screens without forcing every view into the same 3-card grid.
- **Functionality over presentation:** Real data, real endpoints, real telemetry — no mock shortcuts.
- **Professional, restrained, and purposeful design:** Built for 8-10 hours of daily continuous use under alert fatigue.

Every visible UI element must serve a real operational purpose.

---

## 2. Visual Reference Archetypes (Golden Standards)

Thiết kế giao diện Aegis-SAST kế thừa tinh hoa từ 3 sản phẩm hàng đầu:

| Benchmark | Ảnh tham chiếu | Ứng dụng cụ thể trong Aegis-SAST |
| :--- | :--- | :--- |
| **Linear** | *Desktop issue tracker dark mode* | **Bàn làm việc Developer/Analyst**: Thanh điều hướng bên trái siêu gọn (AppRail), phân nhóm trạng thái (`In Review`, `In Progress`, `Done`), mã định danh monospaced (`ECM-54`), phím tắt, viền mờ tinh tế, không bóng đổ lòe loẹt. |
| **Grafana** | *Telemetry & metric observability* | **Hệ thống đo lường & Telemetry**: Các thẻ KPI nhỏ gọn, biểu đồ sparkline, gauge cung tròn đo tải/bộ nhớ, các phân vùng có thể gập mở (`v Web`, `v API`), mốc thời gian chính xác, không có từ ngữ quảng cáo. |
| **Elastic Security (Kibana)** | *SOC alert management & triage grid* | **Bảng quản lý Alert & Finding Queue**: Thanh lọc nhiều tiêu chí (`Status [open]`, `Severity`, `User`, `Host`), biểu đồ donut severity, bảng alert chi tiết với timestamp tới mili-giây, điểm rủi ro (Risk Score), rule trigger, và bảng thao tác inline. |

---

## 3. Understand the Existing Product

Before designing or modifying any interface:

- Inspect the existing codebase, routes, components, APIs, and data models.
- Understand the actual workflow and purpose of each screen.
- Preserve established functionality and business logic.
- Reuse existing components and design patterns where appropriate (`apps/findings-dashboard/src/components/ui/`).
- Do not invent features, metrics, workflows, or data structures.
- Do not introduce mock data, placeholder statistics, fabricated charts, or hardcoded operational values (e.g. `line || 42`).
- Use real backend integration and existing data contracts (`/api/v1/scan`, `/api/reports`, `/api/v1/export/sarif`).
- If data is unavailable, show a meaningful empty, loading, or error state (`line ?? "-"`, `No verification checks recorded in ledger`).

**The codebase is the source of truth.**

---

## 4. Visual Language

Use a mature enterprise design language inspired by professional security operations tools, infrastructure management platforms, and high-quality B2B software.

- **Tỷ lệ màu 60-30-10 trầm & tập trung**:
  - **60% Nền Neutral Application Surface**: Dark mode (`#0B0F19` / `#0F172A`), Light mode (`#F8FAFC`). Trầm, lạnh, bảo vệ mắt.
  - **30% Khung viền & Thẻ (Surface & Border)**: Phân tách không gian bằng đường kẻ sắc nét (`border-slate-800` / `border-slate-200`), thẻ (`#111827` / `#FFFFFF`). Tránh shadow to.
  - **10% Điểm nhấn hành động & Bảng màu Severity chức năng**:
    - **1 Accent Action duy nhất**: Blue-600 (`#2563EB`) — chỉ dùng cho primary action (ví dụ: `New scan`).
    - **Palette Severity DÀNH RIÊNG cho rủi ro (Tuyệt đối không dùng làm màu trang trí nền)**:
      - `Critical`: `#DC2626` (Red-600)
      - `High`: `#EA580C` (Orange-600)
      - `Medium`: `#D97706` (Amber-600)
      - `Low`: `#64748B` (Slate-500)
      - `Info`: `#0284C7` (Sky-600)
      - `Clean / Suppressed`: `#16A34A` (Green-600)
- Tránh gradient thừa thãi, glow, glassmorphism và decorative shadows (`shadow-indigo-500/30`, `shadow-blue-500/25`).
- Tránh thẻ bo góc quá đà (`rounded-2xl`, `rounded-3xl`). Dùng `rounded-lg` (8px) cho container/card và `rounded-md` (6px) cho controls/buttons.
- Ưu tiên subtle borders, khoảng cách kỷ luật (4px/8px grid) và nội dung căn chỉnh thẳng hàng.
- Sử dụng typography, căn lề và khoảng cách để xác lập thứ bậc thông tin (hierarchy).

Do not make every section look like the same repeated card.

---

## 5. Anti-AI-Slop Rules

**Strictly avoid:**

- **Generic AI dashboard aesthetics:** Gradient tím-xanh neon tràn lan, glassmorphism mờ mịt.
- **Bố cục SaaS Marketing:** Hero section, banner giới thiệu tính năng, 3 cột "Features" khoe công nghệ.
- **Thẻ rỗng thông tin:** Quá nhiều card với icon to đùng nhưng bên trong chỉ có 1 dòng chữ.
- **Số liệu bịa đặt (Data Fiction):** Số KPI khổng lồ không liên quan, trend "+14% this week", "68% noise reduction", badge "Live" không có socket thật.
- **Khoảng trắng vô bổ:** Padding quá lớn ép người dùng phải cuộn trang liên tục.
- **Lưới card lặp lại:** Màn hình nào cũng chia 3 ô card giống hệt nhau.
- **Biểu đồ trang trí:** Vẽ chart chỉ để lấp đầy chỗ trống mà không có ý nghĩa phân tích.
- **Emoji và hình minh họa hoạt họa:** Cấm dùng emoji (✨, ⚡, 🚀) và tranh vẽ hoạt hình trong operational interface.
- **Tiêu đề đao to búa lớn:** "AI Multi-Agent Triage Command Center", "Your security command center", "Empower", "Supercharge".
- **Bo góc tròn xoe:** Nút bấm và thẻ bo tròn 16px-24px kiểu app mạng xã hội.
- **Màu sắc ngẫu hứng:** Chọn màu không theo quy chuẩn ngữ nghĩa severity.
- **Animation giật lag:** Hover lift card (`hover:-translate-y-*`), transition kéo dài > 150ms.

Do not optimize for screenshot aesthetics at the expense of real usability.

---

## 6. Layout and Information Density

Design for desktop-first operational workflows while maintaining responsive behavior.

- **Bố cục Tri-Pane chuẩn SOC/IDE:**
  - **Column 1 (240px - 260px):** Scan Inventory & Directory Tree (Danh sách repo và cây thư mục).
  - **Column 2 (Flex-1, min 480px):** Findings Queue Table (Bảng dữ liệu dày đặc, phân trang, lọc theo severity/CWE/status).
  - **Column 3 (440px - 480px):** Finding Detail & Taint Trace (Chi tiết lỗ hổng, AST call graph, patch diff, reviewer action).
- Dùng khoảng cách gọn gàng, tính toán kỹ lưỡng (grid 4px/8px).
- Xác lập thứ bậc trực quan rõ ràng, ưu tiên thông tin trọng yếu trên màn hình đầu tiên (above the fold).
- Ưu tiên bảng có cấu trúc (table), danh sách kỹ thuật (list), bộ lọc cố định (sticky filter bar) và thanh ngữ cảnh (contextual panels).
- Chỉ dùng thẻ (card) khi thực sự giúp nhóm thông tin nghiệp vụ tốt hơn.
- Căn chỉnh chính xác các cột bảng, nút bấm, nhãn và hành động.
- Tránh cả 2 thái cực: quá dày đặc gây nghẹt thở hoặc quá thưa thớt lãng phí diện tích.
- Đặt các nút điều khiển gần sát với vùng dữ liệu mà chúng tác động.

Optimize for users who spend hours working inside the application.

---

## 7. Typography and Content ("Note ít chữ")

Enterprise operational interfaces should communicate with minimal text.

- **Ngân sách từ ngữ khắt khe:**
  - **Tiêu đề trang:** Tối đa 2 từ (`Findings`, `Triage`, `Reports`, `Settings`).
  - **Phụ đề (Subtitle):** 0 từ nếu tiêu đề đã rõ ràng; tối đa 1 câu ngắn (≤ 10 từ) nếu cần phân biệt ngữ cảnh.
  - **Thẻ KPI (Metric Cards):** Label (1-2 từ) + Value (số lớn) + Note trạng thái (≤ 3 từ: `in workspace`, `triaged out`). Cấm viết câu hoàn chỉnh trong KPI card.
  - **Nút bấm (Buttons):** 1 Động từ + (Tùy chọn) 1 Danh từ: `New scan`, `Export SARIF`, `Download JSON`, `Confirm`, `Mute FP`.
  - **Cột bảng (Table Headers):** Đúng danh từ kỹ thuật: `CWE / Rule`, `Severity`, `Location`, `Confidence`, `Status`, `Action`.
- Tránh từ ngữ tiếp thị, phụ đề trang trí và các đoạn văn giải thích dài dòng.
- Không thêm mô tả bên dưới mỗi tiêu đề nếu không cần thiết.
- Không dùng văn xuôi do AI tự sinh để lấp đầy giao diện.
- **Bắt buộc Monospace** (IBM Plex Mono, JetBrains Mono) cho: mã CWE, CVE, rule ID, commit hash, đường dẫn file, số dòng, function sink, và timestamps.

**A professional dashboard is a working tool, not a presentation slide.**

---

## 8. Cybersecurity-Specific Design

Security interfaces must prioritize precision, trust, and rapid interpretation.

- **Sử dụng màu severity nhất quán và đúng ngữ nghĩa:**
  - Phân định rạch ròi giữa **Severity** (mức độ nghiêm trọng của lỗ hổng), **Status** (trạng thái xử lý: open/triaged/suppressed), **Confidence** (độ tin cậy của phân tích), và **System Health**.
  - Không làm cho mọi finding đều đỏ rực gây hoảng loạn thị giác; dùng màu trầm cho medium/low/info để kỹ sư tập trung vào critical/high.
- Giữ nguyên các chi tiết kỹ thuật, mã định danh và ngữ cảnh có ý nghĩa.
- Hiển thị timestamps, địa chỉ IP/URL, hash và các giá trị số ở định dạng dễ kiểm tra, so sánh.
- Hỗ trợ quét nhanh bằng mắt và đối chiếu giữa các dòng dữ liệu.
- Giữ hành động chính dễ tìm nhưng không áp đảo toàn bộ giao diện.
- **Tuyệt đối không gợi ý trực quan rằng dữ liệu bị thiếu hoặc chưa kiểm chứng là dữ liệu đã xác nhận.**

Security dashboards must communicate real system state accurately.

---

## 9. Component and Interaction Quality

- Tuân thủ hệ thống token khoảng cách (4px/8px) và token màu sắc thống nhất trong `globals.css`.
- Chiều cao chuẩn cho components: Button `h-8` (sm) hoặc `h-9` (md), Input `h-8.5` hoặc `h-9`.
- Xây dựng đầy đủ các trạng thái tương tác có kiểm soát: Default, Hover, Focus (focus-visible ring), Active, Selected, Disabled, Loading (spinner), Empty state.
- Empty state: Đúng 1 câu thực tế + 1 nút hành động (ví dụ: `"No reports found in workspace. Run your first scan."` + Nút `New scan`) — không hình vẽ hoạt họa.
- Đảm bảo độ tương phản tiếp cận (WCAG AA), hỗ trợ điều hướng bàn phím đầy đủ.
- Tránh modal giật cục nếu có thể dùng sliding drawer (`Sheet`) hoặc split-view inline.
- Dùng **progressive disclosure** (tiết lộ lũy tiến) cho các thông tin phức tạp (AST call graph, full unified diff).
- Tái sử dụng component sẵn có (`apps/findings-dashboard/src/components/ui/`) thay vì đẻ thêm class CSS mới.

---

## 10. Design Variation Without Inconsistency

Consistency does not mean every screen must look identical.

Choose the layout according to the actual workflow and information structure:

- **Màn hình Triage / Scans:** Dùng bảng dày đặc (Table) kết hợp Filter Bar và Detail Drawer bên phải (mô hình Elastic Security).
- **Màn hình Metrics / Overview:** Dùng thẻ số liệu gọn gàng kết hợp phân rã danh mục dạng gập mở và biểu đồ phân bổ (mô hình Grafana).
- **Màn hình Code Browser:** Dùng 2 cột File Tree + Code Editor Viewer có đánh số dòng và highlight taint flow.
- **Màn hình Deep Dive:** Dùng breadcrumb kỹ thuật, khối chi tiết CWE/CVSS, sơ đồ luồng dữ liệu (Graph/List view) và Unified Diff patch.
- **Màn hình Integration:** Dùng danh sách lệnh thực tế (CLI, YAML, cURL) có nút Copy chạy thật.

Maintain a unified design system while allowing workflow-specific layouts.

---

## 11. Production Readiness & Self-Review Gate

Mọi thiết kế trước khi coi là hoàn thành phải được AI Agent tự đánh giá qua 10 câu hỏi kiểm tra:

1. Giao diện này nhìn giống sản phẩm bảo mật doanh nghiệp thực thụ (Linear/Grafana/Elastic) hay giống template sinh viên?
2. Kỹ sư an ninh có thể nắm bắt thông tin quan trọng trên màn hình trong vòng 3 giây không?
3. Thứ bậc thông tin có mạch lạc, không bị xáo trộn không?
4. Giao diện có đủ dày đặc thông tin mà không bị rối mắt không?
5. Mọi màu sắc, thẻ, biểu đồ và icon xuất hiện có thực sự cần thiết không?
6. Mọi con số hiển thị có bắt nguồn 100% từ dữ liệu thật của hệ thống không?
7. Nhãn và mô tả đã được rút gọn tối đa ("note ít chữ") chưa?
8. Thiết kế có kế thừa chuẩn xác kiến trúc và component sẵn có của repo không?
9. Giao diện có tối ưu cho người làm việc liên tục 8 tiếng/ngày không?
10. Nếu xóa bớt một thành phần trang trí bất kỳ, giao diện có trở nên rõ ràng hơn không?

---

## Final Design Directive

Build interfaces that feel **engineered**, not generated.

The target aesthetic is **a polished, restrained, information-dense enterprise cybersecurity operations platform**.

**Simple. Precise. Cohesive. Efficient. Trustworthy.**

Not flashy. Not generic. Not artificially futuristic.
