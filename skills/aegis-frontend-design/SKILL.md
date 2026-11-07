---
name: aegis-frontend-design
description: Bộ skill thiết kế UI doanh nghiệp cho Aegis-SAST dashboard — chống "AI slop" (1 màu, sáo rỗng, trang trí thừa), ép layout đơn giản, dễ vận hành, đúng design system. Use when building or editing any UI screen in apps/findings-dashboard or ui/index.html.
---

# Aegis Enterprise Frontend Design

UI của Aegis-SAST là **workbench vận hành cho security engineer**, không phải landing page.
Mỗi pixel phải là **dữ liệu** hoặc **hành động** — thứ nào không thuộc cả hai thì bỏ.

## Layer 1 — Cá tính & Design Language (chống 1 màu)

### Banned List — cấm tuyệt đối

- Cấm gradient tím/indigo, glassmorphism, glow shadow màu (`shadow-blue-500/25` kiểu vậy).
- Cấm hero section, section marketing, CTA banner kiểu SaaS.
- Cấm động từ marketing: Empower, Supercharge, Unlock, Leverage, Harness, Unleash,
  "Next-gen", "AI-powered", "Seamless".
- Cấm **số liệu giả**: trend "+2 this week", "68% noise reduction", badge "Live",
  chấm thông báo đỏ không có nội dung, pulsing dot trang trí.
- Cấm icon trang trí không có nghĩa (Sparkles, ⚡, ✨).
- Cấm hover-lift card (`hover:-translate-y-*`), animation trang trí > 150ms.
- Cấm label in hoa `uppercase tracking-wider` rải rác làm "section title" trang trí.
- Cấm tagline sản phẩm trong UI ("Code Security Workbench", "Your security command center"...).

### Brand identity

- Aegis = khí cụ đo chuyên nghiệp (như Grafana/IDA/GitHub Advanced Security):
  trầm, đặc, chính xác. Người dùng làm việc 8 tiếng/ngày với màn hình này.
- Bảng màu 60-30-10: 60% neutral slate (bg `#f8fafc`, ink `#0f172a`), 30% surface/line
  (card `#ffffff`, border `#e2e8f0`), 10% accent + severity.
- **Một accent duy nhất**: blue-600 (`#2563eb`) — chỉ cho primary action.
  Severity colors DÀNH RIÊNG cho severity: critical `#dc2626`, high `#ea580c`,
  medium `#d97706`, low `#64748b`, info `#0284c7`. Không dùng màu severity làm màu decor.
- Typography: IBM Plex Sans cho UI, IBM Plex Mono cho code/ID/số liệu. Base 13px.
  Heading tối đa 20px semibold `tracking-tight`. Không font display.

## Layer 2 — Design System & Component

### Tokens & grid

- Spacing theo grid 4px/8px. Padding trang 24-32px, card 16-20px.
- Bo góc: card 8px (`rounded-lg`), button/input 6px (`rounded-md`). Không trộn 12px/2px.
- Shadow: tối đa `shadow-sm`. Không shadow màu, không shadow nặng.
- Token màu chỉ sửa trong `globals.css` (`:root` / `.dark`), không rải hex inline.

### Button & thao tác

- Button chiều cao 32px (sm) / 36px (md). **Khoảng cách giữa các nút ≥ 8px**;
  nhóm chức năng khác nhau cách nhau 12-16px hoặc có divider.
- Nút trong top-bar: tối đa 1 primary (Scan) + các nút outline phụ (SARIF, patch)
  + search + theme. Cấm thêm nút trang trí (bell, help, avatar với role giả).
- Text nút: động từ ngắn, đúng chức năng — "Run scan", "Export SARIF", "New scan".
  Không "Trigger New Scan", "Open Scans Workbench".

### Trạng thái bắt buộc (state)

Mỗi thành phần tương tác phải có đủ: default, hover, focus (ring visible),
disabled, loading, empty. Empty state = 1 câu thật + 1 hành động
("Chưa có report. Chạy scan đầu tiên.") — không illustration.

### Accessibility

- Contrasts tối thiểu WCAG AA. Touch-target tối thiểu 28px.
- Transition chỉ opacity/transform, ≤ 150ms. Tôn trọng `prefers-reduced-motion`.

## Layer 3 — Phản biện trước khi viết code (bắt buộc trả lời)

Trước khi sinh/ sửa bất kỳ màn hình nào, trả lời 3 câu:

1. Màn hình này phục vụ ai, **hành động quan trọng nhất** của họ là gì?
2. Trong các phần tử dự định đặt, phần tử nào là dữ liệu, phần tử nào là hành động?
   **Phần tử trang trí nào cần xóa?**
3. Điểm khác cụ thể so với template Tailwind/Bootstrap có sẵn là gì?
   (Nếu không trả lời được → màn này đang là template, làm lại.)

### Anti-slop checklist (check trước khi xong)

- [ ] Không số liệu/badge nào không xuất phát từ data thật của report/job.
- [ ] Không câu mô tả tính năng ("powered by dual-agent verification...").
- [ ] Không icon nào không gắn nghĩa hành động.
- [ ] Top-bar/rail không có nút chết (bell, Docs, Support không trỏ đâu cả).
- [ ] Một màn chỉ có 1 primary button.

## Layer 4 — Stack & tái sử dụng

- Next.js App Router + Tailwind v4 + shadcn/ui
  (`apps/findings-dashboard/src/components/ui/`) + lucide-react.
- **Tái sử dụng component có sẵn** (Button, Input, Sheet, Tabs, Checkbox, Toaster).
  Không đẻ component mới nếu component cũ đủ dùng; không thêm utility class CSS mới
  nếu class Tailwind có sẵn.
- Font/token nằm trong `globals.css`; sửa token ở đó để cả app đồng bộ.
- Copy UI: tiếng Anh, ngắn, mệnh lệnh, không trang trí.
