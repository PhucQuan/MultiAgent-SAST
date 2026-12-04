---
name: aegis-enterprise-ui
description: Production Enterprise SAST UI/UX Design System modeled directly after ZeroPath, Aikido Security, Wiz, Palo Alto Prisma Cloud, Snyk, Datadog Security, and GitHub Advanced Security. Enforces readability, visual hierarchy, strict anti-AI-slop rules, and per-screen blueprints for security consoles.
---

# Aegis Enterprise SAST UI/UX Design System

Apply this skill whenever designing, auditing, or refactoring any screen in `apps/findings-dashboard/`.

---

## 1. Reference Benchmarks (Real SAST & Cloud Security Products)

| Product | What to adopt | What to avoid |
|---|---|---|
| **ZeroPath (AI SAST)** | Deep matte charcoal dark mode (`#0C0D10` canvas, `#131418` cards, `1px solid #22242A`), KPI cards with large left metric + concise right description, horizontal segmented severity bar, `Most Critical Issues` rows with numeric Risk Score (`100`, `95`) + right chevron. | Overly dim secondary text (< 4.5:1 contrast). |
| **Aikido Security** | Crisp light workspace (`#FFFFFF` / `#F8F9FB`), clean page title + underline tabs (`Overview · Issues · Threat Model`), compact status badges, high-legibility tables with generous row height (`44px–48px`). | Decorative marketing gradients behind the app frame. |
| **Wiz / Prisma Cloud** | Persistent dark left navigation rail (`#0F141E`), strict 6–8 top-level items, flat top breadcrumb bar, SVG donut/ring charts with aligned count + percentage legends. | Dense legacy enterprise tables with 10+ cramped columns. |
| **GitHub Advanced Security / Snyk** | Code-first finding detail view: source code occupies >= 60% width with clear line highlight, compact metadata strip, clean side-by-side / unified diff viewer for patches. | Repeating redundant theme toggles or floating chat widgets over action buttons. |

---

## 2. Readability & Contrast Standards (Fixing "Hard to Read" Screens)

1. **Minimum font sizes:**
   - Page title (`h1`): `20px–22px`, `font-semibold`, `-0.02em`
   - Section / Card title (`h2`): `13.5px–14px`, `font-semibold`
   - Body / Table cell text: **`13px`** (never shrink core table data or explanations to `9px–10px`!)
   - Metadata / Monospace paths / Timestamps: **`11.5px–12px`** minimum
   - Uppercase micro-labels (table headers): `11px`, `tracking-wider`, `font-semibold`
2. **Contrast floor (WCAG AA+):**
   - Light mode primary text `#101828` on `#FFFFFF`; secondary `#475467` (never `#98A2B3` for readable copy!).
   - Dark mode primary text `#F2F4F7` on `#131418`; secondary `#A1A9B8`.
3. **Breathing room:**
   - Page padding: `20px–24px` (`p-5 sm:p-6`), grid gap `16px` (`gap-4`), card padding `16px–20px` (`p-4 sm:p-5`).
   - Table rows: `py-3 px-4` (`min-h-[44px]`) so rows are scannable without eye strain.

---

## 3. Strict Anti-AI-Slop Prohibitions

Never introduce these patterns:
- **No purple/indigo/blue gradients** on buttons, banners, avatars, or cards.
- **No blur orbs / glow halos** (`blur-3xl`, neon box shadows).
- **No colored top-border stripes** (`border-t-2 border-rose-500`) on KPI cards or taint flow boxes.
- **No `rounded-full` pastel pills** stamped across metadata (`CWE-78`, `A03:2021`, `Confidence 100%`). Use crisp rectangular tags (`rounded border px-2 py-0.5 font-mono text-[11px]`) or plain key-value pairs.
- **No floating bottom-right Copilot/Chat buttons** that collide with table pagination or form action buttons; keep Assistant access in the TopBar (`Ctrl+J`).
- **No duplicate controls** (e.g. second theme toggle inside sub-pages when TopBar already has one).

---

## 4. Per-Screen SAST Blueprints

### A. Dashboard (`dashboard-overview-page.tsx`)
- **Header:** Flat title + 2 clear actions (`Start Manual Scan`, `Autonomous Agent`).
- **Row 1 (4 KPI Cards — ZeroPath layout):** Card title on top; `32px` tabular-nums value on the left, 2-line context immediately on the right. Neutral `1px` border, zero icon boxes.
- **Row 2 (3-Column Analytics):**
  1. `Issues By Vulnerability Type`: thin SVG Donut (`104px`) + 2-column legend with percentage.
  2. `Issues By Severity`: single horizontal segmented bar (`Critical | High | Medium | Low | Info`) + 5-column numeric legend underneath.
  3. `Issues By Repository`: per-repo horizontal severity bar + `Inspect / Re-scan / Delete`.
- **Row 3 (Actionable Priorities):** `Most Critical Issues` (title, `Type | CWE · file:line`, numeric Risk Score `0–100`, chevron `>`) + `Recent Audits`.

### B. Autonomous Agent (`autonomous-agent-page.tsx`)
- **No raw filesystem path inputs:** Offer `Upload .zip` + `Existing Project` dropdown.
- **Skill Packs Bar:** Compact toggleable pack chips showing loaded count per pack (Trail of Bits, Anthropic, Cloudflare, Find-CVE, BugHunter, Aegis Core).
- **Split-Pane (55% Chat & Tool Calls / 45% Knowledge Graph & Findings):**
  - Every agent action/tool/skill renders as a collapsible row (`tool_name`, `skill:...`, duration `ms`, expandable JSON Input/Output).
  - Right pane tabs: `Knowledge Graph` (Goals, Intents, Facts) · `Findings` · `Report & Patches`.

### C. Issues & Finding Details (`scan-results-page.tsx`, `vulnerability-details-page.tsx`)
- **Issues Table:** Compact inline filter bar (Search + Severity + Type + Status), clear `13px` rows, rectangular severity badges (`CRIT`, `HIGH`, `MED`, `LOW`), direct click to detail.
- **Finding Detail:**
  - Compact horizontal taint step rail (`1px` neutral border, `6px` status dot, active step uses `border-primary`).
  - Code viewer >= 60% width with `12.5px` monospace and line highlight.
  - Right inspector: structured `Root Cause`, `Data Flow`, `Remediation`, and clean `Automated Remediation & Patch Verification` card with Unified Diff + `Commit Branch` / `Push & Open PR`.

### D. CI/CD & Auto-PR (`integrations-page.tsx`)
- Real operational management page backed by DB (`ci_integrations`), never static copy-paste blocks alone:
  - Server readiness strip (`GITHUB_TOKEN`, `Webhook HMAC`).
  - `Connect Repository` form (`provider`, `owner/repo`, `Auto-Fix` severity threshold, `Auto-PR` toggle).
  - `Connected Repositories` table with live policy badges and delete action.
  - Downloadable `.github/workflows/aegis-sast.yml` generated from backend.

---

## 5. Mobbin Redesign Workflow (When Mobbin MCP Is Active)

When Mobbin MCP tools are available in the session:
1. Read `best-practices/SKILL.md` and `search/SKILL.md` first.
2. Search real desktop web SaaS screens (e.g., Linear, Datadog, GitHub, Vercel, Snyk, Sentry) for the exact screen type being redesigned (Dashboard, Table/Issues, Detail/Code Inspector, Settings/Integrations).
3. Extract layout proportions, typography scale, spacing rhythm, and surface contrast — then map them strictly into the Aegis token system above without introducing brand colors or AI slop.
