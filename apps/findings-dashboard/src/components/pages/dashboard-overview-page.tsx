"use client";

import { useEffect, useMemo, useState, type CSSProperties, type ReactNode } from "react";
import {
  Activity,
  ArrowDownRight,
  ArrowUpRight,
  FileWarning,
  RotateCw,
  Layers,
  Minus,
  ScanLine,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { ScanOperations } from "@/components/scan-operations";
import type { BackendProject, BackendProjectScan } from "@/lib/aegis-api";

interface DashboardOverviewPageProps {
  projects?: BackendProject[];
  onOpenScan?: (scanId: string, projectId?: string) => void;
  onRescanProject?: (project: BackendProject, scan: BackendProjectScan) => void;
  onDeleteProject?: (projectId: string, projectName: string) => void;
  onDeleteScan?: (scanId: string) => void;
  onNavigateTab: (tab: string) => void;
  loading?: boolean;
  onRefresh: () => void | Promise<void>;
  onNewScan: () => void;
  error?: string | null;
}

const SEVERITY_KEYS = ["critical", "high", "medium", "low", "info"] as const;
export type SeverityKey = (typeof SEVERITY_KEYS)[number];
const SEVERITY_LABEL: Record<SeverityKey, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
const SEVERITY_RANK: Record<SeverityKey, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const RANGE_OPTIONS = [
  { value: "24h", label: "24 hours", ms: 24 * 60 * 60 * 1000 },
  { value: "7d", label: "7 days", ms: 7 * 24 * 60 * 60 * 1000 },
  { value: "30d", label: "30 days", ms: 30 * 24 * 60 * 60 * 1000 },
] as const;
type RangeKey = (typeof RANGE_OPTIONS)[number]["value"];

const CWE_NAMES: Record<string, string> = {
  "CWE-20": "Improper input validation",
  "CWE-22": "Path traversal",
  "CWE-78": "OS command injection",
  "CWE-79": "Cross-site scripting (XSS)",
  "CWE-89": "SQL injection",
  "CWE-94": "Code injection",
  "CWE-200": "Information exposure",
  "CWE-250": "Excessive privileges",
  "CWE-284": "Improper access control",
  "CWE-287": "Improper authentication",
  "CWE-327": "Weak cryptographic algorithm",
  "CWE-328": "Weak hash",
  "CWE-330": "Weak random values",
  "CWE-489": "Debug code left enabled",
  "CWE-502": "Insecure deserialization",
  "CWE-601": "Open redirect",
  "CWE-611": "XML external entity (XXE)",
  "CWE-614": "Cookie without Secure flag",
  "CWE-798": "Hard-coded credentials",
  "CWE-915": "Mass assignment",
  "CWE-918": "Server-side request forgery (SSRF)",
  "CWE-939": "Missing URL scheme validation",
};

const TRIAGE_SEGMENTS = [
  { key: "confirmed", label: "Confirmed", color: "var(--sev-critical)" },
  { key: "likely", label: "Likely", color: "var(--sev-high)" },
  { key: "needs-review", label: "Needs review", color: "var(--sev-medium)" },
  { key: "suppressed", label: "Dismissed by AI", color: "var(--sev-low)" },
] as const;

function isSeverity(value: string): value is SeverityKey {
  return SEVERITY_KEYS.some((severity) => severity === value);
}

function scanSeverity(scan: BackendProjectScan, severity: SeverityKey) {
  return Number(scan.by_severity[severity] ?? 0);
}

function relativeTime(value: string | null, now: number): string {
  if (!value) return "—";
  const then = Date.parse(value.replace(" ", "T"));
  if (!Number.isFinite(then)) return "—";
  const minutes = Math.round((now - then) / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  const days = Math.round(hours / 24);
  if (days < 31) return `${days} d ago`;
  return new Date(then).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

function shortDate(value: string | null): string {
  if (!value) return "—";
  const date = new Date(value.replace(" ", "T"));
  return Number.isFinite(date.getTime())
    ? date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false })
    : "—";
}

function Card({ title, hint, action, children, className = "" }: { title?: string; hint?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`min-w-0 rounded-2xl border border-border bg-surface shadow-[0_1px_2px_rgba(16,24,40,0.06),0_8px_24px_-12px_rgba(16,24,40,0.12)] ${className}`}>
      {title && (
        <header className="flex items-center justify-between gap-3 px-5 pt-5">
          <div className="min-w-0">
            <h2 className="truncate text-[14px] font-semibold text-foreground">{title}</h2>
            {hint && <p className="mt-0.5 truncate text-[12px] text-muted-foreground">{hint}</p>}
          </div>
          {action}
        </header>
      )}
      {children}
    </section>
  );
}

function SeverityBar({ counts, total }: { counts: Record<SeverityKey, number>; total: number }) {
  return (
    <div className="flex h-2 w-full overflow-hidden rounded-full bg-surface-2" role="img" aria-label="Severity breakdown">
      {total > 0 && SEVERITY_KEYS.filter((k) => counts[k] > 0).map((k) => (
        <div key={k} style={{ width: `${(counts[k] / total) * 100}%`, backgroundColor: `var(--sev-${k})` }} title={`${SEVERITY_LABEL[k]}: ${counts[k]}`} />
      ))}
    </div>
  );
}

/** Colours that stay readable on the navy hero band in both themes. */
const HERO_SEV: Record<SeverityKey, string> = {
  critical: "#FF6B6B",
  high: "#FFA94D",
  medium: "#FCC419",
  low: "#74C0FC",
  info: "#ADB5BD",
};

function riskOf(weight: number) {
  const score = Math.round(100 / (1 + weight / 50));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
  const hero = score >= 75 ? "#51CF66" : score >= 55 ? HERO_SEV.medium : score >= 35 ? HERO_SEV.high : HERO_SEV.critical;
  const color = score >= 75 ? "var(--sev-low)" : score >= 55 ? "var(--sev-medium)" : score >= 35 ? "var(--sev-high)" : "var(--sev-critical)";
  return { score, grade, hero, color };
}

/** Half-circle gauge for the risk score (0 at the left, 100 at the right). */
function RiskGauge({ score, grade, color }: { score: number; grade: string; color: string }) {
  const r = 70;
  const half = Math.PI * r;
  return (
    <div className="relative h-[112px] w-[184px] shrink-0">
      <svg viewBox="0 0 184 104" className="h-[104px] w-[184px]" aria-hidden="true">
        <path d="M 22 92 A 70 70 0 0 1 162 92" fill="none" stroke="rgb(255 255 255 / 12%)" strokeWidth="14" strokeLinecap="round" />
        <path d="M 22 92 A 70 70 0 0 1 162 92" fill="none" stroke={color} strokeWidth="14" strokeLinecap="round"
          strokeDasharray={`${Math.max(score, 1) / 100 * half} ${half}`} style={{ filter: `drop-shadow(0 0 6px ${color}66)` }} />
      </svg>
      <div className="absolute inset-x-0 bottom-0 flex flex-col items-center">
        <p className="text-[34px] font-semibold leading-none tracking-tight text-white tabular-nums">{score}<span className="text-[14px] font-medium text-white/50">/100</span></p>
        <span className="mt-1 rounded-full px-2 py-0.5 text-[11px] font-bold tracking-wide" style={{ color, backgroundColor: `${color}22` }}>GRADE {grade}</span>
      </div>
    </div>
  );
}

function HeroTile({ label, value, sub, accent }: { label: string; value: ReactNode; sub?: ReactNode; accent?: string }) {
  return (
    <div className="min-w-0 rounded-xl border border-white/10 bg-white/[0.06] px-4 py-3 backdrop-blur-sm">
      <p className="flex items-center gap-1.5 text-[11.5px] font-medium text-white/60">
        {accent && <i className="h-2 w-2 rounded-full" style={{ backgroundColor: accent, boxShadow: `0 0 8px ${accent}` }} />}
        {label}
      </p>
      <p className="mt-1 text-[26px] font-semibold leading-none tracking-tight text-white tabular-nums">{value}</p>
      {sub && <div className="mt-1.5 text-[11.5px] text-white/55">{sub}</div>}
    </div>
  );
}

function IconCard({ icon: Icon, tint, title, hint, children }: { icon: typeof ScanLine; tint: string; title: string; hint?: string; children: ReactNode }) {
  return (
    <section className="min-w-0 rounded-2xl border border-border bg-surface p-5 shadow-[0_1px_2px_rgba(16,24,40,0.06),0_8px_24px_-12px_rgba(16,24,40,0.12)]" title={hint}>
      <header className="flex items-center gap-2.5">
        <span className="flex h-8 w-8 items-center justify-center rounded-lg" style={{ color: tint, backgroundColor: `color-mix(in srgb, ${tint} 13%, transparent)` }}>
          <Icon className="h-4 w-4" strokeWidth={1.9} />
        </span>
        <h2 className="text-[13px] font-semibold text-foreground">{title}</h2>
      </header>
      {children}
    </section>
  );
}

function Delta({ value, label, compact = false }: { value: number | null; label?: string; compact?: boolean }) {
  if (value === null) return null;
  const Icon = value < 0 ? ArrowDownRight : value > 0 ? ArrowUpRight : Minus;
  const color = value < 0 ? "var(--sev-low)" : value > 0 ? "var(--sev-critical)" : "var(--text-muted)";
  return (
    <span className="inline-flex items-center gap-0.5 whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] font-medium" style={{ color, backgroundColor: `color-mix(in srgb, ${color} 14%, transparent)` }}>
      <Icon className="h-3 w-3" />
      {value > 0 ? "+" : ""}{value}{compact ? "" : " vs previous scan"}{label ? ` (${label})` : ""}
    </span>
  );
}

function SeverityBadge({ severity }: { severity: SeverityKey }) {
  const vars = { color: `var(--sev-${severity})`, backgroundColor: `var(--sev-${severity}-bg)`, borderColor: `var(--sev-${severity}-bg)` } satisfies CSSProperties;
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-medium" style={vars}>
      <i className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: `var(--sev-${severity})` }} />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

function TrendTooltip({ active, payload, label }: { active?: boolean; payload?: Array<{ payload?: Record<string, string | number> }>; label?: string }) {
  if (!active || !payload?.length) return null;
  const row = payload[0]?.payload ?? {};
  return (
    <div className="rounded-lg border border-border bg-surface px-3 py-2.5 text-[12px] shadow-lg">
      <p className="mb-1.5 font-medium text-foreground">{label}</p>
      {SEVERITY_KEYS.filter((s) => Number(row[s] ?? 0) > 0).map((s) => (
        <div key={s} className="flex items-center justify-between gap-6">
          <span className="flex items-center gap-1.5 text-muted-foreground"><i className="h-2 w-2 rounded-full" style={{ backgroundColor: `var(--sev-${s})` }} />{SEVERITY_LABEL[s]}</span>
          <span className="font-mono text-foreground">{Number(row[s])}</span>
        </div>
      ))}
      <div className="mt-1.5 flex justify-between border-t border-border pt-1.5 text-muted-foreground"><span>Total</span><span className="font-mono text-foreground">{Number(row.total ?? 0)}</span></div>
    </div>
  );
}

function EmptyBlock({ icon: Icon, title, text, action, onAction }: { icon: typeof ScanLine; title: string; text: string; action?: string; onAction?: () => void }) {
  return (
    <div className="flex min-h-[160px] flex-col items-center justify-center px-6 py-8 text-center">
      <span className="mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-surface-2 text-muted-foreground"><Icon className="h-5 w-5" strokeWidth={1.6} /></span>
      <p className="text-[14px] font-semibold text-foreground">{title}</p>
      <p className="mt-1 max-w-sm text-[12.5px] leading-5 text-muted-foreground">{text}</p>
      {action && onAction && (
        <button type="button" onClick={onAction} className="mt-4 rounded-lg bg-primary px-3.5 py-2 text-[12.5px] font-semibold text-primary-foreground hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
          {action}
        </button>
      )}
    </div>
  );
}

// ------------------------------------------------------------------------------------------ page
export function DashboardOverviewPage({
  projects = [],
  onOpenScan,
  onRescanProject,
  onDeleteProject,
  onDeleteScan,
  onNavigateTab,
  loading = false,
  onRefresh,
  onNewScan,
  error = null,
}: DashboardOverviewPageProps) {
  const [scopeProjectId, setScopeProjectId] = useState("all");
  const [range, setRange] = useState<RangeKey>("30d");
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000);   // keeps "x min ago" honest
    return () => window.clearInterval(timer);
  }, []);

  const scopedProjects = useMemo(
    () => (scopeProjectId === "all" ? projects : projects.filter((p) => p.id === scopeProjectId)),
    [projects, scopeProjectId],
  );
  const cutoff = now - (RANGE_OPTIONS.find((o) => o.value === range)?.ms ?? RANGE_OPTIONS[2].ms);
  const latest = useMemo(
    () => scopedProjects.map((project) => {
      const done = project.scans.filter((s) => s.status === "completed").sort((a, b) => (b.started_at ?? "").localeCompare(a.started_at ?? ""));
      return { project, latest: done[0], previous: done[1] };
    }).filter((e) => Boolean(e.latest)),
    [scopedProjects],
  );

  const counts = useMemo(() => {
    const c: Record<SeverityKey, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const { latest: l } of latest) for (const k of SEVERITY_KEYS) c[k] += l ? scanSeverity(l, k) : 0;
    return c;
  }, [latest]);
  const total = SEVERITY_KEYS.reduce((n, k) => n + counts[k], 0);
  // Chỉ so sánh những kho có lượt quét trước đó, để con số chênh lệch không lẫn kho mới quét lần đầu.
  const comparable = latest.filter((e) => Boolean(e.previous));
  const hasPrevious = comparable.length > 0;
  const deltaTotal = comparable.reduce(
    (n, { latest: l, previous }) => n + SEVERITY_KEYS.reduce((m, k) => m + (l ? scanSeverity(l, k) : 0) - (previous ? scanSeverity(previous, k) : 0), 0),
    0,
  );

  const triage = useMemo(() => {
    const t: Record<string, number> = { confirmed: 0, likely: 0, "needs-review": 0, suppressed: 0 };
    for (const { latest: l } of latest) for (const seg of TRIAGE_SEGMENTS) t[seg.key] += Number(l?.by_triage?.[seg.key] ?? 0);
    return t;
  }, [latest]);
  const triageTotal = TRIAGE_SEGMENTS.reduce((n, s) => n + triage[s.key], 0);
  const aiVerdicts = triage.confirmed + triage.likely + triage.suppressed;

  const insights = useMemo(() => {
    const cwe = new Map<string, number>();
    const langs = new Map<string, number>();
    const files: Array<{ path: string; count: number; severity: SeverityKey; repo: string }> = [];
    for (const { project, latest: l } of latest) {
      const ins = l?.insights;
      if (!ins) continue;
      for (const [k, n] of ins.top_cwe) cwe.set(k, (cwe.get(k) ?? 0) + n);
      for (const [k, n] of Object.entries(ins.languages)) langs.set(k, (langs.get(k) ?? 0) + n);
      for (const f of ins.top_files) files.push({ path: f.path, count: f.count, severity: isSeverity(f.severity) ? f.severity : "info", repo: project.name });
    }
    files.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.count - a.count);
    return {
      cwe: [...cwe.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6),
      langs: [...langs.entries()].sort((a, b) => b[1] - a[1]),
      files: files.slice(0, 6),
    };
  }, [latest]);

  const risk = riskOf(counts.critical * 4 + counts.high * 0.4 + counts.medium * 0.1);

  // Portfolio trend: after every completed scan, the open findings of all repositories in scope, each counted from its
  // latest scan so far. Plotting raw per-scan totals would put a 300-finding repo next to a 1-finding repo and draw spikes.
  const trend = useMemo(() => {
    const done = scopedProjects
      .flatMap((project) => project.scans.filter((s) => s.status === "completed").map((scan) => ({ project, scan })))
      .sort((a, b) => (a.scan.started_at ?? "").localeCompare(b.scan.started_at ?? ""));
    const current = new Map<string, Record<SeverityKey, number>>();
    const points = done.map(({ project, scan }) => {
      current.set(project.id, Object.fromEntries(SEVERITY_KEYS.map((k) => [k, scanSeverity(scan, k)])) as Record<SeverityKey, number>);
      const sums = Object.fromEntries(SEVERITY_KEYS.map((k) => [k, [...current.values()].reduce((n, v) => n + v[k], 0)])) as Record<SeverityKey, number>;
      const t = scan.started_at ? Date.parse(scan.started_at.replace(" ", "T")) : NaN;
      return { t, name: `${shortDate(scan.started_at)} · ${project.name}`, ...sums, total: SEVERITY_KEYS.reduce((n, k) => n + sums[k], 0) };
    });
    return points.filter((p) => !Number.isFinite(p.t) || p.t >= cutoff).slice(-30);
  }, [scopedProjects, cutoff]);

  // One row per repository, riskiest first, from its latest completed scan.
  const repoRows = useMemo(() => latest.map(({ project, latest: l, previous }) => {
    const sev = Object.fromEntries(SEVERITY_KEYS.map((k) => [k, l ? scanSeverity(l, k) : 0])) as Record<SeverityKey, number>;
    const open = SEVERITY_KEYS.reduce((n, k) => n + sev[k], 0);
    const prevOpen = previous ? SEVERITY_KEYS.reduce((n, k) => n + scanSeverity(previous, k), 0) : null;
    const w = sev.critical * 4 + sev.high * 0.4 + sev.medium * 0.1;
    return { project, scan: l!, sev, open, delta: prevOpen === null ? null : open - prevOpen,
      review: Number(l?.by_triage?.["needs-review"] ?? 0), weight: w };
  }).sort((a, b) => b.weight - a.weight || b.open - a.open), [latest]);
  const nameCount = projects.reduce<Record<string, number>>((m, p) => ({ ...m, [p.name]: (m[p.name] ?? 0) + 1 }), {});
  const projectLabel = (p: BackendProject) => {
    if ((nameCount[p.name] ?? 0) < 2) return p.name;
    // Paths look like "Uploaded: app.zip" or "Autonomous Agent: app"; the source kind tells same-named projects apart.
    const kind = /^[A-Za-z][A-Za-z ]+:\s/.test(p.path || "") ? p.path.split(":")[0] : "";
    return `${p.name} (${kind || p.id.slice(-6)})`;
  };

  const filesAnalyzed = latest.reduce((n, e) => n + (e.latest?.files_scanned ?? 0), 0);
  const lastScanAt = latest.map((e) => e.latest?.started_at).filter((v): v is string => Boolean(v)).sort((a, b) => b.localeCompare(a))[0] ?? null;
  const donut = SEVERITY_KEYS.filter((k) => counts[k] > 0).map((k) => ({ key: k, value: counts[k] }));
  const cweMax = Math.max(...insights.cwe.map(([, n]) => n), 1);
  const fileMax = Math.max(...insights.files.map((f) => f.count), 1);
  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background px-4 py-6 sm:px-8">
      <div className="mx-auto w-full max-w-[1320px] space-y-6">
        {/* ---- hero: title, risk gauge and headline numbers on the navy brand band ---- */}
        <section aria-label="Security posture" className="relative overflow-hidden rounded-2xl bg-[image:var(--rail-bg)] text-white shadow-[0_12px_40px_-16px_rgba(11,21,51,0.65)]">
          <div aria-hidden="true" className="pointer-events-none absolute -right-24 -top-24 h-72 w-72 rounded-full bg-[radial-gradient(circle,rgba(99,102,241,0.35),transparent_65%)]" />
          <div aria-hidden="true" className="pointer-events-none absolute -bottom-32 left-1/3 h-72 w-72 rounded-full bg-[radial-gradient(circle,rgba(56,189,248,0.18),transparent_65%)]" />
          <div className="relative flex flex-wrap items-start justify-between gap-4 px-6 pt-6 sm:px-7">
            <div className="min-w-0">
              <p className="text-[11.5px] font-semibold uppercase tracking-[0.14em] text-[var(--rail-accent)]">Aegis security posture</p>
              <h1 className="mt-1 text-[26px] font-semibold tracking-[-0.02em]">Security overview</h1>
              <p className="mt-1 text-[13px] text-white/60">
                Latest scan of each repository · {scopedProjects.length} {scopedProjects.length === 1 ? "repository" : "repositories"}
                {lastScanAt ? ` · last scan ${relativeTime(lastScanAt, now)}` : ""}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={scopeProjectId}
                onChange={(e) => setScopeProjectId(e.target.value)}
                aria-label="Repository scope"
                className="h-9 max-w-[220px] rounded-lg border border-white/15 bg-white/10 px-3 text-[13px] font-medium text-white outline-none hover:bg-white/15 focus-visible:ring-2 focus-visible:ring-[var(--rail-accent)] [&>option]:text-black"
              >
                <option value="all">All repositories ({projects.length})</option>
                {projects.map((p) => <option key={p.id} value={p.id}>{projectLabel(p)}</option>)}
              </select>
              <button type="button" onClick={onNewScan}
                className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-white px-3.5 text-[13px] font-semibold text-[#0B1533] shadow-sm hover:bg-white/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--rail-accent)]">
                <ScanLine className="h-4 w-4" /> New scan
              </button>
            </div>
          </div>

          {latest.length > 0 && (
            <div className="relative grid gap-5 px-6 pb-6 pt-5 sm:px-7 min-[1100px]:grid-cols-[auto_minmax(0,1fr)] min-[1100px]:items-center">
              <div className="flex items-center gap-5" title="Heuristic: 100 / (1 + W / 50) with W = 4 x Critical + 0.4 x High + 0.1 x Medium. It ranks repositories; it is not a certified rating.">
                <RiskGauge score={risk.score} grade={risk.grade} color={risk.hero} />
                <div className="max-w-[180px]">
                  <p className="text-[13px] font-semibold">Risk score</p>
                  <p className="mt-1 text-[12px] leading-[1.45] text-white/55">Weighted by open Critical, High and Medium findings across the repositories in scope.</p>
                </div>
              </div>
              <div className="grid gap-3 sm:grid-cols-2 min-[1280px]:grid-cols-4">
                <HeroTile label="Open findings" value={total}
                  sub={hasPrevious ? <span className={deltaTotal > 0 ? "text-[#FF8787]" : deltaTotal < 0 ? "text-[#69DB7C]" : ""}>{deltaTotal > 0 ? "▲ +" : deltaTotal < 0 ? "▼ " : ""}{deltaTotal} vs previous scan</span> : "First scan of each repository"} />
                <HeroTile label="Critical" accent={HERO_SEV.critical} value={counts.critical} sub={`${counts.high} high · ${counts.medium} medium`} />
                <HeroTile label="Confirmed or likely (AI)" accent={HERO_SEV.high} value={triage.confirmed + triage.likely}
                  sub={aiVerdicts > 0 ? `${triage.suppressed} dismissed as false positive` : "No AI triage in latest scans"} />
                <HeroTile label="Needs review" accent={HERO_SEV.low} value={triage["needs-review"]} sub={`${latest.length} of ${scopedProjects.length} repositories scanned`} />
              </div>
            </div>
          )}
          {latest.length > 0 && (
            <div className="relative flex h-1.5 w-full" role="img" aria-label="Severity breakdown">
              {total > 0 && SEVERITY_KEYS.filter((k) => counts[k] > 0).map((k) => (
                <div key={k} style={{ width: `${(counts[k] / total) * 100}%`, backgroundColor: HERO_SEV[k] }} title={`${SEVERITY_LABEL[k]}: ${counts[k]}`} />
              ))}
            </div>
          )}
        </section>

        {latest.length === 0 && (
          <ScanOperations projects={scopedProjects} loading={loading} error={error}
            onRefresh={onRefresh} onNewScan={onNewScan}
            onOpenScan={onOpenScan} onRescanProject={onRescanProject}
            onDeleteScan={onDeleteScan} onDeleteProject={onDeleteProject} />
        )}

        {latest.length > 0 && <>
        {/* ---- breakdown cards ---- */}
        <section aria-label="Key metrics" className="grid gap-4 md:grid-cols-3">
          <IconCard icon={ShieldAlert} tint="var(--sev-critical)" title="Open findings by severity" hint="Latest completed scan of each repository in scope.">
            <div className="mt-4 flex items-end justify-between gap-3">
              <p className="text-[32px] font-semibold leading-none tracking-tight text-foreground tabular-nums">{total}</p>
              {hasPrevious && <Delta value={deltaTotal} compact label={comparable.length < latest.length ? `${comparable.length}/${latest.length} repos` : undefined} />}
            </div>
            <div className="mt-4"><SeverityBar counts={counts} total={total} /></div>
            <ul className="mt-4 space-y-2">
              {(["critical", "high", "medium", "low"] as const).map((k) => (
                <li key={k} className="flex items-center gap-2 text-[12.5px]">
                  <i className="h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: `var(--sev-${k})` }} />
                  <span className="w-16 text-muted-foreground">{SEVERITY_LABEL[k]}</span>
                  <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-2">
                    <span className="block h-full rounded-full" style={{ width: `${total ? (counts[k] / total) * 100 : 0}%`, backgroundColor: `var(--sev-${k})` }} />
                  </span>
                  <span className="w-10 text-right font-semibold text-foreground tabular-nums">{counts[k]}</span>
                </li>
              ))}
            </ul>
          </IconCard>

          <IconCard icon={Sparkles} tint="var(--accent)" title="AI triage" hint="How the findings of the latest scans were judged.">
            {aiVerdicts > 0 ? (
              <>
                <div className="mt-4 flex items-baseline gap-2">
                  <p className="text-[32px] font-semibold leading-none tracking-tight text-foreground tabular-nums">{aiVerdicts}</p>
                  <p className="text-[12.5px] text-muted-foreground">verdicts with cited evidence</p>
                </div>
                <div className="mt-4 flex h-2 w-full gap-0.5 overflow-hidden rounded-full" role="img" aria-label="Triage breakdown">
                  {TRIAGE_SEGMENTS.filter((t) => triage[t.key] > 0).map((t) => <div key={t.key} className="h-full first:rounded-l-full last:rounded-r-full" style={{ width: `${(triage[t.key] / Math.max(triageTotal, 1)) * 100}%`, backgroundColor: t.color }} title={`${t.label}: ${triage[t.key]}`} />)}
                </div>
                <dl className="mt-4 grid grid-cols-2 gap-2">
                  {TRIAGE_SEGMENTS.map((t) => (
                    <div key={t.key} className="rounded-lg bg-surface-2/70 px-3 py-2">
                      <dt className="flex items-center gap-1.5 text-[11.5px] text-muted-foreground"><i className="h-2 w-2 rounded-full" style={{ backgroundColor: t.color }} />{t.label}</dt>
                      <dd className="mt-0.5 text-[17px] font-semibold text-foreground tabular-nums">{triage[t.key]}</dd>
                    </div>
                  ))}
                </dl>
              </>
            ) : (
              <div className="mt-4">
                <p className="text-[32px] font-semibold leading-none tracking-tight text-foreground tabular-nums">{triage["needs-review"] || total}<span className="ml-2 text-[13px] font-normal text-muted-foreground">need review</span></p>
                <p className="mt-3 text-[12.5px] leading-5 text-muted-foreground">No AI verdicts yet: the latest scans ran without AI triage, so every finding waits for a human.</p>
                <button type="button" onClick={() => onNavigateTab("new-scan")} className="mt-3 inline-flex items-center gap-1.5 text-[12.5px] font-semibold text-accent hover:underline">
                  <Sparkles className="h-3.5 w-3.5" /> Scan again with AI triage
                </button>
              </div>
            )}
          </IconCard>

          <IconCard icon={Layers} tint="#7C3AED" title="Coverage">
            <div className="mt-4 flex items-baseline gap-2">
              <p className="text-[32px] font-semibold leading-none tracking-tight text-foreground tabular-nums">{latest.length}<span className="text-[18px] text-muted-foreground">/{scopedProjects.length}</span></p>
              <p className="text-[12.5px] text-muted-foreground">repositories scanned</p>
            </div>
            <dl className="mt-4 divide-y divide-border rounded-lg border border-border text-[12.5px]">
              <div className="flex justify-between px-3 py-2"><dt className="text-muted-foreground">Files analyzed</dt><dd className="font-semibold text-foreground tabular-nums">{filesAnalyzed || "—"}</dd></div>
              <div className="flex justify-between px-3 py-2"><dt className="text-muted-foreground">Last scan</dt><dd className="font-medium text-foreground">{relativeTime(lastScanAt, now)}</dd></div>
            </dl>
            <p className="mt-4 text-[11.5px] font-medium text-muted-foreground">Languages</p>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {insights.langs.slice(0, 6).map(([lang, n]) => (
                <span key={lang} className="inline-flex items-center gap-1 rounded-md border border-border bg-surface-2/60 px-2 py-0.5 text-[11.5px] text-foreground">
                  {lang}<span className="text-muted-foreground tabular-nums">{n}</span>
                </span>
              ))}
            </div>
          </IconCard>
        </section>

        {/* ---- repositories at a glance ---- */}
        <Card title="Repositories" hint="Latest completed scan of each repository, riskiest first" className="overflow-hidden"
          action={<span className="rounded-full bg-surface-2 px-2.5 py-0.5 text-[12px] font-medium text-muted-foreground tabular-nums">{repoRows.length}</span>}>
          <div className="overflow-x-auto">
            <table className="mt-4 w-full min-w-[820px] text-left text-[12.5px]">
              <thead className="border-y border-border bg-surface-2/60 text-[11px] uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-5 py-2.5 font-semibold">Repository</th>
                  <th className="px-3 py-2.5 font-semibold" title="Same heuristic as the overall risk score, for this repository only">Risk</th>
                  <th className="px-3 py-2 font-semibold">Last scan</th>
                  <th className="px-3 py-2 font-semibold">Open findings</th>
                  <th className="px-3 py-2 font-semibold" title="Open findings compared with the previous scan of the same repository">Change</th>
                  <th className="px-3 py-2 font-semibold">Needs review</th>
                  <th className="px-5 py-2 text-right font-semibold">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {repoRows.map(({ project, scan, sev, open, delta, review, weight }) => {
                  const rowRisk = riskOf(weight);
                  const top = SEVERITY_KEYS.find((k) => sev[k] > 0) ?? "info";
                  return (
                  <tr key={project.id} className="transition-colors hover:bg-surface-2/50">
                    <td className="max-w-[300px] px-5 py-3.5">
                      <div className="flex items-center gap-3">
                        <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg text-[14px] font-bold uppercase"
                          style={{ color: `var(--sev-${top})`, backgroundColor: `var(--sev-${top}-bg)` }} aria-hidden="true">
                          {project.name.slice(0, 1)}
                        </span>
                        <div className="min-w-0">
                          <button type="button" onClick={() => onOpenScan?.(scan.scan_id, project.id)} className="block max-w-full truncate text-left text-[13px] font-semibold text-foreground hover:text-primary hover:underline" title={project.path}>
                            {projectLabel(project)}
                          </button>
                          <p className="truncate text-[11.5px] text-muted-foreground" title={project.path}>{project.path}</p>
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-3.5">
                      <span className="inline-flex items-center gap-1.5" title={`Risk ${rowRisk.score}/100`}>
                        <span className="flex h-7 w-7 items-center justify-center rounded-full text-[12px] font-bold"
                          style={{ color: rowRisk.color, backgroundColor: `color-mix(in srgb, ${rowRisk.color} 14%, transparent)`, boxShadow: `inset 0 0 0 1.5px color-mix(in srgb, ${rowRisk.color} 45%, transparent)` }}>
                          {rowRisk.grade}
                        </span>
                        <span className="text-[12px] text-muted-foreground tabular-nums">{rowRisk.score}</span>
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3.5 text-muted-foreground" title={scan.started_at ?? undefined}>{relativeTime(scan.started_at, now)}</td>
                    <td className="px-3 py-3.5">
                      <div className="mb-1.5 flex h-1.5 w-[168px] overflow-hidden rounded-full bg-surface-2">
                        {open > 0 && SEVERITY_KEYS.filter((k) => sev[k] > 0).map((k) => <span key={k} style={{ width: `${(sev[k] / open) * 100}%`, backgroundColor: `var(--sev-${k})` }} />)}
                      </div>
                      <div className="flex items-center gap-1 text-[11px] tabular-nums">
                        <span className="w-9 text-[13px] font-semibold text-foreground">{open}</span>
                        {(["critical", "high", "medium", "low"] as const).map((k) => (
                          <span key={k} title={`${SEVERITY_LABEL[k]}: ${sev[k]}`}
                            className={`rounded-md px-1.5 py-0.5 ${sev[k] ? "font-semibold" : "opacity-35"}`}
                            style={{ color: `var(--sev-${k})`, backgroundColor: `var(--sev-${k}-bg)` }}>
                            {SEVERITY_LABEL[k][0]}{sev[k]}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3 py-3.5">{delta === null ? <span className="text-muted-foreground">first scan</span> : <Delta value={delta} compact />}</td>
                    <td className="px-3 py-3.5 font-semibold text-foreground tabular-nums">{review || "—"}</td>
                    <td className="px-5 py-3.5">
                      <div className="flex justify-end gap-1.5">
                        <button type="button" onClick={() => onOpenScan?.(scan.scan_id, project.id)}
                          className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-2.5 text-[12px] font-medium text-foreground hover:bg-surface-2">
                          Open <ArrowUpRight className="h-3.5 w-3.5" />
                        </button>
                        {onRescanProject && (
                          <button type="button" onClick={() => onRescanProject(project, scan)} title="Scan this repository again with the same settings"
                            className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-2.5 text-[12px] font-medium text-foreground hover:bg-surface-2">
                            <RotateCw className="h-3.5 w-3.5" /> Rescan
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>

        <ScanOperations projects={scopedProjects} loading={loading} error={error}
          onRefresh={onRefresh} onNewScan={onNewScan}
          onOpenScan={onOpenScan} onRescanProject={onRescanProject}
          onDeleteScan={onDeleteScan} onDeleteProject={onDeleteProject} />

        {/* ---- trend and distribution ---- */}
        <section aria-label="Findings analytics" className="grid gap-4 min-[1000px]:grid-cols-[minmax(0,2fr)_minmax(300px,1fr)]">
          <Card title="Open findings over time"
            hint={scopeProjectId === "all" ? "All repositories in scope, counted after each completed scan" : "After each completed scan of this repository"}
            action={
              <div role="group" aria-label="Time range" className="inline-flex rounded-lg border border-border bg-surface p-0.5">
                {RANGE_OPTIONS.map((o) => (
                  <button key={o.value} type="button" aria-pressed={range === o.value} onClick={() => setRange(o.value)}
                    className={`h-7 rounded-md px-2.5 text-[12px] font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${range === o.value ? "bg-surface-2 text-foreground" : "text-muted-foreground hover:text-foreground"}`}>
                    {o.value}
                  </button>
                ))}
              </div>
            }>
            {trend.length ? (
              <div className="h-[260px] px-3 pb-3 pt-4">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={trend} margin={{ top: 8, right: 12, bottom: 0, left: -8 }}>
                    <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 4" />
                    <XAxis dataKey="name" tick={{ fill: "var(--text-muted)", fontSize: 11 }} axisLine={false} tickLine={false} interval="preserveStartEnd" minTickGap={24} tickFormatter={(v: string) => v.split(" · ")[0]} />
                    <YAxis allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 11 }} axisLine={false} tickLine={false} width={40} />
                    <Tooltip content={<TrendTooltip />} cursor={{ stroke: "var(--border)" }} />
                    {[...SEVERITY_KEYS].reverse().map((k) => (
                      <Area key={k} type="monotone" dataKey={k} stackId="s" stroke={`var(--sev-${k})`} fill={`var(--sev-${k})`} fillOpacity={0.55} strokeWidth={1.5} isAnimationActive={false} />
                    ))}
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            ) : <EmptyBlock icon={Activity} title="No completed scans in this period" text="Choose a wider period or start a new scan." action="New scan" onAction={() => onNavigateTab("new-scan")} />}
          </Card>

          <Card title="Severity distribution" hint={`${total} open findings`}>
            <div className="flex flex-col items-center gap-5 px-5 pb-5 pt-4">
              <div className="relative h-[170px] w-[170px]">
                {donut.length ? (
                  <>
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie data={donut} dataKey="value" nameKey="key" innerRadius={58} outerRadius={82} paddingAngle={2} stroke="none" isAnimationActive={false}>
                          {donut.map(({ key }) => <Cell key={key} fill={`var(--sev-${key})`} />)}
                        </Pie>
                        <Tooltip contentStyle={{ backgroundColor: "var(--surface)", borderColor: "var(--border)", borderRadius: 8, color: "var(--text)", fontSize: 12 }} formatter={(v, n) => [v, SEVERITY_LABEL[String(n) as SeverityKey] ?? String(n)]} />
                      </PieChart>
                    </ResponsiveContainer>
                    <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                      <span className="font-mono text-[28px] font-semibold text-foreground [font-variant-numeric:tabular-nums]">{total}</span>
                      <span className="text-[11px] text-muted-foreground">findings</span>
                    </div>
                  </>
                ) : <div className="flex h-full items-center justify-center rounded-full border border-dashed border-border text-[12px] text-muted-foreground">No findings</div>}
              </div>
              <ul className="grid w-full grid-cols-2 gap-x-6 gap-y-2">
                {SEVERITY_KEYS.filter((k) => k !== "info" || counts.info > 0).map((k) => (
                  <li key={k} className="flex items-center justify-between text-[12.5px]">
                    <span className="flex items-center gap-2 text-muted-foreground"><i className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: `var(--sev-${k})` }} />{SEVERITY_LABEL[k]}</span>
                    <span className="font-mono text-foreground [font-variant-numeric:tabular-nums]">{counts[k]}</span>
                  </li>
                ))}
              </ul>
            </div>
          </Card>
        </section>

        {/* ---- where the risk is ---- */}
        <section aria-label="Where the risk is" className="grid gap-4 min-[1000px]:grid-cols-2">
          <Card title="Most common weaknesses" hint="Open findings by CWE" action={<Layers className="h-4 w-4 text-muted-foreground" />}>
            {insights.cwe.length ? (
              <ul className="space-y-4 px-5 pb-5 pt-4">
                {insights.cwe.map(([cwe, n]) => (
                  <li key={cwe}>
                    <div className="mb-1.5 flex items-baseline justify-between gap-3">
                      <span className="min-w-0 truncate text-[13px] text-foreground" title={`${cwe} ${CWE_NAMES[cwe] ?? ""}`}>
                        <span className="font-mono text-[12px] text-muted-foreground">{cwe}</span>
                        <span className="ml-2">{CWE_NAMES[cwe] ?? "See rule details"}</span>
                      </span>
                      <span className="shrink-0 font-mono text-[13px] font-semibold text-foreground [font-variant-numeric:tabular-nums]">{n}</span>
                    </div>
                    <div className="h-1.5 overflow-hidden rounded-full bg-surface-2"><div className="h-full rounded-full bg-accent" style={{ width: `${(n / cweMax) * 100}%` }} /></div>
                  </li>
                ))}
              </ul>
            ) : <EmptyBlock icon={Layers} title="No weakness data yet" text="CWE breakdown appears after a scan that reports CWE identifiers." />}
          </Card>

          <Card title="Riskiest files" hint="Highest severity first" action={<button type="button" onClick={() => onNavigateTab("scan-results")} className="text-[12.5px] font-medium text-accent hover:underline">View all issues</button>}>
            {insights.files.length ? (
              <ul className="divide-y divide-border px-5 pb-2 pt-2">
                {insights.files.map((f) => (
                  <li key={`${f.repo}:${f.path}`} className="flex items-center gap-3 py-3">
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-mono text-[12.5px] text-foreground" title={f.path}>{f.path}</p>
                      <div className="mt-1.5 flex items-center gap-2">
                        <div className="h-1 w-24 overflow-hidden rounded-full bg-surface-2"><div className="h-full rounded-full" style={{ width: `${(f.count / fileMax) * 100}%`, backgroundColor: `var(--sev-${f.severity})` }} /></div>
                        <span className="truncate text-[11.5px] text-muted-foreground">{f.count} findings{scopeProjectId === "all" ? ` · ${f.repo}` : ""}</span>
                      </div>
                    </div>
                    <SeverityBadge severity={f.severity} />
                  </li>
                ))}
              </ul>
            ) : <EmptyBlock icon={FileWarning} title="No risky files to show" text="Scan a repository to see which files carry the most risk." action="New scan" onAction={() => onNavigateTab("new-scan")} />}
          </Card>
        </section>

        </>}

        {loading && <div className="sr-only" role="status">Loading dashboard data</div>}
      </div>
    </main>
  );
}
