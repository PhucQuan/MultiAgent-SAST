"use client";

import { useMemo, useState, type CSSProperties, type ReactNode } from "react";
import {
  Activity,
  ArrowDownRight,
  ArrowUpRight,
  CalendarClock,
  FileWarning,
  Layers,
  Minus,
  RefreshCw,
  ScanLine,
  ShieldAlert,
  Sparkles,
  Trash2,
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
import type { BackendProject, BackendProjectScan } from "@/lib/aegis-api";
import type { NormalizedFinding, NormalizedReport, ReportSummaryCard } from "@/lib/report-types";

interface DashboardOverviewPageProps {
  reports: ReportSummaryCard[];
  projects?: BackendProject[];
  onOpenScan?: (scanId: string, projectId?: string) => void;
  onOpenFinding?: (finding: NormalizedFinding) => void;
  onRescanProject?: (project: BackendProject) => void;
  onDeleteProject?: (projectId: string, projectName: string) => void;
  onDeleteScan?: (scanId: string) => void;
  activeReport: NormalizedReport | null;
  onNavigateTab: (tab: string) => void;
  loading?: boolean;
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

function durationOf(scan: BackendProjectScan): string {
  const a = scan.started_at ? Date.parse(scan.started_at.replace(" ", "T")) : NaN;
  const b = scan.finished_at ? Date.parse(scan.finished_at.replace(" ", "T")) : NaN;
  if (!Number.isFinite(a) || !Number.isFinite(b)) return "—";
  const s = Math.max(1, Math.round((b - a) / 1000));
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
}

// ------------------------------------------------------------------------------------------ building blocks
function Card({ title, hint, action, children, className = "" }: { title?: string; hint?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`min-w-0 rounded-xl border border-border bg-surface shadow-[0_1px_2px_rgba(0,0,0,0.12)] ${className}`}>
      {title && (
        <header className="flex items-center justify-between gap-3 px-5 pt-4">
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

function Stat({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <section className="min-w-0 rounded-xl border border-border bg-surface p-5 shadow-[0_1px_2px_rgba(0,0,0,0.12)]" title={hint}>
      <h2 className="text-[12px] font-medium text-muted-foreground">{label}</h2>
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

function RiskRing({ score, color }: { score: number; color: string }) {
  const r = 30;
  const c = 2 * Math.PI * r;
  return (
    <svg viewBox="0 0 80 80" className="h-[78px] w-[78px] shrink-0 -rotate-90" aria-hidden="true">
      <circle cx="40" cy="40" r={r} fill="none" stroke="var(--surface-2)" strokeWidth="8" />
      <circle cx="40" cy="40" r={r} fill="none" stroke={color} strokeWidth="8" strokeLinecap="round" strokeDasharray={`${(score / 100) * c} ${c}`} />
    </svg>
  );
}

function Delta({ value, label }: { value: number | null; label?: string }) {
  if (value === null) return null;
  const Icon = value < 0 ? ArrowDownRight : value > 0 ? ArrowUpRight : Minus;
  const color = value < 0 ? "var(--sev-low)" : value > 0 ? "var(--sev-critical)" : "var(--text-muted)";
  return (
    <span className="inline-flex items-center gap-0.5 rounded-full px-2 py-0.5 text-[11px] font-medium" style={{ color, backgroundColor: `color-mix(in srgb, ${color} 14%, transparent)` }}>
      <Icon className="h-3 w-3" />
      {value > 0 ? "+" : ""}{value} vs previous scan{label ? ` (${label})` : ""}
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
        <button type="button" onClick={onAction} className="mt-4 rounded-lg bg-accent px-3.5 py-2 text-[12.5px] font-semibold text-accent-foreground hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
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
  error = null,
}: DashboardOverviewPageProps) {
  const [scopeProjectId, setScopeProjectId] = useState("all");
  const [range, setRange] = useState<RangeKey>("30d");
  const [now] = useState(() => Date.now());

  const scopedProjects = useMemo(
    () => (scopeProjectId === "all" ? projects : projects.filter((p) => p.id === scopeProjectId)),
    [projects, scopeProjectId],
  );
  const cutoff = now - (RANGE_OPTIONS.find((o) => o.value === range)?.ms ?? RANGE_OPTIONS[2].ms);
  const rangeScans = useMemo(
    () => scopedProjects
      .flatMap((project) => project.scans.map((scan) => ({ project, scan })))
      .filter(({ scan }) => {
        const t = scan.started_at ? Date.parse(scan.started_at.replace(" ", "T")) : NaN;
        return !Number.isFinite(t) || t >= cutoff;
      })
      .sort((a, b) => (b.scan.started_at ?? "").localeCompare(a.scan.started_at ?? "")),
    [scopedProjects, cutoff],
  );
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

  const weighted = counts.critical * 4 + counts.high * 0.4 + counts.medium * 0.1;
  const risk = Math.round(100 / (1 + weighted / 50));
  const grade = risk >= 90 ? "A" : risk >= 75 ? "B" : risk >= 55 ? "C" : risk >= 35 ? "D" : "F";
  const riskColor = risk >= 75 ? "var(--sev-low)" : risk >= 55 ? "var(--sev-medium)" : risk >= 35 ? "var(--sev-high)" : "var(--sev-critical)";

  const trend = useMemo(() => {
    const done = rangeScans.filter(({ scan }) => scan.status === "completed").slice().reverse().slice(-14);
    return done.map(({ scan, project }) => {
      const v = Object.fromEntries(SEVERITY_KEYS.map((k) => [k, scanSeverity(scan, k)])) as Record<SeverityKey, number>;
      return { name: `${shortDate(scan.started_at)} · ${project.name}`, ...v, total: SEVERITY_KEYS.reduce((n, k) => n + v[k], 0) };
    });
  }, [rangeScans]);

  const filesAnalyzed = latest.reduce((n, e) => n + (e.latest?.files_scanned ?? 0), 0);
  const lastScanAt = latest.map((e) => e.latest?.started_at).filter((v): v is string => Boolean(v)).sort((a, b) => b.localeCompare(a))[0] ?? null;
  const donut = SEVERITY_KEYS.filter((k) => counts[k] > 0).map((k) => ({ key: k, value: counts[k] }));
  const cweMax = Math.max(...insights.cwe.map(([, n]) => n), 1);
  const fileMax = Math.max(...insights.files.map((f) => f.count), 1);
  const recent = rangeScans.slice(0, 8);

  if (!loading && projects.length === 0) {
    return (
      <main className="min-h-0 flex-1 overflow-y-auto bg-background px-6 py-8">
        <div className="mx-auto max-w-3xl">
          <Card>
            <EmptyBlock icon={ShieldAlert} title="No scans yet" text="Upload a zip, point to a Git repository or paste a snippet. Results, trends and risk posture will appear here as soon as the first scan finishes." action="Run your first scan" onAction={() => onNavigateTab("new-scan")} />
          </Card>
        </div>
      </main>
    );
  }

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background px-4 py-6 sm:px-8">
      <div className="mx-auto w-full max-w-[1320px] space-y-6">
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="text-[24px] font-semibold tracking-[-0.02em] text-foreground">Security overview</h1>
            <p className="mt-1 text-[13px] text-muted-foreground">
              {scopedProjects.length} {scopedProjects.length === 1 ? "repository" : "repositories"} · {rangeScans.length} scans in the last {RANGE_OPTIONS.find((o) => o.value === range)?.label}
              {lastScanAt ? ` · last scan ${relativeTime(lastScanAt, now)}` : ""}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={scopeProjectId}
              onChange={(e) => setScopeProjectId(e.target.value)}
              aria-label="Repository scope"
              className="h-9 max-w-[220px] rounded-lg border border-border bg-surface px-3 text-[13px] font-medium text-foreground outline-none hover:bg-surface-2 focus-visible:ring-2 focus-visible:ring-accent"
            >
              <option value="all">All repositories ({projects.length})</option>
              {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            <div role="group" aria-label="Time range" className="inline-flex rounded-lg border border-border bg-surface p-0.5">
              {RANGE_OPTIONS.map((o) => (
                <button key={o.value} type="button" aria-pressed={range === o.value} onClick={() => setRange(o.value)}
                  className={`h-8 rounded-md px-3 text-[12.5px] font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${range === o.value ? "bg-surface-2 text-foreground" : "text-muted-foreground hover:text-foreground"}`}>
                  {o.value}
                </button>
              ))}
            </div>
          </div>
        </header>

        {error && <div role="alert" className="rounded-lg border border-[var(--sev-critical)] bg-[var(--sev-critical-bg)] px-4 py-2.5 text-[13px] text-[var(--sev-critical)]">{error}</div>}

        {/* ---- headline numbers ---- */}
        <section aria-label="Key metrics" className="grid gap-4 sm:grid-cols-2 min-[1180px]:grid-cols-4">
          <Stat label="Risk score" hint="Heuristic: 100 / (1 + W / 50) with W = 4 x Critical + 0.4 x High + 0.1 x Medium. It falls quickly at first and flattens, so it ranks repositories without hitting zero; it is not a certified rating.">
            <div className="mt-3 flex items-center gap-4">
              <div className="relative">
                <RiskRing score={risk} color={riskColor} />
                <span className="absolute inset-0 flex items-center justify-center text-[20px] font-bold" style={{ color: riskColor }}>{grade}</span>
              </div>
              <div>
                <p className="font-mono text-[30px] font-semibold leading-none text-foreground [font-variant-numeric:tabular-nums]">{risk}<span className="text-[15px] text-muted-foreground"> / 100</span></p>
                <p className="mt-1.5 text-[12px] leading-4 text-muted-foreground">Heuristic, from open Critical, High and Medium findings.</p>
              </div>
            </div>
          </Stat>

          <Stat label="Open findings" hint="Latest completed scan of each repository in scope.">
            <div className="mt-3 flex items-end justify-between gap-3">
              <p className="font-mono text-[34px] font-semibold leading-none text-foreground [font-variant-numeric:tabular-nums]">{total}</p>
              {hasPrevious && <Delta value={deltaTotal} label={comparable.length < latest.length ? `${comparable.length} of ${latest.length} repos` : undefined} />}
            </div>
            <div className="mt-4"><SeverityBar counts={counts} total={total} /></div>
            <div className="mt-3 grid grid-cols-4 gap-2">
              {(["critical", "high", "medium", "low"] as const).map((k) => (
                <div key={k}>
                  <p className="flex items-center gap-1.5 text-[11px] text-muted-foreground"><i className="h-2 w-2 rounded-full" style={{ backgroundColor: `var(--sev-${k})` }} />{SEVERITY_LABEL[k]}</p>
                  <p className="mt-0.5 font-mono text-[15px] font-semibold text-foreground [font-variant-numeric:tabular-nums]">{counts[k]}</p>
                </div>
              ))}
            </div>
          </Stat>

          <Stat label="Triage status" hint="How the findings of the latest scans were judged.">
            {aiVerdicts > 0 ? (
              <>
                <p className="mt-3 font-mono text-[34px] font-semibold leading-none text-foreground [font-variant-numeric:tabular-nums]">{aiVerdicts}<span className="ml-1.5 text-[14px] font-normal text-muted-foreground">AI verdicts</span></p>
                <div className="mt-4 flex h-2 w-full overflow-hidden rounded-full bg-surface-2" role="img" aria-label="Triage breakdown">
                  {TRIAGE_SEGMENTS.filter((s) => triage[s.key] > 0).map((s) => <div key={s.key} style={{ width: `${(triage[s.key] / Math.max(triageTotal, 1)) * 100}%`, backgroundColor: s.color }} title={`${s.label}: ${triage[s.key]}`} />)}
                </div>
                <div className="mt-3 grid grid-cols-2 gap-x-3 gap-y-1.5">
                  {TRIAGE_SEGMENTS.map((s) => (
                    <p key={s.key} className="flex items-center justify-between gap-2 text-[12px] text-muted-foreground">
                      <span className="flex items-center gap-1.5"><i className="h-2 w-2 rounded-full" style={{ backgroundColor: s.color }} />{s.label}</span>
                      <span className="font-mono text-foreground">{triage[s.key]}</span>
                    </p>
                  ))}
                </div>
              </>
            ) : (
              <div className="mt-3">
                <p className="font-mono text-[34px] font-semibold leading-none text-foreground [font-variant-numeric:tabular-nums]">{triage["needs-review"] || total}<span className="ml-1.5 text-[14px] font-normal text-muted-foreground">need review</span></p>
                <p className="mt-3 text-[12.5px] leading-5 text-muted-foreground">No AI verdicts yet: the latest scans ran without AI triage, so every finding waits for a human.</p>
                <button type="button" onClick={() => onNavigateTab("new-scan")} className="mt-3 inline-flex items-center gap-1.5 text-[12.5px] font-semibold text-accent hover:underline">
                  <Sparkles className="h-3.5 w-3.5" /> Scan again with AI triage
                </button>
              </div>
            )}
          </Stat>

          <Stat label="Coverage">
            <div className="mt-3 flex items-baseline gap-2">
              <p className="font-mono text-[34px] font-semibold leading-none text-foreground [font-variant-numeric:tabular-nums]">{latest.length}</p>
              <p className="text-[13px] text-muted-foreground">of {scopedProjects.length} repositories scanned</p>
            </div>
            <dl className="mt-4 space-y-1.5 text-[12.5px]">
              <div className="flex justify-between"><dt className="text-muted-foreground">Files analyzed</dt><dd className="font-mono text-foreground">{filesAnalyzed || "—"}</dd></div>
              <div className="flex justify-between"><dt className="text-muted-foreground">Last scan</dt><dd className="text-foreground">{relativeTime(lastScanAt, now)}</dd></div>
            </dl>
            <div className="mt-3 flex flex-wrap gap-1.5">
              {insights.langs.slice(0, 5).map(([lang]) => <span key={lang} className="rounded-full bg-surface-2 px-2.5 py-0.5 text-[11.5px] text-foreground">{lang}</span>)}
            </div>
          </Stat>
        </section>

        {/* ---- trend and distribution ---- */}
        <section aria-label="Findings analytics" className="grid gap-4 min-[1000px]:grid-cols-[minmax(0,2fr)_minmax(300px,1fr)]">
          <Card title="Findings over time" hint="Open findings per completed scan, stacked by severity">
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

        {/* ---- recent scans ---- */}
        <Card title="Recent scans" hint={`${recent.length} shown · last ${RANGE_OPTIONS.find((o) => o.value === range)?.label}`}>
          {recent.length ? (
            <div className="overflow-x-auto px-2 pb-2 pt-3">
              <table className="w-full min-w-[760px] border-collapse text-left text-[13px]">
                <thead>
                  <tr className="text-[11.5px] font-medium text-muted-foreground">
                    <th className="px-3 py-2 font-medium">Repository</th>
                    <th className="px-3 py-2 font-medium">Started</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 font-medium">Duration</th>
                    <th className="px-3 py-2 font-medium">Findings</th>
                    <th className="px-3 py-2 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {recent.map(({ project, scan }) => {
                    const color = scan.status === "completed" ? "var(--sev-low)" : scan.status === "failed" ? "var(--sev-critical)" : "var(--sev-medium)";
                    return (
                      <tr key={scan.scan_id} className="transition-colors hover:bg-surface-2">
                        <td className="max-w-[220px] truncate px-3 py-3 font-medium text-foreground" title={`${project.name} (${scan.scan_id})`}>{project.name}</td>
                        <td className="whitespace-nowrap px-3 py-3 text-muted-foreground" title={scan.started_at ?? ""}>{relativeTime(scan.started_at, now)}</td>
                        <td className="px-3 py-3">
                          <span className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11.5px] font-medium" style={{ color, backgroundColor: `color-mix(in srgb, ${color} 14%, transparent)` }}>
                            <i className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: color }} />{scan.status}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 font-mono text-[12.5px] text-muted-foreground">{durationOf(scan)}</td>
                        <td className="px-3 py-3">
                          <span className="flex items-center gap-3 font-mono text-[12.5px] [font-variant-numeric:tabular-nums]">
                            <span className="font-semibold text-foreground">{scan.total_findings ?? 0}</span>
                            {(["critical", "high", "medium"] as const).map((k) => (
                              <span key={k} className="flex items-center gap-1 text-muted-foreground" title={SEVERITY_LABEL[k]}><i className="h-2 w-2 rounded-full" style={{ backgroundColor: `var(--sev-${k})` }} />{scanSeverity(scan, k)}</span>
                            ))}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 text-right">
                          <button type="button" onClick={() => onOpenScan?.(scan.scan_id, project.id)} className="rounded-md px-2.5 py-1 text-[12.5px] font-medium text-accent hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">View</button>
                          {(onRescanProject || onDeleteScan || onDeleteProject) && (
                            <details className="group relative inline-block align-middle">
                              <summary aria-label="More scan actions" title="More scan actions" className="ml-1 inline-flex h-7 w-7 cursor-pointer list-none items-center justify-center rounded-md text-muted-foreground hover:bg-surface-2 hover:text-foreground">···</summary>
                              <div className="absolute right-0 top-full z-20 mt-1 min-w-44 rounded-lg border border-border bg-surface p-1 text-left shadow-lg">
                                {onRescanProject && (
                                  <button type="button" onClick={() => onRescanProject(project)} className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-[12.5px] text-foreground hover:bg-surface-2">
                                    <RefreshCw className="h-3.5 w-3.5 text-muted-foreground" />Re-scan repository
                                  </button>
                                )}
                                {onDeleteScan && (
                                  <button type="button" onClick={() => onDeleteScan(scan.scan_id)} className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-[12.5px] text-[var(--sev-critical)] hover:bg-[var(--sev-critical-bg)]">
                                    <Trash2 className="h-3.5 w-3.5" />Delete scan
                                  </button>
                                )}
                                {onDeleteProject && (
                                  <button type="button" onClick={() => onDeleteProject(project.id, project.name)} className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-[12.5px] text-[var(--sev-critical)] hover:bg-[var(--sev-critical-bg)]">
                                    <Trash2 className="h-3.5 w-3.5" />Delete repository
                                  </button>
                                )}
                              </div>
                            </details>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : <EmptyBlock icon={CalendarClock} title="No scans in this period" text="Choose a wider period or start a new scan." action="New scan" onAction={() => onNavigateTab("new-scan")} />}
        </Card>

        {loading && <div className="sr-only" role="status">Loading dashboard data</div>}
      </div>
    </main>
  );
}
