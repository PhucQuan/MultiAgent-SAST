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

  const weighted = counts.critical * 4 + counts.high * 0.4 + counts.medium * 0.1;
  const risk = Math.round(100 / (1 + weighted / 50));
  const grade = risk >= 90 ? "A" : risk >= 75 ? "B" : risk >= 55 ? "C" : risk >= 35 ? "D" : "F";
  const riskColor = risk >= 75 ? "var(--sev-low)" : risk >= 55 ? "var(--sev-medium)" : risk >= 35 ? "var(--sev-high)" : "var(--sev-critical)";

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
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="text-[24px] font-semibold tracking-[-0.02em] text-foreground">Security overview</h1>
            <p className="mt-1 text-[13px] text-muted-foreground">
              Current state from the latest scan of each repository · {scopedProjects.length} {scopedProjects.length === 1 ? "repository" : "repositories"}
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
              {projects.map((p) => <option key={p.id} value={p.id}>{projectLabel(p)}</option>)}
            </select>
            <button type="button" onClick={onNewScan}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-primary px-3.5 text-[13px] font-semibold text-primary-foreground hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
              <ScanLine className="h-4 w-4" /> New scan
            </button>
          </div>
        </header>

        {latest.length === 0 && (
          <ScanOperations projects={scopedProjects} loading={loading} error={error}
            onRefresh={onRefresh} onNewScan={onNewScan}
            onOpenScan={onOpenScan} onRescanProject={onRescanProject}
            onDeleteScan={onDeleteScan} onDeleteProject={onDeleteProject} />
        )}

        {latest.length > 0 && <>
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

        {/* ---- repositories at a glance ---- */}
        <Card title="Repositories" hint="Latest completed scan of each repository, riskiest first">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-[12.5px]">
              <thead className="border-y border-border bg-surface-2/60 text-[11px] uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-5 py-2 font-semibold">Repository</th>
                  <th className="px-3 py-2 font-semibold">Last scan</th>
                  <th className="px-3 py-2 font-semibold">Open findings</th>
                  <th className="px-3 py-2 font-semibold" title="Open findings compared with the previous scan of the same repository">Change</th>
                  <th className="px-3 py-2 font-semibold">Needs review</th>
                  <th className="px-5 py-2 text-right font-semibold">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {repoRows.map(({ project, scan, sev, open, delta, review }) => (
                  <tr key={project.id} className="hover:bg-surface-2/50">
                    <td className="max-w-[260px] px-5 py-3">
                      <button type="button" onClick={() => onOpenScan?.(scan.scan_id, project.id)} className="block max-w-full truncate text-left font-semibold text-foreground hover:text-primary hover:underline" title={project.path}>
                        {projectLabel(project)}
                      </button>
                      <p className="truncate font-mono text-[11px] text-muted-foreground" title={project.path}>{project.path}</p>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-muted-foreground" title={scan.started_at ?? undefined}>{relativeTime(scan.started_at, now)}</td>
                    <td className="px-3 py-3">
                      <div className="flex items-center gap-1.5 font-mono text-[11.5px] [font-variant-numeric:tabular-nums]">
                        <span className="w-9 font-semibold text-foreground">{open}</span>
                        {(["critical", "high", "medium", "low"] as const).map((k) => (
                          <span key={k} title={`${SEVERITY_LABEL[k]}: ${sev[k]}`}
                            className={`rounded px-1.5 py-0.5 ${sev[k] ? "font-semibold" : "opacity-40"}`}
                            style={{ color: `var(--sev-${k})`, backgroundColor: `var(--sev-${k}-bg)` }}>
                            {SEVERITY_LABEL[k][0]}{sev[k]}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3 py-3">{delta === null ? <span className="text-muted-foreground">first scan</span> : <Delta value={delta} compact />}</td>
                    <td className="px-3 py-3 font-mono text-foreground">{review || "—"}</td>
                    <td className="px-5 py-3">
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
                ))}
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
