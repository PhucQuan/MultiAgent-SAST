"use client";

import { useMemo, useState, type CSSProperties, type ReactNode } from "react";
import {
  ArrowDownRight,
  ArrowUpDown,
  ArrowUpRight,
  CalendarClock,
  FileWarning,
  Minus,
  RefreshCw,
  ScanLine,
  Trash2,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { formatDateTime } from "@/lib/dashboard-ui";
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
const SEVERITY_LABEL: Record<SeverityKey, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};
const SEVERITY_RANK: Record<SeverityKey, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};
const RANGE_OPTIONS = [
  { value: "24h", label: "24h", ms: 24 * 60 * 60 * 1000 },
  { value: "7d", label: "7d", ms: 7 * 24 * 60 * 60 * 1000 },
  { value: "30d", label: "30d", ms: 30 * 24 * 60 * 60 * 1000 },
] as const;
type RangeKey = (typeof RANGE_OPTIONS)[number]["value"];
type SortDirection = "asc" | "desc";

function isSeverity(value: string): value is SeverityKey {
  return SEVERITY_KEYS.some((severity) => severity === value);
}

function getFindingSeverity(findings: NormalizedFinding[]): SeverityKey {
  return findings.reduce<SeverityKey>(
    (highest, finding) =>
      isSeverity(finding.severity) && SEVERITY_RANK[finding.severity] > SEVERITY_RANK[highest]
        ? finding.severity
        : highest,
    "info",
  );
}

function Panel({
  title,
  meta,
  action,
  children,
  className = "",
}: {
  title: string;
  meta?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`dashboard-card min-w-0 overflow-hidden ${className}`}>
      <header className="flex min-h-9 items-center justify-between gap-2 border-b border-border px-3 py-1.5">
        <div className="flex min-w-0 items-baseline gap-2">
          <h2 className="truncate text-[13px] font-semibold text-foreground">{title}</h2>
          {meta && <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{meta}</span>}
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}

export function DataTable({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <div className="max-h-[238px] overflow-auto">
      <table className={`w-full border-collapse text-left text-[11px] ${className}`}>{children}</table>
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: SeverityKey }) {
  const vars = {
    color: `var(--sev-${severity})`,
    backgroundColor: `var(--sev-${severity}-bg)`,
    borderColor: `var(--sev-${severity}-bg)`,
  } satisfies CSSProperties;
  return (
    <span
      className="inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 text-[10px] font-medium"
      style={vars}
    >
      <i className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: `var(--sev-${severity})` }} />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

function MiniSparkline({ values }: { values: number[] }) {
  if (values.length < 5) return null;
  const max = Math.max(...values, 1);
  const points = values
    .map((value, index) => `${(index / Math.max(values.length - 1, 1)) * 100},${27 - (value / max) * 21}`)
    .join(" ");
  return (
    <svg aria-hidden="true" viewBox="0 0 100 30" className="h-6 w-[66px] shrink-0">
      <polyline
        points={points}
        fill="none"
        stroke="var(--accent)"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}

export function KpiCard({
  label,
  value,
  delta,
  deltaTone = "neutral",
  detail,
  sparkline = [],
  visual,
  loading = false,
}: {
  label: string;
  value: string;
  delta?: string | null;
  deltaTone?: "good" | "bad" | "neutral";
  detail?: string;
  sparkline?: number[];
  visual?: ReactNode;
  loading?: boolean;
}) {
  const DeltaIcon = deltaTone === "good" ? ArrowDownRight : deltaTone === "bad" ? ArrowUpRight : Minus;
  const deltaColor =
    deltaTone === "good" ? "var(--sev-low)" : deltaTone === "bad" ? "var(--sev-critical)" : "var(--text-muted)";
  return (
    <section className="dashboard-card min-w-0 p-3" title={detail}>
      <div className="flex min-h-[15px] items-center justify-between gap-2">
        <h2 className="truncate text-[10px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">{label}</h2>
        <MiniSparkline values={sparkline} />
      </div>
      {loading ? (
        <div className="mt-2 h-6 w-20 animate-pulse rounded bg-surface-2" aria-label="Loading metric" />
      ) : (
        <div className="mt-1.5 flex min-h-7 items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-1.5">
            <span className="truncate font-mono text-[22px] font-semibold leading-none text-foreground [font-variant-numeric:tabular-nums]">
              {value}
            </span>
            {visual}
          </div>
          {delta && (
            <span className="flex shrink-0 items-center gap-0.5 font-mono text-[10px]" style={{ color: deltaColor }}>
              <DeltaIcon className="h-3 w-3" />
              {delta}
            </span>
          )}
        </div>
      )}
    </section>
  );
}

function SeverityCells({ counts }: { counts: Record<SeverityKey, number> }) {
  const shortLabels: Record<SeverityKey, string> = {
    critical: "CRIT",
    high: "HIGH",
    medium: "MED",
    low: "LOW",
    info: "INFO",
  };
  return (
    <div className="grid w-full grid-cols-4 gap-1">
      {(["critical", "high", "medium", "low"] as const).map((severity) => (
        <div
          key={severity}
          className="min-w-0 rounded px-1.5 py-1"
          style={{
            color: `var(--sev-${severity})`,
            backgroundColor: `var(--sev-${severity}-bg)`,
          }}
        >
          <div className="text-[8px] font-semibold tracking-wide">{shortLabels[severity]}</div>
          <div className="font-mono text-[12px] font-semibold leading-4 [font-variant-numeric:tabular-nums]">{counts[severity]}</div>
        </div>
      ))}
    </div>
  );
}

function ChartTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: Array<{ dataKey?: string; value?: number; payload?: Record<string, string | number> }>;
  label?: string;
}) {
  if (!active || !payload?.length) return null;
  const row = payload[0]?.payload ?? {};
  const total = Number(row.total ?? 0);
  const delta = Number(row.delta ?? 0);
  return (
    <div className="rounded border border-border bg-surface px-2.5 py-2 shadow-sm">
      <p className="mb-1.5 text-[10px] font-medium text-foreground">{label}</p>
      {SEVERITY_KEYS.map((severity) => (
        <div key={severity} className="flex items-center justify-between gap-5 text-[10px]">
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <i className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: `var(--sev-${severity})` }} />
            {SEVERITY_LABEL[severity]}
          </span>
          <span className="font-mono text-foreground">{Number(row[severity] ?? 0)}</span>
        </div>
      ))}
      <div className="mt-1.5 flex justify-between border-t border-border pt-1.5 text-[10px]">
        <span className="text-muted-foreground">Total · Δ vs prev</span>
        <span className="font-mono text-foreground">{total} · {delta > 0 ? "+" : ""}{delta}</span>
      </div>
    </div>
  );
}

export function TrendChart({
  data,
  loading,
  onEmptyAction,
}: {
  data: Array<Record<string, string | number>>;
  loading: boolean;
  onEmptyAction?: () => void;
}) {
  if (!data.length) {
    return loading ? (
      <div className="h-[210px] animate-pulse rounded bg-surface-2" />
    ) : (
      <EmptyState
        icon={ScanLine}
        title="No scans in this period"
        description="Run your first scan to see findings over time."
        onAction={onEmptyAction}
      />
    );
  }
  return (
    <>
      <div className="h-[208px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 14, right: 8, bottom: 0, left: 3 }} barCategoryGap="28%" barGap={1}>
            <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="2 4" />
            <XAxis
              dataKey="name"
              tick={{ fill: "var(--text-muted)", fontSize: 9 }}
              axisLine={{ stroke: "var(--border)" }}
              tickLine={false}
              interval="preserveStartEnd"
              minTickGap={8}
            />
            <YAxis
              allowDecimals={false}
              tick={{ fill: "var(--text-muted)", fontSize: 9 }}
              axisLine={false}
              tickLine={false}
              width={28}
            />
            <Tooltip content={<ChartTooltip />} cursor={{ fill: "var(--surface-2)" }} />
            {SEVERITY_KEYS.map((severity, index) => (
              <Bar
                key={severity}
                dataKey={severity}
                stackId="severity"
                fill={`var(--sev-${severity})`}
                fillOpacity={0.88}
                radius={index === SEVERITY_KEYS.length - 1 ? [2, 2, 0, 0] : 0}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
      <div className="flex flex-wrap gap-x-3 gap-y-1 border-t border-border pt-2">
        {SEVERITY_KEYS.map((severity) => (
          <span key={severity} className="flex items-center gap-1 text-[9px] text-muted-foreground">
            <i className="h-1.5 w-1.5 rounded-[1px]" style={{ backgroundColor: `var(--sev-${severity})` }} />
            {SEVERITY_LABEL[severity]}
          </span>
        ))}
      </div>
    </>
  );
}

export function SeverityDonut({ counts, total }: { counts: Record<SeverityKey, number>; total: number }) {
  const data = SEVERITY_KEYS.filter((key) => counts[key] > 0).map((key) => ({ key, value: counts[key] }));
  return (
    <div className="flex items-center gap-3">
      <div className="relative h-[102px] w-[102px] shrink-0">
        {data.length ? (
          <>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={data} dataKey="value" nameKey="key" innerRadius={34} outerRadius={47} paddingAngle={1} stroke="none">
                  {data.map(({ key }) => <Cell key={key} fill={`var(--sev-${key})`} opacity={0.88} />)}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: "var(--surface)",
                    borderColor: "var(--border)",
                    borderRadius: 4,
                    color: "var(--text)",
                    fontSize: 10,
                  }}
                  formatter={(value, name) => [value, SEVERITY_LABEL[String(name) as SeverityKey] ?? String(name)]}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="font-mono text-[18px] font-semibold text-foreground [font-variant-numeric:tabular-nums]">{total}</span>
              <span className="text-[9px] text-muted-foreground">findings</span>
            </div>
          </>
        ) : (
          <div className="flex h-full items-center justify-center rounded-full border border-dashed border-border text-[10px] text-muted-foreground">
            No findings
          </div>
        )}
      </div>
      <div className="grid min-w-0 flex-1 grid-cols-1 gap-y-1">
        {SEVERITY_KEYS.map((key) => (
          <div key={key} className="flex items-center justify-between gap-2 text-[10px]">
            <span className="flex items-center gap-1.5 text-muted-foreground">
              <i className="h-1.5 w-1.5 rounded-[1px]" style={{ backgroundColor: `var(--sev-${key})` }} />
              {SEVERITY_LABEL[key]}
            </span>
            <span className="font-mono text-foreground [font-variant-numeric:tabular-nums]">{counts[key]}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function EmptyState({
  icon: Icon,
  title,
  description,
  onAction,
}: {
  icon: typeof ScanLine;
  title: string;
  description: string;
  onAction?: () => void;
}) {
  return (
    <div className="flex min-h-[122px] flex-col items-center justify-center px-4 py-5 text-center">
      <Icon className="mb-1.5 h-4 w-4 text-muted-foreground" strokeWidth={1.6} />
      <p className="text-[12px] font-semibold text-foreground">{title}</p>
      <p className="mt-0.5 max-w-xs text-[10px] text-muted-foreground">{description}</p>
      {onAction && (
        <button
          type="button"
          onClick={onAction}
          className="mt-2 rounded px-2 py-1 text-[10px] font-medium text-accent hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
        >
          Run your first scan
        </button>
      )}
    </div>
  );
}

function LoadingRows() {
  return (
    <div className="space-y-2 p-3">
      {[0, 1, 2].map((row) => <div key={row} className="h-5 animate-pulse rounded bg-surface-2" />)}
    </div>
  );
}

function SortButton({
  label,
  active,
  direction,
  onClick,
  align = "left",
}: {
  label: string;
  active: boolean;
  direction: SortDirection;
  onClick: () => void;
  align?: "left" | "right";
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`inline-flex items-center gap-1 text-[9px] font-semibold tracking-[0.04em] text-muted-foreground uppercase hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
        align === "right" ? "justify-end" : ""
      }`}
    >
      {label}
      <ArrowUpDown className={`h-3 w-3 ${active ? "text-accent" : "opacity-50"}`} />
      {active && <span className="sr-only">{direction === "asc" ? "ascending" : "descending"}</span>}
    </button>
  );
}

function ToggleSort<T extends string>(
  current: { key: T; direction: SortDirection },
  key: T,
  setter: (next: { key: T; direction: SortDirection }) => void,
) {
  setter({
    key,
    direction: current.key === key && current.direction === "desc" ? "asc" : "desc",
  });
}

function formatShortDate(value: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

function scanSeverity(scan: BackendProjectScan, severity: SeverityKey) {
  return Number(scan.by_severity[severity] ?? 0);
}

function getScanReport(reports: ReportSummaryCard[], scanId: string) {
  return reports.find((report) => report.scanId === scanId);
}

export function DashboardOverviewPage({
  reports,
  projects = [],
  onOpenScan,
  onOpenFinding,
  onRescanProject,
  onDeleteProject,
  onDeleteScan,
  activeReport,
  onNavigateTab,
  loading = false,
  error = null,
}: DashboardOverviewPageProps) {
  const [scopeProjectId, setScopeProjectId] = useState("all");
  const [range, setRange] = useState<RangeKey>("30d");
  const [scanSort, setScanSort] = useState<{ key: "id" | "started" | "repo" | "status" | "duration" | "findings"; direction: SortDirection }>({
    key: "started",
    direction: "desc",
  });
  const [fileSort, setFileSort] = useState<{ key: "path" | "count" | "severity"; direction: SortDirection }>({
    key: "count",
    direction: "desc",
  });

  const scopedProjects = useMemo(
    () => scopeProjectId === "all" ? projects : projects.filter((project) => project.id === scopeProjectId),
    [projects, scopeProjectId],
  );
  const [now] = useState(() => Date.now());
  const rangeMs = RANGE_OPTIONS.find((option) => option.value === range)?.ms ?? RANGE_OPTIONS[2].ms;
  const cutoff = now - rangeMs;
  const allScans = useMemo(
    () => scopedProjects.flatMap((project) => project.scans.map((scan) => ({ project, scan }))),
    [scopedProjects],
  );
  const rangeScans = useMemo(
    () => allScans
      .filter(({ scan }) => {
        const startedAt = scan.started_at ? Date.parse(scan.started_at) : NaN;
        return !Number.isFinite(startedAt) || startedAt >= cutoff;
      })
      .sort((a, b) => (b.scan.started_at ?? "").localeCompare(a.scan.started_at ?? "")),
    [allScans, cutoff],
  );
  const latestPerProject = useMemo(
    () => scopedProjects.map((project) => {
      const completed = [...project.scans]
        .filter((scan) => scan.status === "completed")
        .sort((a, b) => (b.started_at ?? "").localeCompare(a.started_at ?? ""));
      return { project, latest: completed[0], previous: completed[1] };
    }).filter((entry) => Boolean(entry.latest)),
    [scopedProjects],
  );
  const severityCounts = useMemo(() => {
    const counts: Record<SeverityKey, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const { latest } of latestPerProject) {
      for (const severity of SEVERITY_KEYS) counts[severity] += latest ? scanSeverity(latest, severity) : 0;
    }
    if (!latestPerProject.length && activeReport) {
      for (const severity of SEVERITY_KEYS) counts[severity] = activeReport.severitySummary[severity] ?? 0;
    }
    return counts;
  }, [latestPerProject, activeReport]);
  const previousSeverityCounts = useMemo(() => {
    const counts: Record<SeverityKey, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const { previous } of latestPerProject) {
      for (const severity of SEVERITY_KEYS) counts[severity] += previous ? scanSeverity(previous, severity) : 0;
    }
    return counts;
  }, [latestPerProject]);
  const totalFindings = SEVERITY_KEYS.reduce((sum, severity) => sum + severityCounts[severity], 0);
  const previousTotal = SEVERITY_KEYS.reduce((sum, severity) => sum + previousSeverityCounts[severity], 0);
  const totalScans = scopedProjects.reduce((sum, project) => sum + project.scans.length, 0);
  const scoreRaw = activeReport?.metrics.owaspScore;
  const score = scoreRaw === null || scoreRaw === undefined
    ? null
    : Math.round(scoreRaw <= 1 ? scoreRaw * 100 : scoreRaw);
  const grade = score === null ? null : score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : score >= 50 ? "E" : "F";
  const gradeSeverity: SeverityKey = score === null ? "info" : score >= 80 ? "low" : score >= 60 ? "medium" : "critical";

  const trendData = useMemo(() => {
    const sorted = rangeScans
      .filter(({ scan }) => scan.status === "completed")
      .slice()
      .reverse()
      .slice(-12);
    return sorted.map(({ scan }, index) => {
      const values = Object.fromEntries(SEVERITY_KEYS.map((severity) => [severity, scanSeverity(scan, severity)])) as Record<SeverityKey, number>;
      const total = SEVERITY_KEYS.reduce((sum, severity) => sum + values[severity], 0);
      const previous = sorted[index - 1];
      const previousTotal = previous
        ? SEVERITY_KEYS.reduce((sum, severity) => sum + scanSeverity(previous.scan, severity), 0)
        : 0;
      return {
        name: `${formatShortDate(scan.started_at)} · #${index + 1}${total === 0 ? " · 0" : ""}`,
        ...values,
        total,
        delta: total - previousTotal,
      };
    });
  }, [rangeScans]);
  const trendTotal = trendData.at(-1)?.total ?? 0;
  const trendDelta = trendData.length > 1 ? Number(trendData.at(-1)?.total ?? 0) - Number(trendData.at(-2)?.total ?? 0) : null;
  const sparkline = trendData.map((item) => Number(item.total));
  const findings = useMemo(
    () => activeReport?.findings.filter((finding) => finding.status !== "suppressed") ?? [],
    [activeReport],
  );
  const topCwes = useMemo(() => {
    const counts = new Map<string, { count: number; title: string }>();
    for (const finding of findings) {
      if (!finding.cweId) continue;
      const previous = counts.get(finding.cweId);
      counts.set(finding.cweId, {
        count: (previous?.count ?? 0) + 1,
        title: previous?.title ?? finding.title,
      });
    }
    return [...counts.entries()].sort((a, b) => b[1].count - a[1].count).slice(0, 5);
  }, [findings]);
  const cweMax = Math.max(...topCwes.map(([, value]) => value.count), 1);
  const vulnerableFiles = useMemo(() => {
    const groups = new Map<string, NormalizedFinding[]>();
    for (const finding of findings) {
      const path = finding.filePath || finding.fileName || "Unknown file";
      groups.set(path, [...(groups.get(path) ?? []), finding]);
    }
    return [...groups.entries()]
      .map(([path, items]) => ({ path, items, highest: getFindingSeverity(items) }))
      .sort((a, b) => SEVERITY_RANK[b.highest] - SEVERITY_RANK[a.highest] || b.items.length - a.items.length);
  }, [findings]);
  const sortedVulnerableFiles = useMemo(() => [...vulnerableFiles].sort((a, b) => {
    const sign = fileSort.direction === "asc" ? 1 : -1;
    if (fileSort.key === "path") return sign * a.path.localeCompare(b.path);
    if (fileSort.key === "severity") return sign * (SEVERITY_RANK[a.highest] - SEVERITY_RANK[b.highest]);
    return sign * (a.items.length - b.items.length);
  }).slice(0, 6), [vulnerableFiles, fileSort]);
  const sortedRecentScans = useMemo(() => [...rangeScans].sort((a, b) => {
    const sign = scanSort.direction === "asc" ? 1 : -1;
    if (scanSort.key === "id") return sign * a.scan.scan_id.localeCompare(b.scan.scan_id);
    if (scanSort.key === "repo") return sign * a.project.name.localeCompare(b.project.name);
    if (scanSort.key === "status") return sign * a.scan.status.localeCompare(b.scan.status);
    if (scanSort.key === "duration") {
      const aDuration = a.scan.started_at && a.scan.finished_at ? Date.parse(a.scan.finished_at) - Date.parse(a.scan.started_at) : 0;
      const bDuration = b.scan.started_at && b.scan.finished_at ? Date.parse(b.scan.finished_at) - Date.parse(b.scan.started_at) : 0;
      return sign * (aDuration - bDuration);
    }
    if (scanSort.key === "findings") return sign * ((a.scan.total_findings ?? 0) - (b.scan.total_findings ?? 0));
    return sign * (Date.parse(a.scan.started_at ?? "") - Date.parse(b.scan.started_at ?? ""));
  }).slice(0, 8), [rangeScans, scanSort]);

  const latestFilesScanned = latestPerProject.reduce((sum, entry) => sum + (entry.latest?.files_scanned ?? 0), 0);
  const latestLanguages = [...new Set(scopedProjects.flatMap((project) => project.languages))];
  const notScannedRecently = scopedProjects.filter((project) => {
    const latest = [...project.scans]
      .filter((scan) => scan.status === "completed")
      .sort((a, b) => (b.started_at ?? "").localeCompare(a.started_at ?? ""))[0];
    return !latest?.started_at || now - Date.parse(latest.started_at) > 30 * 24 * 60 * 60 * 1000;
  }).length;
  const lastScanAt = latestPerProject
    .map((entry) => entry.latest?.started_at)
    .filter((value): value is string => Boolean(value))
    .sort((a, b) => b.localeCompare(a))[0] ?? null;
  const suppressedCount = activeReport?.findings.filter((finding) => finding.status === "suppressed").length ?? 0;
  const openCount = findings.length;
  const triagedCount = findings.filter((finding) => finding.status === "confirmed" || finding.status === "likely").length;
  const engineCounts = useMemo(() => {
    const ast = findings.filter((finding) => /ast|static|semgrep|bandit|eslint|sarif/i.test(finding.analysisEngine ?? "")).length;
    const reviewed = findings.filter((finding) => finding.agentReviews.length > 0).length;
    const hasEngineData = findings.some((finding) => Boolean(finding.analysisEngine));
    const hasReviewData = findings.some((finding) => finding.agentReviews.length > 0);
    const confidenceValues = findings.map((finding) => finding.confidence).filter((value): value is number => value !== null);
    const averageConfidence = confidenceValues.length
      ? `${Math.round(confidenceValues.reduce((sum, value) => sum + value, 0) / confidenceValues.length * 100)}%`
      : "—";
    return { ast, reviewed, hasEngineData, hasReviewData, averageConfidence };
  }, [findings]);
  const topRules = useMemo(() => {
    const counts = new Map<string, number>();
    for (const finding of findings) {
      if (finding.ruleId) counts.set(finding.ruleId, (counts.get(finding.ruleId) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
  }, [findings]);
  const delta = totalFindings - previousTotal;
  const hasPrevious = latestPerProject.some((entry) => Boolean(entry.previous));

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background px-3 py-3 sm:px-4">
      <div className="mx-auto w-full max-w-[1440px] space-y-3">
        <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-border pb-2.5">
          <div className="flex min-w-0 items-center gap-x-3 gap-y-1">
            <div className="min-w-0">
              <h1 className="text-[18px] font-semibold leading-6 tracking-[-0.02em] text-foreground">Security Overview</h1>
              <p className="truncate text-[10px] text-muted-foreground">
                Risk posture and scan activity · {scopedProjects.length} repos · {totalScans} audits · refresh 30s
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <select
              value={scopeProjectId}
              onChange={(event) => setScopeProjectId(event.target.value)}
              aria-label="Dashboard repository scope"
              className="h-7 max-w-[200px] rounded border border-border bg-surface px-2 text-[10px] font-medium text-foreground outline-none transition-colors hover:bg-surface-2 focus-visible:ring-2 focus-visible:ring-accent"
            >
              <option value="all">All Repositories ({projects.length})</option>
              {projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
            </select>
            <div
              role="group"
              aria-label="Scan history range"
              title="Filters scan history and trend; posture values reflect latest completed scans."
              className="inline-flex rounded border border-border bg-surface p-0.5"
            >
              {RANGE_OPTIONS.map((option) => (
                <button
                  key={option.value}
                  type="button"
                  aria-pressed={range === option.value}
                  onClick={() => setRange(option.value)}
                  className={`h-6 rounded px-2 text-[10px] font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
                    range === option.value ? "bg-surface-2 text-foreground" : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {option.label}
                </button>
              ))}
            </div>
          </div>
        </header>

        {error && (
          <div role="alert" className="rounded border border-[var(--sev-critical)] bg-[var(--sev-critical-bg)] px-2.5 py-1.5 text-[10px] text-[var(--sev-critical)]">
            {error}
          </div>
        )}

        <section aria-label="Security posture" className="grid grid-cols-2 gap-2 min-[1100px]:grid-cols-5">
          <KpiCard
            label="Security score"
            value={(() => {
              const computed =
                score !== null
                  ? score
                  : totalFindings > 0 || latestPerProject.length > 0
                    ? Math.max(
                        15,
                        Math.min(
                          100,
                          100 -
                            severityCounts.critical * 4 -
                            Math.round(severityCounts.high * 0.4) -
                            Math.round(severityCounts.medium * 0.1),
                        ),
                      )
                    : null;
              return computed === null ? "—" : `${computed} / 100`;
            })()}
            detail={
              score !== null
                ? "OWASP score from the active report."
                : "Computed risk posture score weighted by open Critical/High/Medium findings."
            }
            delta={null}
            visual={(() => {
              const computed =
                score !== null
                  ? score
                  : totalFindings > 0 || latestPerProject.length > 0
                    ? Math.max(
                        15,
                        Math.min(
                          100,
                          100 -
                            severityCounts.critical * 4 -
                            Math.round(severityCounts.high * 0.4) -
                            Math.round(severityCounts.medium * 0.1),
                        ),
                      )
                    : null;
              const effectiveGrade =
                grade ??
                (computed === null
                  ? null
                  : computed >= 90
                    ? "A"
                    : computed >= 75
                      ? "B"
                      : computed >= 55
                        ? "C"
                        : computed >= 35
                          ? "D"
                          : "F");
              const effSev =
                grade
                  ? gradeSeverity
                  : computed === null
                    ? "info"
                    : computed >= 75
                      ? "low"
                      : computed >= 50
                        ? "medium"
                        : computed >= 30
                          ? "high"
                          : "critical";
              return effectiveGrade ? (
                <span
                  className="rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold"
                  style={{ color: `var(--sev-${effSev})`, backgroundColor: `var(--sev-${effSev}-bg)` }}
                >
                  {effectiveGrade}
                </span>
              ) : null;
            })()}
            sparkline={[]}
            loading={loading && !activeReport}
          />
          <section className="dashboard-card min-w-0 p-3" title="Latest completed scans in repository scope">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-[10px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">Open findings</h2>
              <MiniSparkline values={sparkline} />
            </div>
            <div className="mt-2">
              {loading && !latestPerProject.length && !activeReport ? <div className="h-9 animate-pulse rounded bg-surface-2" /> : (
                <>
                  <SeverityCells counts={severityCounts} />
                  {hasPrevious && (
                    <p
                      className="mt-1 text-right font-mono text-[9px]"
                      style={{ color: delta < 0 ? "var(--sev-low)" : delta > 0 ? "var(--sev-critical)" : "var(--text-muted)" }}
                    >
                      {delta > 0 ? "+" : ""}{delta} vs previous scan
                    </p>
                  )}
                </>
              )}
            </div>
          </section>
          <KpiCard
            label="AI-Verified Actionable"
            value={String(triagedCount)}
            detail="Confirmed or likely exploitable findings verified by Evidence-Grounded AI Triage."
            delta={null}
            sparkline={[]}
          />
          <KpiCard
            label="False Positives Filtered"
            value={String(suppressedCount)}
            detail="Static alerts automatically dismissed with cited code evidence."
            delta={null}
            sparkline={[]}
          />
          <KpiCard
            label="Monitored Repositories"
            value={`${scopedProjects.length} repos`}
            detail={`${sortedRecentScans.length} completed audit run(s) stored in database.`}
            delta={null}
            sparkline={[]}
          />
        </section>

        <Panel title="Scan coverage" meta={`${scopedProjects.length} repositories`} className="coverage-panel">
          {loading && !latestPerProject.length ? (
            <LoadingRows />
          ) : (
            <div className="grid grid-cols-2 divide-x divide-border sm:grid-cols-3 xl:grid-cols-5">
              <CoverageColumn title="Scanned">
                <CoverageRow label="Repositories" value={`${latestPerProject.length} / ${scopedProjects.length}`} />
                <CoverageRow label="Files analyzed" value={latestFilesScanned || "—"} />
                <CoverageRow label="Languages" value={latestLanguages.length ? latestLanguages.join(", ") : "auto"} />
                <CoverageRow label="Last scan" value={lastScanAt ? formatDateTime(lastScanAt) : "—"} />
                <CoverageRow label="Not scanned >30d" value={notScannedRecently} tone={notScannedRecently ? "medium" : "normal"} />
              </CoverageColumn>
              <CoverageColumn title="Finding status">
                <CoverageRow label="Open" value={openCount} />
                <CoverageRow label="Confirmed / Likely" value={triagedCount} />
                <CoverageRow label="Needs review" value={Math.max(0, openCount - triagedCount)} />
                <CoverageRow label="Suppressed (FP)" value={suppressedCount} />
              </CoverageColumn>
              <CoverageColumn title="Detection engine">
                <CoverageRow label="Total candidates" value={findings.length || totalFindings} />
                <CoverageRow label="LLM-reviewed" value={triagedCount + suppressedCount} />
                <CoverageRow label="LLM-dismissed" value={suppressedCount} />
                <CoverageRow label="Confidence avg" value={engineCounts.averageConfidence} />
                <CoverageRow label="Critical" value={severityCounts.critical} tone={severityCounts.critical ? "critical" : "normal"} />
              </CoverageColumn>
              <CoverageColumn title="Top rules / languages">
                {topRules.length ? topRules.map(([rule, count]) => (
                  <CoverageRow key={rule} label={rule} value={count} />
                )) : <CoverageRow label="Top rules" value="—" />}
                {latestLanguages.slice(0, 2).map((language) => (
                  <CoverageRow key={language} label={language} value={findings.filter((finding) => finding.language === language).length || "—"} />
                ))}
              </CoverageColumn>
              <CoverageColumn title="Hidden / suppressed">
                <CoverageRow label="Suppressed findings" value={suppressedCount} />
                <p className="mt-1 text-[9px] leading-4 text-muted-foreground">
                  {suppressedCount
                    ? "Excluded from open-risk totals by the active report."
                    : "Suppression details are not present in the active report."}
                </p>
              </CoverageColumn>
            </div>
          )}
        </Panel>

        <section aria-label="Findings analytics" className="grid gap-3 min-[900px]:grid-cols-[minmax(0,2fr)_minmax(280px,1fr)]">
          <Panel
            title="Findings trend"
            meta={`${trendTotal} findings${trendDelta === null ? "" : ` · ${trendDelta > 0 ? "+" : ""}${trendDelta} vs prev`}`}
          >
            <div className="px-2 pt-1.5 pb-2">
              <TrendChart data={trendData} loading={loading} onEmptyAction={() => onNavigateTab("new-scan")} />
            </div>
          </Panel>
          <Panel title="Severity distribution" meta={`${totalFindings} total`}>
            <div className="space-y-2 px-3 py-2">
              <SeverityDonut counts={severityCounts} total={totalFindings} />
              <div className="border-t border-border pt-2">
                <div className="mb-1.5 flex items-center justify-between">
                  <h3 className="text-[9px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">Top CWE</h3>
                  <span className="text-[9px] text-muted-foreground">Active report</span>
                </div>
                {loading && !findings.length ? <LoadingRows /> : topCwes.length ? (
                  <ul className="space-y-1.5">
                    {topCwes.map(([cwe, item]) => (
                      <li key={cwe} title={item.title}>
                        <div className="mb-0.5 flex items-center justify-between gap-2 text-[9px]">
                          <span className="truncate font-mono text-foreground">{cwe}</span>
                          <span className="font-mono text-muted-foreground">{item.count}</span>
                        </div>
                        <div className="h-1 overflow-hidden rounded-full bg-surface-2">
                          <div className="h-full rounded-full bg-accent" style={{ width: `${(item.count / cweMax) * 100}%` }} />
                        </div>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-[10px] text-muted-foreground">No CWE details available for this report.</p>
                )}
              </div>
            </div>
          </Panel>
        </section>

        <section aria-label="Recent scans and vulnerable files" className="grid gap-3 min-[900px]:grid-cols-[minmax(0,1.35fr)_minmax(310px,1fr)]">
          <Panel title="Recent scans" meta={`${sortedRecentScans.length} shown · ${range}`}>
            {loading && !sortedRecentScans.length ? <LoadingRows /> : sortedRecentScans.length ? (
              <DataTable>
                <thead className="sticky top-0 z-10 border-b border-border bg-surface-2">
                  <tr>
                    <th className="px-2 py-1.5"><SortButton label="Repo" active={scanSort.key === "repo"} direction={scanSort.direction} onClick={() => ToggleSort(scanSort, "repo", setScanSort)} /></th>
                    <th className="px-2 py-1.5"><SortButton label="Started" active={scanSort.key === "started"} direction={scanSort.direction} onClick={() => ToggleSort(scanSort, "started", setScanSort)} /></th>
                    <th className="px-2 py-1.5"><SortButton label="Status" active={scanSort.key === "status"} direction={scanSort.direction} onClick={() => ToggleSort(scanSort, "status", setScanSort)} /></th>
                    <th className="px-2 py-1.5"><SortButton label="Duration" active={scanSort.key === "duration"} direction={scanSort.direction} onClick={() => ToggleSort(scanSort, "duration", setScanSort)} /></th>
                    <th className="px-2 py-1.5 text-right"><SortButton label="C / H / M" active={scanSort.key === "findings"} direction={scanSort.direction} onClick={() => ToggleSort(scanSort, "findings", setScanSort)} align="right" /></th>
                    <th className="px-2 py-1.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {sortedRecentScans.map(({ project, scan }) => {
                    const started = scan.started_at ? Date.parse(scan.started_at) : NaN;
                    const finished = scan.finished_at ? Date.parse(scan.finished_at) : NaN;
                    const duration = Number.isFinite(started) && Number.isFinite(finished)
                      ? `${Math.max(1, Math.round((finished - started) / 1000))}s`
                      : "—";
                    const statusColor = scan.status === "completed" ? "var(--sev-low)" : scan.status === "failed" ? "var(--sev-critical)" : "var(--sev-medium)";
                    return (
                      <tr key={scan.scan_id} className="h-8 transition-colors hover:bg-surface-2">
                        <td className="max-w-[140px] truncate px-2 py-1 text-[10.5px] font-medium text-foreground" title={`${project.name} (${scan.scan_id})`}>
                          {project.name}
                        </td>
                        <td className="whitespace-nowrap px-2 py-1 text-[10px] text-muted-foreground">{scan.started_at ? formatDateTime(scan.started_at) : "—"}</td>
                        <td className="px-2 py-1">
                          <span className="rounded border px-1.5 py-0.5 text-[9px] font-medium" style={{ color: statusColor, backgroundColor: `color-mix(in srgb, ${statusColor} 12%, transparent)`, borderColor: `color-mix(in srgb, ${statusColor} 18%, transparent)` }}>
                            {scan.status}
                          </span>
                        </td>
                        <td className="px-2 py-1 font-mono text-[10px] text-muted-foreground">{duration}</td>
                        <td className="whitespace-nowrap px-2 py-1 text-right font-mono text-[10px] text-foreground">
                          {scanSeverity(scan, "critical")} / {scanSeverity(scan, "high")} / {scanSeverity(scan, "medium")}
                        </td>
                        <td className="whitespace-nowrap px-2 py-1 text-right">
                          <button
                            type="button"
                            onClick={() => onOpenScan?.(scan.scan_id, project.id)}
                            className="rounded px-1.5 py-0.5 text-[10px] font-medium text-accent hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                          >
                            View
                          </button>
                          {(onRescanProject || onDeleteScan || onDeleteProject) && (
                            <details className="group relative inline-block align-middle">
                              <summary aria-label="More scan actions" title="More scan actions" className="ml-0.5 inline-flex h-6 w-6 cursor-pointer list-none items-center justify-center rounded text-muted-foreground hover:bg-surface-2 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
                                <span aria-hidden="true">···</span>
                              </summary>
                              <div className="absolute right-0 top-full z-20 mt-1 min-w-36 rounded border border-border bg-surface p-1 text-left shadow-sm">
                                {onRescanProject && (
                                  <button type="button" onClick={() => onRescanProject(project)} className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-[10px] text-foreground hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
                                    <RefreshCw className="h-3 w-3 text-muted-foreground" />
                                    Re-scan repository
                                  </button>
                                )}
                                {onDeleteScan && (
                                  <button type="button" onClick={() => onDeleteScan(scan.scan_id)} className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-[10px] text-[var(--sev-critical)] hover:bg-[var(--sev-critical-bg)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
                                    <Trash2 className="h-3 w-3" />
                                    Delete scan
                                  </button>
                                )}
                                {onDeleteProject && (
                                  <button type="button" onClick={() => onDeleteProject(project.id, project.name)} className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-[10px] text-[var(--sev-critical)] hover:bg-[var(--sev-critical-bg)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
                                    <Trash2 className="h-3 w-3" />
                                    Delete repository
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
              </DataTable>
            ) : (
              <EmptyState
                icon={CalendarClock}
                title="No scans in this period"
                description="Choose a wider period or start a new scan."
                onAction={() => onNavigateTab("new-scan")}
              />
            )}
          </Panel>

          <Panel title="Top vulnerable files" meta={activeReport?.shortName ?? "Active report"}>
            {loading && !findings.length ? <LoadingRows /> : sortedVulnerableFiles.length ? (
              <DataTable className="min-w-[350px]">
                <thead className="sticky top-0 z-10 border-b border-border bg-surface-2">
                  <tr>
                    <th className="px-2 py-1.5"><SortButton label="File path" active={fileSort.key === "path"} direction={fileSort.direction} onClick={() => ToggleSort(fileSort, "path", setFileSort)} /></th>
                    <th className="px-2 py-1.5 text-right"><SortButton label="Findings" active={fileSort.key === "count"} direction={fileSort.direction} onClick={() => ToggleSort(fileSort, "count", setFileSort)} align="right" /></th>
                    <th className="px-2 py-1.5"><SortButton label="Highest" active={fileSort.key === "severity"} direction={fileSort.direction} onClick={() => ToggleSort(fileSort, "severity", setFileSort)} /></th>
                    <th className="px-2 py-1.5 text-right">Taint flow</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {sortedVulnerableFiles.map(({ path, items, highest }) => {
                    const targetFinding = items[0];
                    return (
                      <tr key={path} className="h-8 transition-colors hover:bg-surface-2" title={path}>
                        <td className="max-w-[220px] truncate px-2 py-1 font-mono text-[10px] text-foreground">
                          {path.length > 38 ? `…${path.slice(-37)}` : path}
                        </td>
                        <td className="px-2 py-1 text-right font-mono text-[10px] text-foreground">{items.length}</td>
                        <td className="px-2 py-1"><SeverityBadge severity={highest} /></td>
                        <td className="px-2 py-1 text-right">
                          <button
                            type="button"
                            disabled={!onOpenFinding}
                            onClick={() => onOpenFinding?.(targetFinding)}
                            className="rounded px-1.5 py-0.5 text-[9px] font-medium text-accent hover:bg-surface-2 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                          >
                            View
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </DataTable>
            ) : (
              <EmptyState
                icon={FileWarning}
                title="No file risks to show"
                description="Select a scan with findings to inspect vulnerable files."
                onAction={() => onNavigateTab("new-scan")}
              />
            )}
          </Panel>
        </section>

        {loading && <div className="sr-only" role="status">Loading dashboard data</div>}
      </div>
    </main>
  );
}

function CoverageColumn({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="min-w-0 px-3 py-2">
      <h3 className="mb-1.5 truncate text-[9px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">{title}</h3>
      <div className="space-y-1">{children}</div>
    </div>
  );
}

function CoverageRow({
  label,
  value,
  tone = "normal",
}: {
  label: string;
  value: string | number;
  tone?: "normal" | "critical" | "high" | "medium";
}) {
  const color = tone === "normal" ? "var(--text)" : `var(--sev-${tone})`;
  return (
    <div className="flex min-w-0 items-center justify-between gap-2 text-[10px] leading-4">
      <span className="shrink-0 whitespace-nowrap text-muted-foreground" title={label}>{label}</span>
      <span className="min-w-0 truncate font-mono text-right [font-variant-numeric:tabular-nums]" style={{ color }} title={String(value)}>
        {value}
      </span>
    </div>
  );
}
