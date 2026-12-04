"use client";

import { useMemo, useState } from "react";
import {
  ArrowRight,
  ChevronRight,
  Play,
  RefreshCw,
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
import { Button } from "@/components/ui/button";
import { EmptyState, PageHeader, Panel, StatTile } from "@/components/ds";
import { formatDateTime, formatLabel, formatVulnerabilityTitle } from "@/lib/dashboard-ui";
import type { BackendProject } from "@/lib/aegis-api";
import type { NormalizedFinding, NormalizedReport, ReportSummaryCard } from "@/lib/report-types";

interface DashboardOverviewPageProps {
  reports: ReportSummaryCard[];
  projects?: BackendProject[];
  onOpenScan?: (scanId: string, projectId?: string) => void;
  onRescanProject?: (project: BackendProject) => void;
  onDeleteProject?: (projectId: string, projectName: string) => void;
  onDeleteScan?: (scanId: string) => void;
  activeReport: NormalizedReport | null;
  onOpenReport: (sourcePath: string) => void;
  onNavigateTab: (tab: string) => void;
  onRunScan: () => void;
  scanPending: boolean;
  loading?: boolean;
  error?: string | null;
}

const SEVERITY_KEYS = ["critical", "high", "medium", "low", "info"] as const;
const SEVERITY_META: Record<
  (typeof SEVERITY_KEYS)[number],
  { label: string; color: string }
> = {
  critical: { label: "Critical", color: "#e11d48" },
  high: { label: "High", color: "#ea580c" },
  medium: { label: "Medium", color: "#d97706" },
  low: { label: "Low", color: "#2563eb" },
  info: { label: "Info", color: "#64748b" },
};

function riskScore(finding: NormalizedFinding): number {
  const base =
    finding.severity === "critical"
      ? 95
      : finding.severity === "high"
        ? 85
        : finding.severity === "medium"
          ? 65
          : 40;
  return Math.min(100, base + (finding.status === "confirmed" ? 5 : 0));
}

export function DashboardOverviewPage({
  projects = [],
  onOpenScan,
  onRescanProject,
  onDeleteProject,
  activeReport,
  onNavigateTab,
  onRunScan,
  scanPending,
  loading = false,
  error = null,
}: DashboardOverviewPageProps) {
  // Default to "all" so the executive dashboard aggregates every repository instead of showing a 1-issue sample
  const [scopeProjectId, setScopeProjectId] = useState<string>("all");

  const scopedProjects = useMemo(
    () =>
      scopeProjectId === "all"
        ? projects
        : projects.filter((p) => p.id === scopeProjectId),
    [projects, scopeProjectId],
  );

  // Aggregate latest completed scan per project in scope
  const latestPerProject = useMemo(() => {
    return scopedProjects
      .map((project) => {
        const latest =
          project.scans.find((s) => s.status === "completed") ?? project.scans[0];
        return { project, latest };
      })
      .filter((item) => Boolean(item.latest));
  }, [scopedProjects]);

  const aggregatedSeverity = useMemo(() => {
    const totals: Record<string, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    for (const { latest } of latestPerProject) {
      const sev = latest?.by_severity ?? {};
      for (const k of SEVERITY_KEYS) {
        totals[k] += sev[k] ?? 0;
      }
    }
    if (latestPerProject.length === 0 && activeReport) {
      for (const k of SEVERITY_KEYS) {
        totals[k] = activeReport.severitySummary[k] ?? 0;
      }
    }
    return totals;
  }, [latestPerProject, activeReport]);

  const totalOpenIssues = useMemo(
    () => SEVERITY_KEYS.reduce((sum, k) => sum + (aggregatedSeverity[k] ?? 0), 0),
    [aggregatedSeverity],
  );
  const criticalHighTotal =
    (aggregatedSeverity.critical ?? 0) + (aggregatedSeverity.high ?? 0);
  const totalScansStored = scopedProjects.reduce((n, p) => n + p.scans.length, 0);

  // Recharts stacked bar data across last 8 completed runs in scope
  const trendData = useMemo(() => {
    return scopedProjects
      .flatMap((project) =>
        project.scans
          .filter((s) => s.status === "completed")
          .map((scan) => ({ project, scan })),
      )
      .sort((a, b) => (a.scan.started_at ?? "").localeCompare(b.scan.started_at ?? ""))
      .slice(-8)
      .map(({ project, scan }, idx) => ({
        name: `${project.name.slice(0, 10)}${project.name.length > 10 ? "…" : ""} #${idx + 1}`,
        fullName: project.name,
        scanId: scan.scan_id,
        projectId: project.id,
        critical: scan.by_severity.critical ?? 0,
        high: scan.by_severity.high ?? 0,
        medium: scan.by_severity.medium ?? 0,
        low: scan.by_severity.low ?? 0,
        total: scan.total_findings ?? 0,
      }));
  }, [scopedProjects]);

  const pieData = useMemo(
    () =>
      SEVERITY_KEYS.map((key) => ({
        key,
        name: SEVERITY_META[key].label,
        value: aggregatedSeverity[key] ?? 0,
        color: SEVERITY_META[key].color,
      })).filter((d) => d.value > 0),
    [aggregatedSeverity],
  );

  const activeFindings = activeReport?.findings ?? [];
  const topCritical = useMemo(
    () =>
      [...activeFindings]
        .filter((f) => f.status !== "suppressed")
        .sort((a, b) => riskScore(b) - riskScore(a))
        .slice(0, 6),
    [activeFindings],
  );

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background p-5 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
        <PageHeader
          title="Security Overview"
          subtitle={
            scopeProjectId === "all"
              ? `Aggregated posture across ${projects.length} monitored repositories and ${totalScansStored} audit runs.`
              : `Scoped to ${scopedProjects[0]?.name ?? "selected repository"}.`
          }
          actions={
            <>
              <select
                value={scopeProjectId}
                onChange={(e) => setScopeProjectId(e.target.value)}
                aria-label="Dashboard scope"
                className="h-9 rounded border border-input bg-surface px-3 text-[12.5px] font-medium text-foreground outline-none focus:border-primary"
              >
                <option value="all">All Repositories ({projects.length})</option>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
              <Button
                size="sm"
                variant="outline"
                onClick={onRunScan}
                className="h-9 rounded border-border bg-surface px-3.5 text-[12.5px] font-medium text-foreground hover:bg-surface-muted"
              >
                {scanPending ? "Scanning..." : "Run Scan"}
              </Button>
              <Button
                size="sm"
                onClick={() => onNavigateTab("autonomous")}
                className="h-9 gap-1.5 rounded bg-primary px-3.5 text-[12.5px] font-medium text-primary-foreground hover:opacity-95"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                Autonomous Agent
              </Button>
            </>
          }
        />

        {error && (
          <div
            role="alert"
            className="rounded border border-[#d92d20]/30 bg-[#d92d20]/8 px-4 py-3 text-[13px] text-[#d92d20]"
          >
            {error}
          </div>
        )}

        {/* Row 1: 4 ZeroPath StatTiles */}
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatTile
            label="Total Open Issues"
            value={totalOpenIssues}
            detail={`Across latest scans in ${scopeProjectId === "all" ? "all repositories" : "selected scope"}.`}
          />
          <StatTile
            label="Critical & High"
            value={criticalHighTotal}
            detail={`${aggregatedSeverity.critical ?? 0} Critical and ${aggregatedSeverity.high ?? 0} High priority risks.`}
          />
          <StatTile
            label="Audits & Repositories"
            value={totalScansStored}
            detail={`${scopedProjects.length} repository target${scopedProjects.length === 1 ? "" : "s"} tracked in database.`}
          />
          <StatTile
            label="Security Skills"
            value="208"
            detail="Trail of Bits, Anthropic, Cloudflare, Find-CVE & BugHunter active."
          />
        </div>

        {/* Row 2: Interactive Recharts Analytics */}
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1.45fr)_minmax(340px,0.95fr)]">
          <Panel
            title="Findings Trend Across Audits"
            meta={`${trendData.length} recent runs`}
            action={
              <button
                type="button"
                onClick={() => onNavigateTab("scan-results")}
                className="flex items-center gap-1 text-[12px] font-medium text-primary hover:underline"
              >
                All Issues <ArrowRight className="h-3.5 w-3.5" />
              </button>
            }
          >
            {trendData.length ? (
              <div className="h-[250px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={trendData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--panel-border)" vertical={false} />
                    <XAxis
                      dataKey="name"
                      tick={{ fill: "var(--muted-foreground)", fontSize: 11.5 }}
                      axisLine={{ stroke: "var(--panel-border)" }}
                      tickLine={false}
                    />
                    <YAxis
                      tick={{ fill: "var(--muted-foreground)", fontSize: 11.5 }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "var(--surface)",
                        borderColor: "var(--panel-border)",
                        borderRadius: 6,
                        fontSize: 12,
                        color: "var(--foreground)",
                      }}
                    />
                    <Bar dataKey="critical" stackId="a" fill="#e11d48" name="Critical" isAnimationActive={false} />
                    <Bar dataKey="high" stackId="a" fill="#ea580c" name="High" isAnimationActive={false} />
                    <Bar dataKey="medium" stackId="a" fill="#d97706" name="Medium" isAnimationActive={false} />
                    <Bar dataKey="low" stackId="a" fill="#2563eb" name="Low" radius={[3, 3, 0, 0]} isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <EmptyState
                title={loading ? "Loading audit trend..." : "No completed audits yet"}
                description="Run a scan in Scans or Autonomous Agent to populate the vulnerability trend."
              />
            )}
          </Panel>

          <Panel title="Severity Breakdown" meta={`${totalOpenIssues} total`}>
            <div className="flex flex-col items-center gap-4 sm:flex-row">
              <div className="h-[185px] w-[185px] shrink-0">
                {pieData.length ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={pieData}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={52}
                        outerRadius={78}
                        paddingAngle={2}
                        stroke="none"
                        isAnimationActive={false}
                      >
                        {pieData.map((entry) => (
                          <Cell key={entry.key} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "var(--surface)",
                          borderColor: "var(--panel-border)",
                          borderRadius: 6,
                          fontSize: 12,
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="flex h-full items-center justify-center text-[12px] text-muted-foreground">
                    No issues
                  </div>
                )}
              </div>

              <div className="w-full flex-1 space-y-2.5">
                {SEVERITY_KEYS.map((key) => {
                  const count = aggregatedSeverity[key] ?? 0;
                  const pct =
                    totalOpenIssues > 0
                      ? ((count / totalOpenIssues) * 100).toFixed(1)
                      : "0.0";
                  return (
                    <div key={key} className="flex items-center justify-between text-[13px]">
                      <span className="flex items-center gap-2 text-foreground">
                        <span
                          className="h-2.5 w-2.5 rounded-[2px]"
                          style={{ backgroundColor: SEVERITY_META[key].color }}
                        />
                        {SEVERITY_META[key].label}
                      </span>
                      <span className="flex items-center gap-3 font-mono num">
                        <strong className="text-foreground">{count}</strong>
                        <span className="w-11 text-right text-[12px] text-muted-foreground">
                          {pct}%
                        </span>
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Horizontal Segmented Bar */}
            <div className="mt-4 border-t border-border pt-3.5">
              <div className="flex h-3 w-full gap-0.5 overflow-hidden rounded-[3px] bg-surface-muted">
                {totalOpenIssues > 0 &&
                  SEVERITY_KEYS.map((key) => {
                    const count = aggregatedSeverity[key] ?? 0;
                    if (!count) return null;
                    return (
                      <div
                        key={key}
                        style={{
                          width: `${(count / totalOpenIssues) * 100}%`,
                          backgroundColor: SEVERITY_META[key].color,
                        }}
                      />
                    );
                  })}
              </div>
            </div>
          </Panel>
        </div>

        {/* Row 3: Repository Risk Table + Most Critical Issues */}
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1.25fr)_minmax(360px,0.75fr)]">
          <Panel title="Repository Risk Posture" meta={`${scopedProjects.length} repos`} noPadding>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[620px] text-left text-[13px]">
                <thead className="border-b border-border bg-surface-muted text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                  <tr>
                    <th className="px-4 py-3">Repository</th>
                    <th className="px-3 py-3">Severity Distribution</th>
                    <th className="px-3 py-3">Total</th>
                    <th className="px-3 py-3">Last Audit</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {latestPerProject.map(({ project, latest }) => {
                    const sev = latest?.by_severity ?? {};
                    const total = latest?.total_findings ?? 0;
                    const sum =
                      SEVERITY_KEYS.reduce((acc, k) => acc + (sev[k] ?? 0), 0) || 1;
                    return (
                      <tr key={project.id} className="hover:bg-surface-muted/50">
                        <td className="max-w-[200px] px-4 py-3">
                          <button
                            type="button"
                            onClick={() => latest && onOpenScan?.(latest.scan_id, project.id)}
                            className="block truncate font-semibold text-foreground hover:text-primary"
                            title={project.name}
                          >
                            {project.name}
                          </button>
                          <div className="truncate font-mono text-[11.5px] text-muted-foreground">
                            {project.languages.length ? project.languages.join(", ") : "auto"} ·{" "}
                            {project.scans.length} run{project.scans.length === 1 ? "" : "s"}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <div className="flex h-2.5 w-36 gap-0.5 overflow-hidden rounded-[2px] bg-surface-muted">
                            {total > 0 ? (
                              SEVERITY_KEYS.map((k) => {
                                const c = sev[k] ?? 0;
                                if (!c) return null;
                                return (
                                  <div
                                    key={k}
                                    title={`${SEVERITY_META[k].label}: ${c}`}
                                    style={{
                                      width: `${(c / sum) * 100}%`,
                                      backgroundColor: SEVERITY_META[k].color,
                                    }}
                                  />
                                );
                              })
                            ) : (
                              <div className="h-full w-full bg-[#079455]/35" />
                            )}
                          </div>
                          <div className="mt-1 font-mono text-[11px] text-muted-foreground num">
                            C:{sev.critical ?? 0} · H:{sev.high ?? 0} · M:{sev.medium ?? 0}
                          </div>
                        </td>
                        <td className="px-3 py-3 font-mono font-semibold text-foreground num">
                          {total}
                        </td>
                        <td className="px-3 py-3 font-mono text-[12px] text-muted-foreground">
                          {project.last_scanned_at
                            ? formatDateTime(project.last_scanned_at)
                            : "—"}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-1">
                            {latest && (
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={() => onOpenScan?.(latest.scan_id, project.id)}
                                className="h-7.5 rounded px-2.5 text-[12px]"
                              >
                                Inspect
                              </Button>
                            )}
                            {onRescanProject && (
                              <Button
                                size="sm"
                                variant="outline"
                                title="Re-scan"
                                onClick={() => onRescanProject(project)}
                                className="h-7.5 w-7.5 rounded p-0"
                              >
                                <RefreshCw className="h-3.5 w-3.5" />
                              </Button>
                            )}
                            {onDeleteProject && (
                              <Button
                                size="sm"
                                variant="outline"
                                title="Delete project"
                                onClick={() => onDeleteProject(project.id, project.name)}
                                className="h-7.5 w-7.5 rounded p-0 text-muted-foreground hover:text-[#d92d20]"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {!latestPerProject.length && (
                    <tr>
                      <td colSpan={5}>
                        <EmptyState
                          title="No repositories scanned yet"
                          description="Start a scan or launch the Autonomous Agent to audit your first codebase."
                        />
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel
            title="Priority Findings (Active Scan)"
            meta={activeReport?.shortName}
            noPadding
            action={
              <button
                type="button"
                onClick={() => onNavigateTab("scan-results")}
                className="text-[12px] font-medium text-primary hover:underline"
              >
                View all
              </button>
            }
          >
            <div className="divide-y divide-border">
              {topCritical.length ? (
                topCritical.map((finding) => {
                  const score = riskScore(finding);
                  return (
                    <button
                      key={finding.key}
                      type="button"
                      onClick={() => onNavigateTab("scan-results")}
                      className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-surface-muted/50"
                    >
                      <div className="min-w-0">
                        <div className="truncate text-[13px] font-medium text-foreground">
                          {formatVulnerabilityTitle(finding)}
                        </div>
                        <div className="mt-0.5 truncate font-mono text-[11.5px] text-muted-foreground">
                          {formatLabel(finding.family)} · {finding.fileName}:{finding.line ?? "?"}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        <span
                          className={`rounded border px-2 py-0.5 font-mono text-[11.5px] font-semibold num ${
                            score >= 90
                              ? "border-[#e11d48]/35 bg-[#e11d48]/10 text-[#e11d48]"
                              : "border-border bg-surface-muted text-foreground"
                          }`}
                        >
                          {score}
                        </span>
                        <ChevronRight className="h-4 w-4 text-muted-foreground" />
                      </div>
                    </button>
                  );
                })
              ) : (
                <EmptyState
                  title="Select a repository to inspect findings"
                  description="Click Inspect on any repository row to load its detailed findings list."
                />
              )}
            </div>
          </Panel>
        </div>
      </div>
    </main>
  );
}
