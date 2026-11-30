"use client";

import {
  ArrowRight,
  ArrowUpRight,
  CircleAlert,
  FolderGit2,
  Gauge,
  Play,
  ShieldAlert,
} from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { formatDateTime, formatLabel, formatVulnerabilityTitle } from "@/lib/dashboard-ui";
import type { NormalizedReport, ReportSummaryCard } from "@/lib/report-types";

interface DashboardOverviewPageProps {
  reports: ReportSummaryCard[];
  activeReport: NormalizedReport | null;
  onOpenReport: (sourcePath: string) => void;
  onNavigateTab: (tab: string) => void;
  onRunScan: () => void;
  scanPending: boolean;
  loading?: boolean;
  error?: string | null;
}

const severityKeys = ["critical", "high", "medium", "low", "info"] as const;
const severityColors: Record<(typeof severityKeys)[number], string> = {
  critical: "#c83b45",
  high: "#dc7a3d",
  medium: "#d5a13b",
  low: "#6782c8",
  info: "#8692a3",
};

function openFindingCount(report: NormalizedReport | null): number {
  return report?.findings.filter((finding) => finding.status !== "suppressed").length ?? 0;
}

export function DashboardOverviewPage({
  reports,
  activeReport,
  onOpenReport,
  onNavigateTab,
  onRunScan,
  scanPending,
  loading = false,
  error = null,
}: DashboardOverviewPageProps) {
  const findings = activeReport?.findings ?? [];
  const criticalHigh =
    (activeReport?.severitySummary.critical ?? 0) +
    (activeReport?.severitySummary.high ?? 0);
  const typeCounts = new Map<string, number>();
  for (const finding of findings) {
    const type = formatLabel(finding.family);
    typeCounts.set(type, (typeCounts.get(type) ?? 0) + 1);
  }
  const topTypes = [...typeCounts].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const history = reports.slice(0, 8).reverse();
  const maxHistoryCount = Math.max(
    1,
    ...history.map((item) => item.totalFindings),
  );
  const recentFindings = findings.slice(0, 5);
  const openCount = openFindingCount(activeReport);

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-[#f5f6f8] p-4 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="min-w-0">
            <p className="text-xs text-[#7b818c]">Overview / Project</p>
            <div className="mt-1 flex flex-wrap items-center gap-2">
              <h1 className="truncate text-[24px] font-semibold tracking-[-0.03em] text-[#20232a]">
                {activeReport?.shortName || "MultiAgentSAST"}
              </h1>
              {activeReport && (
                <span className="rounded-full bg-[#eef2ff] px-2.5 py-1 text-[10px] font-semibold text-[#405db4]">
                  {activeReport.scanProfile || "Scan report"}
                </span>
              )}
            </div>
            <p className="mt-1 truncate text-xs text-[#737984]" title={activeReport?.target}>
              {activeReport?.target || "No project scan selected"}
              {activeReport?.timestamp ? ` · Last scan ${formatDateTime(activeReport.timestamp)}` : ""}
            </p>
          </div>
          <Button
            onClick={onRunScan}
            className="gap-2 bg-[#3659c9] text-white hover:bg-[#2f4fb5]"
          >
            <Play className="h-4 w-4" />
            {scanPending ? "Scanning..." : "New Scan"}
          </Button>
        </div>

        {error && <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-700">{error}</div>}

        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <MetricCard
            icon={<CircleAlert className="h-4 w-4" />}
            label="Open vulnerabilities"
            value={activeReport ? openCount : "—"}
            note={activeReport ? `${activeReport.totalFindings} findings in selected report` : "Select or run a scan"}
            accent="rose"
          />
          <MetricCard
            icon={<ShieldAlert className="h-4 w-4" />}
            label="Critical + High"
            value={activeReport ? criticalHigh : "—"}
            note="From selected scan"
            accent="orange"
          />
          <MetricCard
            icon={<FolderGit2 className="h-4 w-4" />}
            label="Files analyzed"
            value={activeReport?.metrics.filesScanned ?? "—"}
            note="Reported by scanner"
            accent="blue"
          />
          <MetricCard
            icon={<Gauge className="h-4 w-4" />}
            label="Security score"
            value="—"
            note="Not provided by current scan API"
            accent="slate"
          />
        </div>

        <div className="grid gap-5 xl:grid-cols-[minmax(0,1.55fr)_minmax(280px,.8fr)]">
          <section className="dashboard-card p-4 sm:p-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-[#252a33]">Vulnerabilities over last 8 scans</h2>
                <p className="mt-1 text-[11px] text-[#818793]">Severity counts from saved scan reports; bars are not sample data.</p>
              </div>
              <button type="button" onClick={() => onNavigateTab("scan-results")} className="text-xs font-medium text-[#3659c9] hover:underline">
                Results <ArrowRight className="ml-1 inline h-3.5 w-3.5" />
              </button>
            </div>
            {history.length ? (
              <>
                <div className="mt-5 grid h-[200px] grid-cols-8 items-end gap-2 border-b border-[#e9ebef] px-1 pb-2 sm:gap-4">
                  {history.map((item, index) => (
                    <button
                      type="button"
                      key={item.id}
                      onClick={() => onOpenReport(item.sourcePath)}
                      title={`${item.shortName}: ${item.totalFindings} findings`}
                      className="group flex h-full min-w-0 flex-col items-center justify-end gap-2"
                    >
                      <div className="flex h-full w-full max-w-12 items-end overflow-hidden rounded-t-md bg-[#f5f6f8]">
                        {severityKeys.map((severity) => {
                          const count = item.severitySummary[severity] ?? 0;
                          return count ? (
                            <span
                              key={severity}
                              className="w-full transition-opacity group-hover:opacity-80"
                              style={{
                                height: `${Math.max(3, (count / maxHistoryCount) * 100)}%`,
                                backgroundColor: severityColors[severity],
                              }}
                            />
                          ) : null;
                        })}
                      </div>
                      <span className="max-w-full truncate text-[9px] text-[#818793]">
                        {item.timestamp ? new Date(item.timestamp).toLocaleDateString(undefined, { month: "short", day: "numeric" }) : `#${index + 1}`}
                      </span>
                    </button>
                  ))}
                </div>
                <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1">
                  {severityKeys.map((severity) => (
                    <span key={severity} className="flex items-center gap-1.5 text-[10px] capitalize text-[#737984]">
                      <i className="h-2 w-2 rounded-full" style={{ backgroundColor: severityColors[severity] }} />
                      {severity}
                    </span>
                  ))}
                </div>
              </>
            ) : (
              <EmptyMessage loading={loading} text="Scan history will appear when reports are available." />
            )}
          </section>

          <section className="dashboard-card p-4 sm:p-5">
            <h2 className="text-sm font-semibold text-[#252a33]">Severity</h2>
            <p className="mt-1 text-[11px] text-[#818793]">Current selected report</p>
            <div className="mt-5 space-y-4">
              {severityKeys.map((severity) => {
                const count = activeReport?.severitySummary[severity] ?? 0;
                const denominator = Math.max(1, activeReport?.totalFindings ?? 0);
                return (
                  <div key={severity}>
                    <div className="flex items-center justify-between text-xs">
                      <span className="flex items-center gap-2 capitalize text-[#626a76]">
                        <i className="h-2 w-2 rounded-full" style={{ backgroundColor: severityColors[severity] }} />
                        {severity}
                      </span>
                      <span className="font-mono font-semibold text-[#343a45]">{activeReport ? count : "—"}</span>
                    </div>
                    <div className="mt-1.5 h-1.5 rounded-full bg-[#eff0f2]">
                      <div className="h-full rounded-full" style={{ width: `${(count / denominator) * 100}%`, backgroundColor: severityColors[severity] }} />
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        </div>

        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(320px,.8fr)]">
          <section className="dashboard-card overflow-hidden">
            <div className="flex items-center justify-between border-b border-[#eceef1] px-4 py-3.5">
              <h2 className="text-sm font-semibold text-[#252a33]">Scan history</h2>
              <button type="button" onClick={() => onNavigateTab("scan-results")} className="text-xs font-medium text-[#3659c9] hover:underline">
                View all
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left text-xs">
                <thead className="bg-[#fafbfc] text-[10px] uppercase tracking-[0.08em] text-[#818793]">
                  <tr>
                    <th className="px-4 py-2.5">Scan</th>
                    <th className="px-3 py-2.5">Project</th>
                    <th className="px-3 py-2.5">Started</th>
                    <th className="px-3 py-2.5">Findings</th>
                    <th className="px-3 py-2.5">Severity C / H / M</th>
                    <th className="px-4 py-2.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#eff0f2]">
                  {reports.slice(0, 5).map((report, index) => (
                    <tr key={report.id} className="hover:bg-[#fafbfc]">
                      <td className="px-4 py-3 font-mono text-[#626a76]">#{report.scanId?.slice(-6) || index + 1}</td>
                      <td className="max-w-[180px] truncate px-3 py-3 font-medium text-[#343a45]">{report.shortName}</td>
                      <td className="px-3 py-3 text-[#737984]">{report.timestamp ? formatDateTime(report.timestamp) : "—"}</td>
                      <td className="px-3 py-3 font-mono font-semibold text-[#343a45]">{report.totalFindings}</td>
                      <td className="px-3 py-3 font-mono text-[#626a76]">
                        {report.severitySummary.critical} / {report.severitySummary.high} / {report.severitySummary.medium}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Button size="sm" variant="outline" onClick={() => { onOpenReport(report.sourcePath); onNavigateTab("scan-results"); }} className="h-7 gap-1.5 px-2 text-[10px]">
                          View <ArrowUpRight className="h-3 w-3" />
                        </Button>
                      </td>
                    </tr>
                  ))}
                  {!reports.length && (
                    <tr><td colSpan={6} className="px-4 py-8 text-center text-xs text-[#858b95]">{loading ? "Loading reports..." : "No saved scans found."}</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <section className="dashboard-card p-4 sm:p-5">
            <h2 className="text-sm font-semibold text-[#252a33]">Top vulnerability types</h2>
            <p className="mt-1 text-[11px] text-[#818793]">Grouped from current report findings</p>
            {topTypes.length ? (
              <div className="mt-4 space-y-3.5">
                {topTypes.map(([name, count]) => (
                  <div key={name}>
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="truncate text-[#626a76]">{name}</span>
                      <span className="font-mono font-semibold text-[#343a45]">{count}</span>
                    </div>
                    <div className="mt-1.5 h-1.5 rounded-full bg-[#eff0f2]">
                      <div className="h-full rounded-full bg-[#617bd3]" style={{ width: `${Math.max(4, (count / Math.max(1, findings.length)) * 100)}%` }} />
                    </div>
                  </div>
                ))}
              </div>
            ) : <EmptyMessage loading={loading} text="No vulnerability type data in this report." />}
            {recentFindings.length > 0 && (
              <div className="mt-5 border-t border-[#eceef1] pt-3">
                <div className="mb-2 text-[10px] font-semibold uppercase tracking-[0.08em] text-[#818793]">Recent findings</div>
                {recentFindings.slice(0, 3).map((finding) => (
                  <button
                    key={finding.key}
                    type="button"
                    onClick={() => onNavigateTab("scan-results")}
                    className="block w-full truncate py-1 text-left text-[11px] text-[#4c5664] hover:text-[#3659c9]"
                  >
                    {formatVulnerabilityTitle(finding)}
                  </button>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </main>
  );
}

function MetricCard({
  icon,
  label,
  value,
  note,
  accent,
}: {
  icon: ReactNode;
  label: string;
  value: string | number;
  note: string;
  accent: "rose" | "orange" | "blue" | "slate";
}) {
  const color = {
    rose: "bg-rose-50 text-rose-700",
    orange: "bg-orange-50 text-orange-700",
    blue: "bg-blue-50 text-blue-700",
    slate: "bg-[#f1f2f4] text-[#65707f]",
  }[accent];
  return (
    <section className="dashboard-card p-4">
      <div className="flex items-center justify-between">
        <span className="text-[11px] font-medium text-[#777e89]">{label}</span>
        <span className={`flex h-8 w-8 items-center justify-center rounded-lg ${color}`}>{icon}</span>
      </div>
      <div className="mt-2 text-[25px] font-semibold tracking-tight text-[#252a33]">{value}</div>
      <p className="mt-1 text-[10px] text-[#858b95]">{note}</p>
    </section>
  );
}

function EmptyMessage({ loading, text }: { loading: boolean; text: string }) {
  return <p className="py-8 text-center text-xs text-[#858b95]">{loading ? "Loading report data..." : text}</p>;
}
