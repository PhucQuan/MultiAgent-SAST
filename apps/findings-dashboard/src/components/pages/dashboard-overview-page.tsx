"use client";

import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  ExternalLink,
  FileCheck2,
  FolderGit2,
  Gauge,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import type { NormalizedReport, ReportSummaryCard } from "@/lib/report-types";

interface DashboardOverviewPageProps {
  reports: ReportSummaryCard[];
  activeReport: NormalizedReport | null;
  onOpenReport: (sourcePath: string) => void;
  onNavigateTab: (tab: string) => void;
  onRunScan: () => void;
  scanPending: boolean;
}

export function DashboardOverviewPage({
  reports,
  activeReport,
  onOpenReport,
  onNavigateTab,
  onRunScan,
  scanPending,
}: DashboardOverviewPageProps) {
  const totalFindings = reports.reduce((acc, r) => acc + (r.totalFindings ?? 0), 0);
  const totalConfirmed = reports.reduce((acc, r) => acc + (r.triageSummary?.confirmed ?? 0), 0);
  const totalSuppressed = reports.reduce((acc, r) => acc + (r.triageSummary?.suppressed ?? 0), 0);
  const totalLikely = reports.reduce((acc, r) => acc + (r.triageSummary?.likely ?? 0), 0);
  const activeFindings = activeReport?.findings ?? [];
  const owaspCategories = Array.from(
    activeFindings.reduce((groups, finding) => {
      const key = finding.owaspCategory || "Uncategorized";
      groups.set(key, (groups.get(key) ?? 0) + 1);
      return groups;
    }, new Map<string, number>()),
  )
    .sort(([, left], [, right]) => right - left)
    .slice(0, 5)
    .map(([name, count]) => ({ name, count }));
  const aiReviewed = activeFindings.filter((finding) => finding.multiAgentLedger).length;

  const kpis = [
    {
      label: "Reports loaded",
      value: reports.length,
      note: "in workspace",
      icon: FolderGit2,
      color: "text-slate-600 bg-slate-100 dark:bg-slate-800 dark:text-slate-300",
    },
    {
      label: "Total findings",
      value: totalFindings,
      note: "raw matches",
      icon: AlertOctagon,
      color: "text-rose-600 bg-rose-50 dark:bg-rose-950/50 dark:text-rose-400",
    },
    {
      label: "Actionable",
      value: totalConfirmed + totalLikely,
      note: "confirmed + likely",
      icon: ShieldAlert,
      color: "text-amber-600 bg-amber-50 dark:bg-amber-950/50 dark:text-amber-400",
    },
    {
      label: "Suppressed",
      value: totalSuppressed,
      note: "triaged out",
      icon: CheckCircle2,
      color: "text-emerald-600 bg-emerald-50 dark:bg-emerald-950/50 dark:text-emerald-400",
    },
    {
      label: "Precision",
      value: activeReport?.metrics.precision == null ? "n/a" : `${(activeReport.metrics.precision * 100).toFixed(1)}%`,
      note: "report-backed metric",
      icon: Gauge,
      color: "text-blue-600 bg-blue-50 dark:bg-blue-950/50 dark:text-blue-400",
    },
  ];

  return (
    <div className="flex flex-1 flex-col overflow-y-auto bg-slate-50/50 p-8 dark:bg-[#0b0f19]">
      <div className="mx-auto w-full max-w-[1380px] space-y-7">
        {/* Welcome Header */}
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Findings
            </h1>
          </div>

          <div className="flex items-center gap-3">
            <Button
              onClick={() => onNavigateTab("scans")}
              variant="outline"
              className="h-9 gap-2 rounded-md text-[13px] font-medium"
            >
              <Shield className="h-4 w-4" />
              <span>Scans</span>
            </Button>
            <Button
              onClick={onRunScan}
              disabled={scanPending}
              className="h-9 gap-2 rounded-md bg-blue-600 text-[13px] font-semibold text-white hover:bg-blue-700"
            >
              {scanPending ? (
                <RefreshCw className="h-4 w-4 animate-spin" />
              ) : (
                <Play className="h-4 w-4 fill-current" />
              )}
              <span>{scanPending ? "Scanning..." : "New scan"}</span>
            </Button>
          </div>
        </div>

        {/* 5 KPI Metric Cards */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
          {kpis.map((kpi, idx) => {
            const Icon = kpi.icon;
            return (
              <div
                key={idx}
                className="rounded-lg border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900"
              >
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-medium text-slate-500 dark:text-slate-400">
                    {kpi.label}
                  </span>
                  <div className={`flex h-8 w-8 items-center justify-center rounded-md ${kpi.color}`}>
                    <Icon className="h-4 w-4" />
                  </div>
                </div>
                <div className="num mt-2 text-2xl font-bold text-slate-900 dark:text-slate-100">
                  {kpi.value}
                </div>
                <div className="mt-1 text-[11.5px] text-slate-500 dark:text-slate-400">
                  {kpi.note}
                </div>
              </div>
            );
          })}
        </div>

        {/* 2-Column: OWASP Top 10 Coverage & Active Pipeline Target */}
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          {/* Left: OWASP Top 10 Coverage */}
          <div className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between pb-3 border-b border-border/80">
              <h3 className="font-semibold text-[14px] text-slate-900 dark:text-slate-100">
                OWASP distribution
              </h3>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => onNavigateTab("vulnerabilities")}
                className="h-7 gap-1 text-[12px] text-blue-600 dark:text-blue-400"
              >
                <span>View all</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </div>

            <div className="mt-4 space-y-3.5">
              {owaspCategories.length ? (
                owaspCategories.map((cat) => (
                  <div key={cat.name} className="space-y-1.5">
                    <div className="flex items-center justify-between text-[12px]">
                      <span className="font-medium text-slate-700 dark:text-slate-300">
                        {cat.name}
                      </span>
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {cat.count}
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                      <div
                        className="h-full rounded-full bg-blue-600"
                        style={{
                          width: `${Math.min(
                            100,
                            (cat.count / Math.max(1, activeFindings.length)) * 100,
                          )}%`,
                        }}
                      />
                    </div>
                  </div>
                ))
              ) : (
                <p className="text-[12px] text-slate-500">No OWASP data reported.</p>
              )}
            </div>
          </div>

          {/* Right: Triage & Verification Status */}
          <div className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between pb-3 border-b border-border/80">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="h-4.5 w-4.5 text-blue-600 dark:text-blue-400" />
                  <h3 className="font-semibold text-[14px] text-slate-900 dark:text-slate-100">
                    Triage & verification
                  </h3>
                </div>
                <span className="rounded-md border border-border px-2 py-0.5 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                  {activeReport?.metrics.aiEnabled === true ? "AI active" : "Static only"}
                </span>
              </div>

              <div className="mt-4 grid grid-cols-2 gap-3">
                <div className="rounded-md border border-rose-200 bg-rose-50/30 p-3.5 dark:border-rose-900/40 dark:bg-rose-950/20">
                  <div className="flex items-center gap-1.5 font-semibold text-[12.5px] text-rose-700 dark:text-rose-400">
                    <ShieldAlert className="h-4 w-4" />
                    <span>Auditor</span>
                  </div>
                  <div className="mt-2 text-2xl font-bold font-mono text-rose-900 dark:text-rose-200">
                    {totalConfirmed + totalLikely}
                  </div>
                  <div className="mt-0.5 text-[11.5px] text-slate-500">
                    Actionable findings
                  </div>
                </div>

                <div className="rounded-md border border-emerald-200 bg-emerald-50/30 p-3.5 dark:border-emerald-900/40 dark:bg-emerald-950/20">
                  <div className="flex items-center gap-1.5 font-semibold text-[12.5px] text-emerald-700 dark:text-emerald-400">
                    <Shield className="h-4 w-4" />
                    <span>Skeptic</span>
                  </div>
                  <div className="mt-2 text-2xl font-bold font-mono text-emerald-900 dark:text-emerald-200">
                    {totalSuppressed}
                  </div>
                  <div className="mt-0.5 text-[11.5px] text-slate-500">
                    Suppressed false positives
                  </div>
                </div>
              </div>
            </div>

            <div className="mt-4 flex items-center justify-between rounded-md border border-border bg-slate-50/80 px-3 py-2 text-[12px] text-slate-600 dark:bg-slate-950/40 dark:text-slate-400">
              <span>Evidence records: <strong className="font-mono text-slate-900 dark:text-slate-100">{aiReviewed}</strong></span>
              <Button
                variant="outline"
                size="sm"
                onClick={() => onNavigateTab("ai")}
                className="h-7 rounded-md text-[11.5px]"
              >
                Triage queue
              </Button>
            </div>
          </div>
        </div>

        {/* Recent Scan Inventories Table */}
        <div className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between pb-3">
            <h3 className="font-semibold text-[14px] text-slate-900 dark:text-slate-100">
              Recent scans
            </h3>

            <Button
              variant="outline"
              size="sm"
              onClick={() => onNavigateTab("reports")}
              className="h-8 gap-1.5 rounded-md text-[12px]"
            >
              <FileCheck2 className="h-3.5 w-3.5" />
              <span>All reports ({reports.length})</span>
            </Button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12.5px]">
              <thead>
                <tr className="border-b border-border bg-slate-50/60 font-semibold text-slate-500 dark:bg-slate-800/40 dark:text-slate-400">
                  <th className="py-2.5 pl-3 pr-3">Target</th>
                  <th className="px-3 py-2.5">Engine</th>
                  <th className="px-3 py-2.5">Findings</th>
                  <th className="px-3 py-2.5">Actionable</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="py-2.5 pl-3 pr-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {reports.slice(0, 6).map((report) => (
                  <tr
                    key={report.sourcePath}
                    className="hover:bg-slate-50/80 transition-colors dark:hover:bg-slate-800/50"
                  >
                    <td className="py-2.5 pl-3 pr-3">
                      <div className="flex items-center gap-2">
                        <FolderGit2 className="h-4 w-4 text-slate-400 shrink-0" />
                        <span className="font-medium text-slate-900 dark:text-slate-100">
                          {report.shortName}
                        </span>
                      </div>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11.5px] text-slate-600 dark:text-slate-300">
                      {report.scanProfile || "AST DFG"}
                    </td>
                    <td className="px-3 py-2.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {report.totalFindings}
                    </td>
                    <td className="px-3 py-2.5">
                      <span className="rounded-md bg-rose-50 px-2 py-0.5 text-[11px] font-semibold text-rose-700 dark:bg-rose-950/50 dark:text-rose-300">
                        {(report.triageSummary.confirmed ?? 0) + (report.triageSummary.likely ?? 0)}
                      </span>
                    </td>
                    <td className="px-3 py-2.5">
                      <span className="inline-flex items-center gap-1.5 text-[11.5px] font-medium text-emerald-600 dark:text-emerald-400">
                        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                        Completed
                      </span>
                    </td>
                    <td className="py-2.5 pl-3 pr-3 text-right">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          onOpenReport(report.sourcePath);
                          onNavigateTab("scans");
                        }}
                        className="h-7 gap-1 rounded-md text-[11.5px] font-medium"
                      >
                        <span>Open</span>
                        <ArrowRight className="h-3 w-3" />
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
