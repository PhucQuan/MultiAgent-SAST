"use client";

import { useState } from "react";
import {
  ArrowRight,
  Download,
  FileCode,
  FileJson,
  FileText,
  Play,
  RefreshCw,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import type { ReportSummaryCard } from "@/lib/report-types";

interface ReportsPageProps {
  reports: ReportSummaryCard[];
  onOpenReport: (sourcePath: string) => void;
  onNavigateTab: (tab: string) => void;
  onRunScan: () => void;
  scanPending: boolean;
}

export function ReportsPage({
  reports,
  onOpenReport,
  onNavigateTab,
  onRunScan,
  scanPending,
}: ReportsPageProps) {
  const [search, setSearch] = useState("");

  const filtered = reports.filter(
    (r) =>
      r.shortName.toLowerCase().includes(search.toLowerCase()) ||
      r.sourcePath.toLowerCase().includes(search.toLowerCase()),
  );

  const handleDownloadReport = (report: ReportSummaryCard) => {
    fetch(`/api/reports?path=${encodeURIComponent(report.sourcePath)}`)
      .then((res) => res.json())
      .then((data) => {
        const blob = new Blob([JSON.stringify(data, null, 2)], {
          type: "application/json",
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `${report.shortName}-report.json`;
        a.click();
        URL.revokeObjectURL(url);
        toast.success(`Downloaded ${report.shortName}-report.json`);
      })
      .catch(() => toast.error("Failed to download report JSON"));
  };

  const totalFindings = reports.reduce((acc, r) => acc + (r.totalFindings || 0), 0);

  return (
    <div className="flex flex-1 flex-col overflow-y-auto bg-slate-50/50 p-6 dark:bg-[#0b0f19]">
      <div className="mx-auto w-full max-w-[1380px] space-y-5">
        {/* Header */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Reports
            </h1>
            <p className="mt-0.5 text-[12.5px] text-slate-500">
              Historical scan executions and telemetry in local workspace.
            </p>
          </div>

          <Button
            onClick={onRunScan}
            disabled={scanPending}
            className="h-8 gap-1.5 rounded-md bg-blue-600 px-3 text-[12px] font-semibold text-white hover:bg-blue-700"
          >
            {scanPending ? (
              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5 fill-current" />
            )}
            <span>{scanPending ? "Scanning..." : "New scan"}</span>
          </Button>
        </div>

        {/* Search & Stats Bar */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between rounded-lg border border-slate-200 bg-white p-3.5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="relative flex-1 max-w-md">
            <input
              type="text"
              placeholder="Search reports..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="h-8.5 w-full rounded-md border border-border bg-slate-50/80 px-3 text-[12px] text-slate-800 placeholder-slate-400 focus:outline-hidden dark:bg-slate-800 dark:text-slate-200"
            />
          </div>

          <div className="flex items-center gap-3 font-mono text-[12px] text-slate-500">
            <span>
              Reports: <strong className="text-slate-900 dark:text-slate-100">{reports.length}</strong>
            </span>
            <span>·</span>
            <span>
              Findings: <strong className="text-rose-600 dark:text-rose-400">{totalFindings}</strong>
            </span>
          </div>
        </div>

        {/* Reports Grid Table */}
        <div className="rounded-lg border border-slate-200 bg-white shadow-xs overflow-hidden dark:border-slate-800 dark:bg-slate-900">
          <table className="w-full text-left text-[12.5px]">
            <thead>
              <tr className="border-b border-border bg-slate-50/60 font-semibold text-slate-500 dark:bg-slate-800/40 dark:text-slate-400">
                <th className="py-2.5 pl-4 pr-3">Target</th>
                <th className="px-3 py-2.5">Source path</th>
                <th className="px-3 py-2.5">Findings</th>
                <th className="px-3 py-2.5">Actionable</th>
                <th className="px-3 py-2.5">Engine</th>
                <th className="py-2.5 pl-3 pr-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {filtered.map((report) => {
                const confirmed = report.triageSummary?.confirmed ?? 0;
                const likely = report.triageSummary?.likely ?? 0;

                return (
                  <tr
                    key={report.sourcePath}
                    className="hover:bg-slate-50/80 transition-colors dark:hover:bg-slate-800/40"
                  >
                    <td className="py-3 pl-4 pr-3 font-medium text-slate-900 dark:text-slate-100">
                      <div className="flex items-center gap-2">
                        <FileJson className="h-4 w-4 text-blue-600 shrink-0" />
                        <span className="font-semibold text-[13px]">{report.shortName}</span>
                      </div>
                    </td>

                    <td className="px-3 py-3 font-mono text-[11px] text-slate-500 max-w-[240px] truncate">
                      {report.sourcePath}
                    </td>

                    <td className="px-3 py-3 font-mono font-semibold text-slate-800 dark:text-slate-200">
                      {report.totalFindings}
                    </td>

                    <td className="px-3 py-3">
                      <span className="rounded-md bg-rose-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-700 dark:bg-rose-950/50 dark:text-rose-300">
                        {confirmed + likely}
                      </span>
                    </td>

                    <td className="px-3 py-3 font-mono text-[11.5px] text-slate-600 dark:text-slate-300">
                      {report.scanProfile || "AST DFG"}
                    </td>

                    <td className="py-3 pl-3 pr-4 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => handleDownloadReport(report)}
                          className="h-7 gap-1 rounded-md text-[11.5px]"
                          title="Download JSON report"
                        >
                          <Download className="h-3 w-3" />
                          <span>JSON</span>
                        </Button>
                        <Button
                          size="sm"
                          onClick={() => {
                            onOpenReport(report.sourcePath);
                            onNavigateTab("scans");
                          }}
                          className="h-7 gap-1 rounded-md bg-blue-600 px-2.5 text-[11.5px] font-medium text-white hover:bg-blue-700"
                        >
                          <span>Open</span>
                          <ArrowRight className="h-3 w-3" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
