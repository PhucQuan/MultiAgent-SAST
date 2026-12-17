"use client";

import { useMemo, useState } from "react";
import { ArrowRight, Download, Play, RefreshCw, Search, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { EmptyState, PageHeader, Panel } from "@/components/ds";
import {
  getBackendScanResults,
  getExportMarkdownUrl,
  getExportPatchUrl,
  getExportSarifUrl,
  type BackendProject,
  type BackendProjectScan,
} from "@/lib/aegis-api";
import { formatDateTime } from "@/lib/dashboard-ui";

interface ReportsPageProps {
  projects: BackendProject[];
  onOpenScan: (scanId: string, projectId: string) => void;
  onDeleteScan?: (scanId: string) => void;
  onRunScan: () => void;
  scanPending: boolean;
}

interface AuditReportRow {
  scan: BackendProjectScan;
  project: BackendProject;
}

export function ReportsPage({
  projects,
  onOpenScan,
  onDeleteScan,
  onRunScan,
  scanPending,
}: ReportsPageProps) {
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | "completed" | "failed">("all");

  const allRows = useMemo<AuditReportRow[]>(() => {
    const rows: AuditReportRow[] = [];
    for (const project of projects) {
      for (const scan of project.scans) {
        rows.push({ scan, project });
      }
    }
    rows.sort((a, b) => (b.scan.started_at ?? "").localeCompare(a.scan.started_at ?? ""));
    return rows;
  }, [projects]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allRows.filter(({ scan, project }) => {
      if (statusFilter === "completed" && scan.status !== "completed") return false;
      if (statusFilter === "failed" && scan.status !== "failed" && scan.status !== "cancelled")
        return false;
      if (!q) return true;
      return (
        project.name.toLowerCase().includes(q) ||
        scan.scan_id.toLowerCase().includes(q) ||
        project.languages.some((l) => l.toLowerCase().includes(q))
      );
    });
  }, [allRows, search, statusFilter]);

  const completedCount = allRows.filter((r) => r.scan.status === "completed").length;
  const totalFindings = allRows.reduce((acc, r) => acc + (r.scan.total_findings ?? 0), 0);

  const handleDownloadJson = async (scanId: string, projectName: string) => {
    try {
      const data = await getBackendScanResults(scanId);
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${projectName}-${scanId}.json`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`Downloaded ${projectName} JSON report`);
    } catch {
      toast.error("Failed to download report JSON");
    }
  };

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background p-5 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-4">
        <PageHeader
          title="Audit Reports"
          subtitle={`${completedCount} completed audit report(s) stored in database · ${totalFindings} total findings across ${projects.length} repository target(s).`}
          actions={
            <Button
              size="sm"
              onClick={onRunScan}
              disabled={scanPending}
              className="h-9 gap-1.5 rounded bg-primary px-3.5 text-[12.5px] font-medium text-primary-foreground"
            >
              {scanPending ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5 fill-current" />
              )}
              {scanPending ? "Scanning..." : "New Scan"}
            </Button>
          }
        />

        <Panel noPadding>
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative min-w-[260px] max-w-md flex-1">
                <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
                <input
                  type="text"
                  placeholder="Search by project, scan ID, or language..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  className="h-9 w-full rounded border border-input bg-surface pl-9 pr-3 text-[13px] text-foreground placeholder:text-muted-foreground outline-none focus:border-primary"
                />
              </div>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as "all" | "completed" | "failed")}
                aria-label="Filter report status"
                className="h-9 rounded border border-input bg-surface px-2.5 text-[12.5px] text-foreground outline-none focus:border-primary"
              >
                <option value="all">All Statuses</option>
                <option value="completed">Completed</option>
                <option value="failed">Failed / Cancelled</option>
              </select>
            </div>
            <div className="font-mono text-[12px] text-muted-foreground">
              Showing <strong className="text-foreground num">{filtered.length}</strong> of{" "}
              <strong className="text-foreground num">{allRows.length}</strong>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12.5px]">
              <thead className="border-b border-border bg-surface-muted text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-3.5 py-2.5">Project / Scan</th>
                  <th className="px-2.5 py-2.5">Languages</th>
                  <th className="px-2.5 py-2.5">Files</th>
                  <th className="px-2.5 py-2.5">Severity</th>
                  <th className="px-2.5 py-2.5">Status</th>
                  <th className="px-3.5 py-2.5 text-right">Exports &amp; Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {filtered.map(({ scan, project }) => {
                  const sev = scan.by_severity ?? {};
                  const crit = sev.critical ?? 0;
                  const high = sev.high ?? 0;
                  const med = sev.medium ?? 0;
                  const low = sev.low ?? 0;
                  const isCompleted = scan.status === "completed";
                  const isAutonomous = scan.scan_id.startsWith("auto_");
                  return (
                    <tr key={scan.scan_id} className="hover:bg-surface-muted/50">
                      <td className="max-w-[230px] px-3.5 py-2.5">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-semibold text-foreground">
                            {project.name}
                          </span>
                          {isAutonomous && (
                            <span className="rounded border border-primary/30 bg-primary/10 px-1.5 py-0.5 font-mono text-[9.5px] font-semibold uppercase text-primary">
                              Agent
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                          {scan.started_at ? formatDateTime(scan.started_at) : "—"} · {scan.scan_id}
                        </div>
                      </td>
                      <td className="px-3 py-3 font-mono text-[11.5px] text-muted-foreground">
                        {project.languages.length > 0 ? project.languages.join(", ") : "auto"}
                      </td>
                      <td className="px-3 py-3 font-mono text-[12.5px] text-foreground num">
                        {scan.files_scanned ?? "—"}
                      </td>
                      <td className="px-3 py-3">
                        {isCompleted ? (
                          <div className="flex items-center gap-1.5 font-mono text-[11px] num">
                            <span className="rounded bg-[#e11d48]/12 px-1.5 py-0.5 font-semibold text-[#e11d48]">
                              C:{crit}
                            </span>
                            <span className="rounded bg-[#ea580c]/12 px-1.5 py-0.5 font-semibold text-[#ea580c]">
                              H:{high}
                            </span>
                            <span className="rounded bg-[#d97706]/12 px-1.5 py-0.5 font-semibold text-[#d97706]">
                              M:{med}
                            </span>
                            <span className="rounded bg-surface-muted px-1.5 py-0.5 text-muted-foreground">
                              L:{low}
                            </span>
                          </div>
                        ) : (
                          <span className="text-[11.5px] text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-3 py-3">
                        <span
                          className={`inline-flex rounded border px-2 py-0.5 font-mono text-[10.5px] font-semibold uppercase ${
                            isCompleted
                              ? "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
                              : scan.status === "running" || scan.status === "queued"
                                ? "border-primary/30 bg-primary/10 text-primary"
                                : "border-[#d92d20]/30 bg-[#d92d20]/10 text-[#d92d20]"
                          }`}
                        >
                          {scan.status}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1">
                          {isCompleted && (
                            <>
                              <a
                                href={getExportSarifUrl(scan.scan_id)}
                                download={`${project.name}-${scan.scan_id}.sarif`}
                                className="inline-flex h-7.5 items-center gap-1 rounded border border-border bg-surface px-2 text-[11.5px] font-medium text-foreground transition-colors hover:bg-surface-muted"
                                title="Download SARIF 2.1.0"
                              >
                                <Download className="h-3 w-3" /> SARIF
                              </a>
                              <a
                                href={getExportMarkdownUrl(scan.scan_id)}
                                download={`${project.name}-${scan.scan_id}.md`}
                                className="inline-flex h-7.5 items-center gap-1 rounded border border-border bg-surface px-2 text-[11.5px] font-medium text-foreground transition-colors hover:bg-surface-muted"
                                title="Download Markdown Report"
                              >
                                MD
                              </a>
                              <button
                                type="button"
                                onClick={() => void handleDownloadJson(scan.scan_id, project.name)}
                                className="inline-flex h-7.5 items-center gap-1 rounded border border-border bg-surface px-2 text-[11.5px] font-medium text-foreground transition-colors hover:bg-surface-muted"
                                title="Download JSON Report"
                              >
                                JSON
                              </button>
                              <a
                                href={getExportPatchUrl(scan.scan_id)}
                                download={`${project.name}-${scan.scan_id}.patch`}
                                className="inline-flex h-7.5 items-center gap-1 rounded border border-border bg-surface px-2 text-[11.5px] font-medium text-foreground transition-colors hover:bg-surface-muted"
                                title="Download Unified Patch"
                              >
                                .patch
                              </a>
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={() => onOpenScan(scan.scan_id, project.id)}
                                className="ml-1 h-7.5 gap-1 rounded px-2.5 text-[11.5px]"
                              >
                                Inspect <ArrowRight className="h-3.5 w-3.5" />
                              </Button>
                            </>
                          )}
                          {onDeleteScan && scan.status !== "running" && scan.status !== "queued" && (
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => onDeleteScan(scan.scan_id)}
                              title="Delete scan report"
                              className="h-7.5 w-7.5 p-0 text-muted-foreground hover:text-[#d92d20]"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={6}>
                      <EmptyState
                        title="No audit reports stored yet"
                        description="Run a Code Scan or Autonomous Agent audit to generate SARIF, Markdown, JSON, and Patch reports."
                      />
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>
    </main>
  );
}
