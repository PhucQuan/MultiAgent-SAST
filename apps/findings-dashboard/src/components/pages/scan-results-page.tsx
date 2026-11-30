"use client";

import { useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  ArrowUpRight,
  Download,
  FileSearch,
  Search,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { ProjectScanHistory } from "@/components/project-scan-history";
import type { BackendProject } from "@/lib/aegis-api";
import { formatLabel, formatVulnerabilityTitle, shortenPath } from "@/lib/dashboard-ui";
import type { NormalizedFinding, NormalizedReport, ReportSummaryCard } from "@/lib/report-types";

interface ScanResultsPageProps {
  report: NormalizedReport | null;
  summary: ReportSummaryCard | null;
  loading: boolean;
  error: string | null;
  projects: BackendProject[];
  selectedProjectId: string | null;
  selectedScanId: string | null;
  historyLoading: boolean;
  historyError: string | null;
  onSelectProject: (projectId: string) => void;
  onSelectScan: (scanId: string) => void;
  onOpenFinding: (finding: NormalizedFinding) => void;
  onExportSarif: () => void;
  onRescan: () => void;
}

const severityOrder = ["critical", "high", "medium", "low", "info", "unknown"] as const;
const EMPTY_FINDINGS: NormalizedFinding[] = [];

function confidenceLabel(confidence: number | null): string {
  if (confidence === null) return "—";
  const percentage = confidence <= 1 ? confidence * 100 : confidence;
  return `${Math.round(percentage)}%`;
}

function statusLabel(status: string): string {
  if (status === "needs-review") return "Open";
  if (status === "confirmed" || status === "likely") return "Confirmed";
  if (status === "suppressed") return "Suppressed";
  return formatLabel(status);
}

export function ScanResultsPage({
  report,
  summary,
  loading,
  error,
  projects,
  selectedProjectId,
  selectedScanId,
  historyLoading,
  historyError,
  onSelectProject,
  onSelectScan,
  onOpenFinding,
  onExportSarif,
  onRescan,
}: ScanResultsPageProps) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("all");
  const [family, setFamily] = useState("all");
  const [filePath, setFilePath] = useState("all");
  const [status, setStatus] = useState("all");
  const findings = report?.findings ?? EMPTY_FINDINGS;
  const files = useMemo(() => [...new Set(findings.map((item) => item.filePath).filter(Boolean))].sort(), [findings]);
  const families = useMemo(() => [...new Set(findings.map((item) => item.family).filter(Boolean))].sort(), [findings]);
  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return findings.filter((finding) => {
      if (severity !== "all" && finding.severity !== severity) return false;
      if (family !== "all" && finding.family !== family) return false;
      if (filePath !== "all" && finding.filePath !== filePath) return false;
      if (status !== "all" && finding.status !== status) return false;
      if (!needle) return true;
      return [
        finding.title,
        finding.family,
        finding.cweId,
        finding.filePath,
        finding.ruleId,
        finding.message,
      ].join(" ").toLowerCase().includes(needle);
    });
  }, [family, filePath, findings, search, severity, status]);
  const needsReview = findings.filter((item) => item.status === "needs-review" || item.status === "unknown").length;
  const selectedHistoryScan = projects
    .find((project) => project.id === selectedProjectId)
    ?.scans.find((scan) => scan.scan_id === selectedScanId) ?? null;
  const typeCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const finding of findings) {
      const label = formatLabel(finding.family);
      counts.set(label, (counts.get(label) ?? 0) + 1);
    }
    return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 6);
  }, [findings]);

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-[#f5f6f8] p-4 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="min-w-0">
            <p className="text-xs text-[#7b818c]">
              {summary?.shortName || report?.shortName || "Project"} / Scan {report?.scanId || report?.id || "—"} / Results
            </p>
            <h1 className="mt-1 text-[24px] font-semibold tracking-[-0.03em] text-[#20232a]">Scan Results</h1>
            <p className="mt-1 truncate text-xs text-[#737984]" title={summary?.target || report?.target}>
              {summary?.target || report?.target || "Select a scan report to inspect findings."}
            </p>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" onClick={onExportSarif} disabled={!report} className="gap-2">
              <Download className="h-4 w-4" /> Export SARIF
            </Button>
            <Button onClick={onRescan} className="gap-2 bg-[#3659c9] text-white hover:bg-[#2f4fb5]">
              <ArrowUpRight className="h-4 w-4" /> Re-scan
            </Button>
          </div>
        </div>

        <ProjectScanHistory
          projects={projects}
          selectedProjectId={selectedProjectId}
          selectedScanId={selectedScanId}
          loading={historyLoading}
          error={historyError}
          onSelectProject={onSelectProject}
          onSelectScan={onSelectScan}
        />

        <div className="grid gap-3 sm:grid-cols-3">
          <SummaryCard label="Total vulnerabilities" value={report?.totalFindings ?? summary?.totalFindings ?? "—"} />
          <SummaryCard label="Files analyzed" value={report?.metrics.filesScanned ?? summary?.metrics.filesScanned ?? "—"} />
          <SummaryCard label="Needs review" value={report ? needsReview : "—"} />
        </div>

        {error && <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">{error}</div>}

        {!report && !loading ? (
          <div className="dashboard-card flex flex-col items-center px-6 py-14 text-center">
            <FileSearch className="h-8 w-8 text-[#9298a2]" />
            <h2 className="mt-3 text-sm font-semibold text-[#343a45]">
              {selectedHistoryScan ? "This scan has no results yet" : "No scan results selected"}
            </h2>
            <p className="mt-1 max-w-md text-xs leading-5 text-[#818793]">
              {selectedHistoryScan
                ? selectedHistoryScan.error || `The selected scan is ${selectedHistoryScan.status}; results are available after it completes.`
                : "Run a scan or choose a project and saved scan above. Results are loaded from the backend."}
            </p>
          </div>
        ) : (
          <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_270px]">
            <section className="dashboard-card min-w-0 overflow-hidden">
              <div className="border-b border-[#eceef1] p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h2 className="text-sm font-semibold text-[#252a33]">Vulnerabilities <span className="ml-1 rounded-full bg-[#f1f2f4] px-2 py-0.5 text-[11px] text-[#737984]">{filtered.length}</span></h2>
                  <div className="relative min-w-[220px] flex-1 sm:max-w-sm">
                    <Search className="absolute left-3 top-2.5 h-4 w-4 text-[#9298a2]" />
                    <input
                      value={search}
                      onChange={(event) => setSearch(event.target.value)}
                      placeholder="Search vulnerability, CWE or file..."
                      aria-label="Search vulnerability, CWE or file"
                      className="h-9 w-full rounded-lg border border-[#dfe2e7] bg-white pl-9 pr-3 text-xs outline-none focus:border-[#8398dd] focus:ring-2 focus:ring-[#3659c9]/10"
                    />
                  </div>
                </div>
                <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <FilterSelect label="Severity" value={severity} onChange={setSeverity}>
                    <option value="all">All severities</option>
                    {severityOrder.filter((item) => findings.some((finding) => finding.severity === item)).map((item) => <option key={item} value={item}>{formatLabel(item)}</option>)}
                  </FilterSelect>
                  <FilterSelect label="Type" value={family} onChange={setFamily}>
                    <option value="all">All types</option>
                    {families.map((item) => <option key={item} value={item}>{formatLabel(item)}</option>)}
                  </FilterSelect>
                  <FilterSelect label="File" value={filePath} onChange={setFilePath}>
                    <option value="all">All files</option>
                    {files.map((item) => <option key={item} value={item}>{shortenPath(item, 3)}</option>)}
                  </FilterSelect>
                  <FilterSelect label="Status" value={status} onChange={setStatus}>
                    <option value="all">All statuses</option>
                    {[...new Set(findings.map((item) => item.status))].map((item) => <option key={item} value={item}>{statusLabel(item)}</option>)}
                  </FilterSelect>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full min-w-[790px] border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#eceef1] bg-[#fafbfc] text-[10px] font-semibold uppercase tracking-[0.08em] text-[#777e89]">
                      <th className="px-4 py-3">Severity</th>
                      <th className="px-3 py-3">Vulnerability</th>
                      <th className="px-3 py-3">CWE</th>
                      <th className="px-3 py-3">Location</th>
                      <th className="px-3 py-3">Confidence</th>
                      <th className="px-4 py-3">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#eff0f2]">
                    {filtered.map((finding) => (
                      <tr
                        key={finding.key}
                        tabIndex={0}
                        role="link"
                        onClick={() => onOpenFinding(finding)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            onOpenFinding(finding);
                          }
                        }}
                        className="cursor-pointer hover:bg-[#f8f9fb] focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#3659c9]"
                      >
                        <td className="px-4 py-3"><SeverityBadge severity={finding.severity} /></td>
                        <td className="px-3 py-3">
                          <div className="font-semibold text-[#303641]">{formatVulnerabilityTitle(finding)}</div>
                          <div className="mt-0.5 font-mono text-[10px] text-[#858b95]">{finding.ruleId}</div>
                        </td>
                        <td className="px-3 py-3 font-mono text-[#626a76]">{finding.cweId || "—"}</td>
                        <td className="px-3 py-3 font-mono text-[10px] text-[#5268ad]" title={`${finding.filePath}:${finding.line ?? ""}`}>
                          {shortenPath(finding.filePath, 3)}{finding.line ? `:${finding.line}` : ""}
                        </td>
                        <td className="px-3 py-3 font-mono text-[#525965]">{confidenceLabel(finding.confidence)}</td>
                        <td className="px-4 py-3"><StatusBadge status={finding.status} /></td>
                      </tr>
                    ))}
                    {filtered.length === 0 && (
                      <tr>
                        <td colSpan={6} className="px-4 py-12 text-center text-xs text-[#858b95]">
                          {loading ? "Loading findings..." : "No findings match these filters."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
              <div className="border-t border-[#eceef1] px-4 py-3 text-[11px] text-[#818793]">
                {filtered.length ? `Showing ${filtered.length} of ${findings.length} findings · Select a row to inspect evidence and data flow.` : "Findings will appear here when the selected report contains them."}
              </div>
            </section>

            <aside className="space-y-5">
              <section className="dashboard-card p-4">
                <h2 className="text-sm font-semibold text-[#252a33]">By severity</h2>
                <div className="mt-4 space-y-3">
                  {severityOrder.filter((item) => item !== "unknown").map((item) => (
                    <div key={item} className="flex items-center justify-between gap-2 text-xs">
                      <span className="flex items-center gap-2"><SeverityDot severity={item} />{formatLabel(item)}</span>
                      <span className="font-mono font-semibold text-[#343a45]">{report?.severitySummary[item] ?? 0}</span>
                    </div>
                  ))}
                </div>
              </section>
              <section className="dashboard-card p-4">
                <h2 className="text-sm font-semibold text-[#252a33]">By vulnerability type</h2>
                <div className="mt-4 space-y-3">
                  {typeCounts.length ? typeCounts.map(([name, count]) => (
                    <div key={name}>
                      <div className="flex justify-between gap-2 text-[11px] text-[#5f6672]"><span className="truncate">{name}</span><span className="font-mono font-semibold">{count}</span></div>
                      <div className="mt-1.5 h-1.5 rounded-full bg-[#eff0f2]"><div className="h-full rounded-full bg-[#617bd3]" style={{ width: `${Math.max(4, (count / Math.max(1, findings.length)) * 100)}%` }} /></div>
                    </div>
                  )) : <p className="text-xs text-[#858b95]">No vulnerability type data.</p>}
                </div>
              </section>
            </aside>
          </div>
        )}
      </div>
    </main>
  );
}

function SummaryCard({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="dashboard-card px-4 py-3.5">
      <div className="text-[11px] font-medium text-[#777e89]">{label}</div>
      <div className="mt-1.5 text-[22px] font-semibold tracking-tight text-[#252a33]">{value}</div>
    </div>
  );
}

function FilterSelect({ label, value, onChange, children }: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  children: ReactNode;
}) {
  return (
    <label className="min-w-0">
      <span className="sr-only">{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)} className="h-8 w-full truncate rounded-md border border-[#dfe2e7] bg-white px-2 text-[11px] text-[#5f6672] outline-none focus:border-[#8398dd]">
        {children}
      </select>
    </label>
  );
}

function SeverityDot({ severity }: { severity: string }) {
  const color: Record<string, string> = {
    critical: "bg-[#c83b45]",
    high: "bg-[#dc7a3d]",
    medium: "bg-[#d5a13b]",
    low: "bg-[#6480c8]",
    info: "bg-[#7a899d]",
  };
  return <span className={`h-2 w-2 rounded-full ${color[severity] ?? "bg-[#9298a2]"}`} />;
}

function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2 py-1 text-[10px] font-semibold capitalize ${
      severity === "critical" ? "bg-rose-50 text-rose-700" :
      severity === "high" ? "bg-orange-50 text-orange-700" :
      severity === "medium" ? "bg-amber-50 text-amber-700" :
      "bg-[#f1f2f4] text-[#69717d]"
    }`}>
      <SeverityDot severity={severity} />{severity}
    </span>
  );
}

function StatusBadge({ status }: { status: string }) {
  const style = status === "confirmed" || status === "likely"
    ? "bg-rose-50 text-rose-700"
    : status === "suppressed"
      ? "bg-[#f1f2f4] text-[#6d7480]"
      : "bg-amber-50 text-amber-700";
  return <span className={`rounded-full px-2 py-1 text-[10px] font-semibold ${style}`}>{statusLabel(status)}</span>;
}
