"use client";

import { useMemo, useState } from "react";
import {
  flexRender,
  getCoreRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import {
  ArrowUpDown,
  ArrowUpRight,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Download,
  LoaderCircle,
  Search,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { EmptyState, PageHeader, Panel, SeverityTag, StatusTag } from "@/components/ds";
import { ProjectScanHistory } from "@/components/project-scan-history";
import { generateBatchFixes, type BackendProject } from "@/lib/aegis-api";
import { formatLabel, formatVulnerabilityTitle, shortenPath } from "@/lib/dashboard-ui";
import type {
  NormalizedFinding,
  NormalizedReport,
  ReportSummaryCard,
  ReviewerDisposition,
} from "@/lib/report-types";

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
  onBulkDisposition?: (keys: string[], disposition: ReviewerDisposition) => void;
  onExportSarif: () => void;
  onRescan: () => void;
  onOpenFixQueue?: () => void;
}

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
  unknown: 5,
};

const EMPTY_FINDINGS: NormalizedFinding[] = [];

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
  onBulkDisposition,
  onExportSarif,
  onRescan,
  onOpenFixQueue,
}: ScanResultsPageProps) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("all");
  const [family, setFamily] = useState("all");
  // Open = everything except findings already dismissed as false positives, the usual triage view.
  const [status, setStatus] = useState("open");
  // Vulnerabilities = a source was traced to the sink (or none is needed). Hotspots = the sink matched a pattern only.
  const [tier, setTier] = useState<"vulnerability" | "hotspot" | "all">("vulnerability");
  const [sorting, setSorting] = useState<SortingState>([{ id: "severity", desc: false }]);
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());
  const [batchFixing, setBatchFixing] = useState(false);

  const handleBatchAutoFix = async () => {
    const activeScanId = selectedScanId ?? summary?.scanId ?? report?.scanId ?? null;
    if (!activeScanId) {
      toast.error("Select a completed backend scan first.");
      return;
    }
    setBatchFixing(true);
    try {
      const job = await generateBatchFixes(activeScanId, { min_severity: "all" });
      if (job.total > 0) {
        toast.success(`AI Auto-Fix started for all ${job.total} actionable finding(s)`, {
          description: "Patches are being generated & verified in parallel. Review them in CI/CD & Auto-PR.",
          action: onOpenFixQueue
            ? { label: "Open Fix Queue", onClick: onOpenFixQueue }
            : undefined,
        });
        onOpenFixQueue?.();
      } else {
        toast.info("All actionable findings already have patches generated.");
      }
    } catch (err) {
      toast.error("Failed to start AI Auto-Fix", {
        description: err instanceof Error ? err.message : "Unable to launch fix job.",
      });
    } finally {
      setBatchFixing(false);
    }
  };

  const findings = report?.findings ?? EMPTY_FINDINGS;
  const families = useMemo(
    () => [...new Set(findings.map((item) => item.family).filter(Boolean))].sort(),
    [findings],
  );

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return findings.filter((finding) => {
      if (tier !== "all" && finding.tier !== tier) return false;
      if (severity !== "all" && finding.severity !== severity) return false;
      if (family !== "all" && finding.family !== family) return false;
      if (status === "open" ? finding.status === "suppressed" : status !== "all" && finding.status !== status) return false;
      if (!needle) return true;
      return [
        finding.title,
        finding.family,
        finding.cweId,
        finding.filePath,
        finding.ruleId,
        finding.message,
      ]
        .join(" ")
        .toLowerCase()
        .includes(needle);
    });
  }, [family, findings, search, severity, status, tier]);

  // Counts per severity under the other active filters, so each chip says what clicking it will show.
  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    const needle = search.trim().toLowerCase();
    for (const finding of findings) {
      if (tier !== "all" && finding.tier !== tier) continue;
      if (family !== "all" && finding.family !== family) continue;
      if (status === "open" ? finding.status === "suppressed" : status !== "all" && finding.status !== status) continue;
      if (needle && ![finding.title, finding.family, finding.cweId, finding.filePath, finding.ruleId, finding.message]
        .join(" ").toLowerCase().includes(needle)) continue;
      counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
    }
    return counts;
  }, [family, findings, search, status, tier]);
  const tierCounts = useMemo(() => {
    const counts = { vulnerability: 0, hotspot: 0 };
    for (const finding of findings) {
      if (finding.status !== "suppressed") counts[finding.tier] += 1;
    }
    return counts;
  }, [findings]);
  const filtersActive =
    search.trim() !== "" || severity !== "all" || family !== "all" || status !== "open" || tier !== "vulnerability";
  const clearFilters = () => {
    setTier("vulnerability");
    setSearch("");
    setSeverity("all");
    setFamily("all");
    setStatus("open");
  };

  const toggleSelect = (key: string) => {
    setSelectedKeys((curr) => {
      const next = new Set(curr);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const columns = useMemo<ColumnDef<NormalizedFinding>[]>(
    () => [
      {
        id: "select",
        header: () => (
          <input
            type="checkbox"
            aria-label="Select all visible findings"
            checked={filtered.length > 0 && filtered.every((f) => selectedKeys.has(f.key))}
            onChange={(e) => {
              if (e.target.checked) setSelectedKeys(new Set(filtered.map((f) => f.key)));
              else setSelectedKeys(new Set());
            }}
            className="accent-primary"
          />
        ),
        cell: ({ row }) => (
          <input
            type="checkbox"
            aria-label="Select finding"
            checked={selectedKeys.has(row.original.key)}
            onClick={(e) => e.stopPropagation()}
            onChange={() => toggleSelect(row.original.key)}
            className="accent-primary"
          />
        ),
        enableSorting: false,
      },
      {
        id: "severity",
        accessorFn: (row) => SEVERITY_ORDER[row.severity] ?? 9,
        header: "Severity",
        cell: ({ row }) => <SeverityTag severity={row.original.severity} />,
      },
      {
        id: "vulnerability",
        accessorFn: (row) => formatVulnerabilityTitle(row),
        header: "Vulnerability",
        cell: ({ row }) => (
          <div className="min-w-[220px] max-w-[420px]">
            <div className="line-clamp-2 font-medium leading-snug text-foreground" title={formatVulnerabilityTitle(row.original)}>
              {formatVulnerabilityTitle(row.original)}
            </div>
            <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground" title={row.original.ruleId}>
              {row.original.ruleId}
            </div>
          </div>
        ),
      },
      {
        id: "cwe",
        accessorFn: (row) => row.cweId || "",
        header: "CWE",
        cell: ({ row }) => {
          const raw = row.original.cweId || "";
          const short = raw.split(":")[0].trim() || "—";
          return (
            <span
              className="whitespace-nowrap font-mono text-[12px] text-foreground"
              title={raw || undefined}
            >
              {short}
            </span>
          );
        },
      },
      {
        id: "location",
        accessorFn: (row) => `${row.filePath}:${row.line ?? 0}`,
        header: "Location",
        cell: ({ row }) => (
          <span
            className="block max-w-[190px] truncate whitespace-nowrap font-mono text-[12px] text-primary"
            title={`${row.original.filePath}:${row.original.line ?? ""}`}
          >
            {shortenPath(row.original.filePath, 2)}
            {row.original.line ? `:${row.original.line}` : ""}
          </span>
        ),
      },
      {
        id: "confidence",
        accessorFn: (row) => row.confidence ?? -1,
        header: "Confidence",
        cell: ({ row }) => {
          const c = row.original.confidence;
          if (c == null)
            return (
              <span className="font-mono text-muted-foreground" title={row.original.decisionSource === "not_triaged" ? "Never triaged, so no confidence is claimed" : undefined}>
                —
              </span>
            );
          const pct = c <= 1 ? Math.round(c * 100) : Math.round(c);
          return <span className="font-mono text-[12px] font-medium text-foreground num">{pct}%</span>;
        },
      },
      {
        id: "status",
        accessorKey: "status",
        header: "Status",
        cell: ({ row }) => <StatusTag status={row.original.status} />,
      },
    ],
    [filtered, selectedKeys],
  );

  const table = useReactTable({
    data: filtered,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    initialState: { pagination: { pageSize: 20 } },
  });

  const handleBulk = (disp: ReviewerDisposition) => {
    const keys = [...selectedKeys];
    if (!keys.length) return;
    onBulkDisposition?.(keys, disp);
    setSelectedKeys(new Set());
    toast.success(`Updated ${keys.length} finding(s) as ${disp}`);
  };

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background p-5 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-4">
        <PageHeader
          title="Issues & Triage"
          subtitle={
            summary?.shortName || report?.shortName
              ? `${summary?.shortName || report?.shortName} · ${findings.length} total findings`
              : "Select a repository scan below to inspect and triage findings."
          }
          actions={
            <>
              <Button
                variant="outline"
                size="sm"
                onClick={() => void handleBatchAutoFix()}
                disabled={!report || batchFixing}
                className="h-9 gap-1.5 rounded border-primary/40 text-[12.5px] font-medium text-primary hover:bg-primary/10"
              >
                {batchFixing ? (
                  <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Wrench className="h-3.5 w-3.5" />
                )}
                {batchFixing ? "Starting AI Auto-Fix..." : "AI Auto-Fix All Issues"}
              </Button>
              <Button variant="outline" size="sm" onClick={onExportSarif} disabled={!report} className="h-9 gap-1.5 rounded text-[12.5px]">
                <Download className="h-3.5 w-3.5" /> Export SARIF
              </Button>
              <Button size="sm" onClick={onRescan} className="h-9 gap-1.5 rounded bg-primary text-[12.5px] text-primary-foreground">
                <ArrowUpRight className="h-3.5 w-3.5" /> New Scan
              </Button>
            </>
          }
        />

        <ProjectScanHistory
          projects={projects}
          selectedProjectId={selectedProjectId}
          selectedScanId={selectedScanId}
          loading={historyLoading}
          error={historyError}
          onSelectProject={onSelectProject}
          onSelectScan={onSelectScan}
        />

        {error && (
          <div role="alert" className="rounded border border-[#d92d20]/30 bg-[#d92d20]/8 px-4 py-3 text-[13px] text-[#d92d20]">
            {error}
          </div>
        )}

        <Panel noPadding>
          {/* Compact Filter + Bulk Action Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[240px]">
                <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter by CWE, rule, file..."
                  className="h-9 w-full rounded border border-input bg-surface pl-9 pr-3 text-[13px] text-foreground placeholder:text-muted-foreground outline-none focus:border-primary"
                />
              </div>

              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
                aria-label="Filter severity"
                className="h-9 rounded border border-input bg-surface px-2.5 text-[12.5px] text-foreground outline-none focus:border-primary"
              >
                <option value="all">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>

              <select
                value={family}
                onChange={(e) => setFamily(e.target.value)}
                aria-label="Filter type"
                className="h-9 rounded border border-input bg-surface px-2.5 text-[12.5px] text-foreground outline-none focus:border-primary"
              >
                <option value="all">All types</option>
                {families.map((f) => {
                  const normalized = formatLabel(f)
                    .split(" ")
                    .map((w) =>
                      /^(sql|xss|ssrf|xxe|rce|ldap|xpath|tls|iac|cwe|os)$/i.test(w)
                        ? w.toUpperCase()
                        : w.charAt(0).toUpperCase() + w.slice(1).toLowerCase(),
                    )
                    .join(" ");
                  return (
                    <option key={f} value={f}>
                      {normalized}
                    </option>
                  );
                })}
              </select>

              <select
                value={status}
                onChange={(e) => setStatus(e.target.value)}
                aria-label="Filter status"
                className="h-9 rounded border border-input bg-surface px-2.5 text-[12.5px] text-foreground outline-none focus:border-primary"
              >
                <option value="open">Open (hide suppressed)</option>
                <option value="all">All statuses</option>
                <option value="confirmed">Confirmed</option>
                <option value="likely">Likely</option>
                <option value="needs-review">Needs Review</option>
                <option value="untriaged">Not triaged</option>
                <option value="suppressed">Suppressed</option>
              </select>
            </div>

            {selectedKeys.size > 0 && onBulkDisposition && (
              <div className="flex items-center gap-2 rounded border border-primary/30 bg-primary/10 px-2.5 py-1 text-[12px]">
                <span className="font-mono font-semibold text-foreground">
                  {selectedKeys.size} selected
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => handleBulk("confirmed")}
                  className="h-7 gap-1 rounded px-2 text-[11.5px] text-[#e11d48]"
                >
                  <ShieldAlert className="h-3.5 w-3.5" /> Confirm
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => handleBulk("false-positive")}
                  className="h-7 gap-1 rounded px-2 text-[11.5px] text-[#079455]"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" /> Suppress FP
                </Button>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 border-b border-border px-4 py-2.5 text-[12px]">
            <div role="tablist" aria-label="Finding tier" className="inline-flex overflow-hidden rounded border border-border">
              {(
                [
                  ["vulnerability", "Vulnerabilities", tierCounts.vulnerability],
                  ["hotspot", "Hotspots", tierCounts.hotspot],
                  ["all", "All", tierCounts.vulnerability + tierCounts.hotspot],
                ] as const
              ).map(([value, label, count]) => (
                <button
                  key={value}
                  type="button"
                  role="tab"
                  aria-selected={tier === value}
                  onClick={() => setTier(value)}
                  title={
                    value === "hotspot"
                      ? "A dangerous call matched a pattern, but no attacker-controlled source was traced to it. Review, do not count as a vulnerability."
                      : value === "vulnerability"
                        ? "A source was traced to the sink, a taint rule matched, or the weakness needs no attacker input."
                        : undefined
                  }
                  className={`px-3 py-1 font-medium transition-colors ${
                    tier === value ? "bg-surface-2 text-foreground" : "text-muted-foreground hover:bg-surface-2 hover:text-foreground"
                  }`}
                >
                  {label} <span className="font-mono num text-foreground">{count}</span>
                </button>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
            {(["critical", "high", "medium", "low"] as const).map((level) => {
              const active = severity === level;
              const count = severityCounts[level] ?? 0;
              return (
                <button
                  key={level}
                  type="button"
                  aria-pressed={active}
                  disabled={!count && !active}
                  onClick={() => setSeverity(active ? "all" : level)}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium capitalize transition-colors disabled:opacity-40 ${
                    active ? "border-foreground/40 bg-surface-2 text-foreground" : "border-border text-muted-foreground hover:bg-surface-2 hover:text-foreground"
                  }`}
                >
                  <span className="h-2 w-2 rounded-full" style={{ background: `var(--sev-${level})` }} />
                  {level}
                  <span className="font-mono text-foreground num">{count}</span>
                </button>
              );
            })}
            </div>
            <span className="ml-auto text-muted-foreground">
              Showing <span className="font-mono font-semibold text-foreground num">{filtered.length}</span> of{" "}
              <span className="font-mono num">{findings.length}</span>
            </span>
            {filtersActive && (
              <button type="button" onClick={clearFilters} className="font-medium text-primary hover:underline">
                Clear filters
              </button>
            )}
          </div>

          {/* TanStack Data Grid */}
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[12.5px]">
              <thead>
                {table.getHeaderGroups().map((hg) => (
                  <tr
                    key={hg.id}
                    className="border-b border-border bg-surface-muted text-[11px] font-semibold uppercase tracking-wider text-muted-foreground"
                  >
                    {hg.headers.map((header) => (
                      <th key={header.id} className="px-3 py-2.5">
                        {header.isPlaceholder ? null : header.column.getCanSort() ? (
                          <button
                            type="button"
                            onClick={header.column.getToggleSortingHandler()}
                            className="inline-flex items-center gap-1 hover:text-foreground"
                          >
                            {flexRender(header.column.columnDef.header, header.getContext())}
                            <ArrowUpDown className="h-3 w-3 opacity-60" />
                          </button>
                        ) : (
                          flexRender(header.column.columnDef.header, header.getContext())
                        )}
                      </th>
                    ))}
                  </tr>
                ))}
              </thead>
              <tbody className="divide-y divide-border">
                {table.getRowModel().rows.map((row) => (
                  <tr
                    key={row.id}
                    onClick={() => onOpenFinding(row.original)}
                    className="cursor-pointer transition-colors hover:bg-surface-muted/60"
                  >
                    {row.getVisibleCells().map((cell) => (
                      <td key={cell.id} className="px-3 py-2.5 align-top">
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    ))}
                  </tr>
                ))}
                {table.getRowModel().rows.length === 0 && (
                  <tr>
                    <td colSpan={columns.length}>
                      <EmptyState
                        title={loading ? "Loading findings..." : "No matching findings"}
                        description="Adjust filters above or select another project scan."
                      />
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination Footer */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-3 text-[12px] text-muted-foreground">
            <span>
              Showing{" "}
              <strong className="font-mono text-foreground num">
                {table.getRowModel().rows.length}
              </strong>{" "}
              of{" "}
              <strong className="font-mono text-foreground num">{filtered.length}</strong>{" "}
              findings · Click any row to inspect taint flow & generate AI patch
            </span>
            <div className="flex items-center gap-2">
              <span className="font-mono num">
                Page {table.getState().pagination.pageIndex + 1} /{" "}
                {Math.max(1, table.getPageCount())}
              </span>
              <Button
                size="sm"
                variant="outline"
                onClick={() => table.previousPage()}
                disabled={!table.getCanPreviousPage()}
                className="h-7.5 w-7.5 rounded p-0"
              >
                <ChevronLeft className="h-4 w-4" />
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => table.nextPage()}
                disabled={!table.getCanNextPage()}
                className="h-7.5 w-7.5 rounded p-0"
              >
                <ChevronRight className="h-4 w-4" />
              </Button>
            </div>
          </div>
        </Panel>
      </div>
    </main>
  );
}
