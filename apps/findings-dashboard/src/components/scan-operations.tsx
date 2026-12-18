"use client";

import { useEffect, useRef, useState } from "react";
import { Activity, ArrowDownToLine, ArrowUpRight, CirclePlus, RefreshCw, Square, X } from "lucide-react";
import { ScanConsole } from "@/components/scan-console";
import {
  cancelBackendScan,
  getBackendScanStatus,
  getExportJsonUrl,
  getExportMarkdownUrl,
  getExportSarifUrl,
  type BackendProject,
  type BackendProjectScan,
  type BackendScanJob,
} from "@/lib/aegis-api";
import { useBackendStatus } from "@/lib/backend-status";
import { toScanEvents } from "@/lib/scan-events";

const BUTTON = "inline-flex min-h-8 items-center justify-center gap-1.5 rounded-md border border-border px-2.5 text-xs font-medium text-foreground hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent disabled:pointer-events-none disabled:opacity-50";
const PAGE_SIZE = 8;
const RUN_FILTERS = [
  { key: "all", label: "All" },
  { key: "active", label: "Active" },
  { key: "attention", label: "Needs attention" },
  { key: "completed", label: "Completed" },
] as const;
type RunFilter = (typeof RUN_FILTERS)[number]["key"];
const STATUS_LABEL = {
  queued: "Queued",
  running: "Running",
  completed: "Completed",
  partial: "Partial scan",
  failed: "Failed",
  cancelled: "Cancelled",
};
const STAGE_LABEL: Record<string, string> = {
  upload: "Receiving source", queued: "Waiting", request: "Preparing",
  detect: "Static analysis", evidence: "Collecting evidence", triage: "Triage",
  report: "Writing report", complete: "Report saved", error: "Stopped",
};

function isActive(status: string) {
  return status === "queued" || status === "running";
}

function needsAttention(scan: BackendProjectScan) {
  return scan.status === "failed" || scan.status === "partial" || (scan.warning_count ?? 0) > 0;
}

function statusLabel(status: BackendScanJob["status"], cancelRequested?: boolean, warnings = 0) {
  if (cancelRequested && isActive(status)) return "Cancelling";
  if (status === "completed" && warnings) return "Completed with warnings";
  return STATUS_LABEL[status];
}

function dateLabel(value: string | null) {
  const date = value ? new Date(value.replace(" ", "T")) : null;
  return date && Number.isFinite(date.valueOf())
    ? date.toLocaleString("en-GB", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" })
    : "—";
}

function ScanRunMonitor({
  project, scan, onClose, onOpen, onChanged,
}: {
  project: BackendProject;
  scan: BackendProjectScan;
  onClose: () => void;
  onOpen: () => void;
  onChanged: () => void | Promise<void>;
}) {
  const [job, setJob] = useState<BackendScanJob | null>(null);
  const [pollError, setPollError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [cancelInfo, setCancelInfo] = useState<BackendScanJob | null>(null);
  const panel = useRef<HTMLElement>(null);
  const status = job && !isActive(job.status) ? job.status
    : cancelInfo && !isActive(cancelInfo.status) ? cancelInfo.status : job?.status ?? scan.status;
  const pendingCancel = isActive(status) && Boolean(cancelInfo?.cancel_requested || job?.cancel_requested || scan.cancel_requested);
  const health = job?.result?.health;
  const warningMessages = Array.from(new Set([
    ...(health?.status === "partial" ? ["Partial scan: results are incomplete."] : []),
    ...(job?.result?.summary.errors ?? []),
    ...(job?.result?.ai.error ? [job.result.ai.error] : []),
    ...(health?.reasons ?? []),
  ]));

  useEffect(() => {
    panel.current?.scrollIntoView({ block: "nearest" });
  }, []);

  useEffect(() => {
    let disposed = false;
    let timer: number | undefined;
    async function poll() {
      let again = true;
      try {
        const next = await getBackendScanStatus(scan.scan_id);
        if (disposed) return;
        setJob(next);
        setPollError(null);
        again = isActive(next.status);
        if (!again && isActive(scan.status)) void onChanged();
      } catch {
        if (disposed) return;
        setPollError("Lost connection to the server. Retrying…");
      } finally {
        if (!disposed && again) timer = window.setTimeout(poll, 2500);
      }
    }
    void poll();
    return () => {
      disposed = true;
      window.clearTimeout(timer);
    };
  }, [scan.scan_id, scan.status, onChanged]);

  async function cancel() {
    setCancelling(true);
    setActionError(null);
    try {
      const next = await cancelBackendScan(scan.scan_id);
      setCancelInfo(next);
      void onChanged();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Could not send the cancel request.");
    } finally {
      setCancelling(false);
    }
  }

  return (
    <section ref={panel} aria-label="Scan monitor" className="space-y-3 border-t border-border bg-surface-muted p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="break-words text-sm font-semibold text-foreground">Monitoring {project.name}</h3>
          <p className="mt-1 break-all font-mono text-xs text-muted-foreground">{scan.scan_id}</p>
          <p className="mt-1 text-xs text-muted-foreground">
            Updated {dateLabel(typeof job?.progress.at(-1)?.timestamp === "string"
              ? String(job.progress.at(-1)?.timestamp) : scan.last_event_at ?? null)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span role="status" className="text-xs font-medium text-muted-foreground">{statusLabel(status, pendingCancel, warningMessages.length || scan.warning_count)}</span>
          {isActive(status) && (
            <button type="button" className={BUTTON} disabled={cancelling || pendingCancel} onClick={() => void cancel()}>
              <Square className="h-3.5 w-3.5" /> {pendingCancel ? "Cancel requested" : "Cancel scan"}
            </button>
          )}
          {status === "completed" && (
            <>
              <button type="button" className={BUTTON} onClick={onOpen}>View results <ArrowUpRight className="h-3.5 w-3.5" /></button>
              <a className={BUTTON} href={getExportSarifUrl(scan.scan_id)}><ArrowDownToLine className="h-3.5 w-3.5" /> SARIF</a>
              <a className={BUTTON} href={getExportMarkdownUrl(scan.scan_id)}><ArrowDownToLine className="h-3.5 w-3.5" /> Markdown</a>
              <a className={BUTTON} href={getExportJsonUrl(scan.scan_id)}><ArrowDownToLine className="h-3.5 w-3.5" /> JSON</a>
            </>
          )}
          <button type="button" className={BUTTON} onClick={onClose} aria-label="Close monitor"><X className="h-4 w-4" /></button>
        </div>
      </div>
      {(actionError || pollError || job?.error || scan.error) && (
        <p role="alert" className="break-words rounded border border-border px-3 py-2 text-sm text-foreground">
          {actionError ?? pollError ?? job?.error ?? scan.error}
        </p>
      )}
      {warningMessages.length > 0 && (
        <ul className="space-y-1 rounded border border-border px-3 py-2 text-xs text-foreground">
          {warningMessages.map((message, index) => <li key={index} className="break-words">{message}</li>)}
        </ul>
      )}
      <ScanConsole events={toScanEvents(job?.progress ?? [])} status={status} running={isActive(status)}
        withUpload={Boolean(job?.progress.some((event) => event.stage === "upload"))} uploadPercent={null} />
    </section>
  );
}

export function ScanOperations({
  projects, loading, error, onRefresh, onNewScan, onOpenScan, onRescanProject, onDeleteScan, onDeleteProject,
}: {
  projects: BackendProject[];
  loading: boolean;
  error: string | null;
  onRefresh: () => void | Promise<void>;
  onNewScan: () => void;
  onOpenScan?: (scanId: string, projectId: string) => void;
  onRescanProject?: (project: BackendProject, scan: BackendProjectScan) => void;
  onDeleteScan?: (scanId: string) => void;
  onDeleteProject?: (projectId: string, projectName: string) => void;
}) {
  const backend = useBackendStatus();
  const [filter, setFilter] = useState<RunFilter>("all");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);
  const [watched, setWatched] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const runs = projects.flatMap((project) => project.scans.map((scan) => ({ scan, project })))
    .sort((a, b) => (b.scan.started_at ?? "").localeCompare(a.scan.started_at ?? ""));
  const activeCount = runs.filter(({ scan }) => isActive(scan.status)).length;
  const attentionCount = runs.filter(({ scan }) => needsAttention(scan)).length;
  const query = search.trim().toLocaleLowerCase();
  const matching = runs.filter(({ project, scan }) => (
    (!query || `${project.name} ${scan.scan_id}`.toLocaleLowerCase().includes(query))
    && (filter === "all" || (filter === "active" && isActive(scan.status))
      || (filter === "attention" && needsAttention(scan)) || (filter === "completed" && scan.status === "completed"))
  ));
  const pageCount = Math.max(1, Math.ceil(matching.length / PAGE_SIZE));
  const currentPage = Math.min(page, pageCount - 1);
  const selection = runs.find(({ scan }) => scan.scan_id === watched);

  async function refresh() {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  }

  return (
    <section aria-label="Scan operations" className="overflow-hidden rounded-2xl border border-border bg-surface shadow-[0_1px_2px_rgba(16,24,40,0.06),0_8px_24px_-12px_rgba(16,24,40,0.12)]">
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-4 py-4">
        <div>
          <div className="flex items-center gap-2 text-foreground">
            <Activity className="h-4 w-4 text-accent" />
            <h2 className="font-semibold">Scan operations</h2>
          </div>
          <p className="mt-1 text-xs text-muted-foreground">
            {backend.state === "online" ? "Server connected" : backend.state === "offline" ? "Server offline" : "Checking server"}
            {backend.state === "online" && (backend.ai?.configured ? " · AI configured" : " · Static scanning only")}
            {activeCount > 0 && ` · ${activeCount} active`}
            {attentionCount > 0 && ` · ${attentionCount} need attention`}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className={BUTTON} disabled={refreshing} onClick={() => void refresh()}><RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} /> {refreshing ? "Refreshing" : "Refresh"}</button>
          <button type="button" className={`${BUTTON} border-accent bg-accent/10 text-accent`} onClick={onNewScan}><CirclePlus className="h-4 w-4" /> New scan</button>
        </div>
      </header>
      {error && <p role="alert" className="border-b border-border px-4 py-2 text-xs text-[var(--sev-critical)]">Could not load scan history. {error}</p>}
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
        <div role="group" aria-label="Filter scans by status" className="flex flex-wrap gap-1">
          {RUN_FILTERS.map(({ key, label }) => (
            <button type="button" key={key} aria-pressed={filter === key} className={`${BUTTON} ${filter === key ? "bg-surface-2 text-accent" : "border-transparent"}`}
              onClick={() => { setFilter(key); setPage(0); }}>{label}</button>
          ))}
        </div>
        <input type="search" aria-label="Search scans" placeholder="Project name or scan ID" value={search}
          onChange={(event) => { setSearch(event.target.value); setPage(0); }}
          className="h-8 min-w-56 rounded-md border border-border bg-background px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent" />
      </div>
      {matching.length > 0 ? (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[800px] text-left text-xs">
            <thead className="border-y border-border bg-surface-muted text-muted-foreground">
              <tr><th className="px-4 py-2">Project</th><th className="px-3 py-2">Started</th><th className="px-3 py-2">Status</th><th className="px-3 py-2">Findings</th><th className="px-4 py-2 text-right">Actions</th></tr>
            </thead>
            <tbody className="divide-y divide-border">
              {matching.slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE).map(({ project, scan }) => (
                <tr key={scan.scan_id} className={watched === scan.scan_id ? "bg-surface-2" : undefined}>
                  <td className="max-w-64 px-4 py-3"><p className="truncate font-medium text-foreground" title={project.name}>{project.name}</p><p className="truncate font-mono text-[11px] text-muted-foreground" title={scan.scan_id}>{scan.scan_id}</p></td>
                  <td className="whitespace-nowrap px-3 py-3 text-muted-foreground">{dateLabel(scan.started_at)}</td>
                  <td className="px-3 py-3">
                    <span className={needsAttention(scan) ? "font-medium text-[var(--sev-high)]" : "font-medium text-foreground"}>{statusLabel(scan.status, scan.cancel_requested, scan.warning_count)}</span>
                    <p className="max-w-64 truncate text-[11px] text-muted-foreground" title={scan.error ?? undefined}>
                      {scan.error ?? (isActive(scan.status) && scan.phase ? STAGE_LABEL[scan.phase] ?? scan.phase : "")}
                    </p>
                  </td>
                  <td className="px-3 py-3 font-mono text-foreground">{scan.total_findings ?? "—"}</td>
                  <td className="px-4 py-3">
                    <div className="flex justify-end gap-1.5 whitespace-nowrap">
                      {scan.status === "completed" && onOpenScan && <button type="button" className={BUTTON} onClick={() => onOpenScan(scan.scan_id, project.id)}>View results</button>}
                      <button type="button" className={BUTTON} aria-pressed={watched === scan.scan_id} onClick={() => setWatched(watched === scan.scan_id ? null : scan.scan_id)}>{isActive(scan.status) ? "Watch" : "Log"}</button>
                      {!isActive(scan.status) && (onRescanProject || onDeleteScan || onDeleteProject) && (
                        <details className="relative">
                          <summary className={`${BUTTON} cursor-pointer list-none`} aria-label="More actions">···</summary>
                          <div className="mt-1 grid min-w-32 gap-1 rounded border border-border bg-surface p-1">
                            {onRescanProject && <button type="button" className={BUTTON} onClick={() => onRescanProject(project, scan)}>Rescan</button>}
                            {onDeleteScan && <button type="button" className={BUTTON} onClick={() => onDeleteScan(scan.scan_id)}>Delete scan</button>}
                            {onDeleteProject && <button type="button" className={BUTTON} onClick={() => onDeleteProject(project.id, project.name)}>Delete project</button>}
                          </div>
                        </details>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="px-4 pb-4 pt-1 text-sm text-muted-foreground">
          {loading ? "Loading scan history…" : error ? "Refresh to try again." : runs.length ? "No scans match the current filter." : "No scans yet. Choose New scan to start."}
        </p>
      )}
      {pageCount > 1 && (
        <nav aria-label="Scan history pages" className="flex items-center justify-end gap-2 border-t border-border px-4 py-2 text-xs text-muted-foreground">
          <button type="button" className={BUTTON} disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous</button>
          <span>{currentPage + 1} / {pageCount}</span>
          <button type="button" className={BUTTON} disabled={currentPage + 1 >= pageCount} onClick={() => setPage(currentPage + 1)}>Next</button>
        </nav>
      )}
      {selection && (
        <ScanRunMonitor key={selection.scan.scan_id} {...selection} onClose={() => setWatched(null)}
          onOpen={() => onOpenScan?.(selection.scan.scan_id, selection.project.id)} onChanged={onRefresh} />
      )}
    </section>
  );
}
