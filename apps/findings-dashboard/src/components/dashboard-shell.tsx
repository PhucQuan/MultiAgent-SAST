'use client';

import {
  Suspense,
  startTransition,
  useDeferredValue,
  useEffect,
  useEffectEvent,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import { X } from "lucide-react";
import { toast } from "sonner";

import { ReviewWorkspace } from "@/components/review-workspace";
import { ScanExplorer } from "@/components/scan-explorer";
import { reportSarif, saveJsonDownload } from "@/lib/report-download";
import { listBackendScans } from "@/lib/aegis-api";
import { FindingDetail } from "@/components/finding-detail";
import { FindingQueue, type QueueFilters } from "@/components/finding-queue";
import { ReportSidebar, type ReportEntry } from "@/components/report-sidebar";
import { AppRail } from "@/components/app-rail";
import { type ScannedTarget } from "@/components/scan-inventory";
import { MetaTag } from "@/components/status-badge";
import { TopBar } from "@/components/top-bar";
import { DashboardOverviewPage } from "@/components/pages/dashboard-overview-page";
import { VulnerabilityDeepDivePage } from "@/components/pages/vulnerability-deepdive-page";
import { CodeBrowserPage } from "@/components/pages/code-browser-page";
import { AiTriagePage } from "@/components/pages/ai-triage-page";
import { ReportsPage } from "@/components/pages/reports-page";
import { IntegrationsPage } from "@/components/pages/integrations-page";
import { SettingsPage } from "@/components/pages/settings-page";
import { Checkbox } from "@/components/ui/checkbox";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { Toaster } from "@/components/ui/sonner";
import {
  describeReportSource,
  formatDateTime,
  formatLabel,
  severityRank,
  shortenPath,
  triageRank,
} from "@/lib/dashboard-ui";
import {
  normalizeBackendScanResult,
  normalizeReport,
  summarizeReport,
} from "@/lib/report-adapter";
import {
  getBackendScanResults,
  getBackendScanStatus,
  syncReviewerDisposition,
  startBackendScan,
  type BackendScanJob,
} from "@/lib/aegis-api";
import {
  clearReviewEntry,
  readReviewStore,
  serializeReviewStore,
  updateReviewStore,
  writeReviewStore,
} from "@/lib/review-store";
import type {
  NormalizedFinding,
  NormalizedReport,
  ReportSummaryCard,
  ReviewerDisposition,
  ReviewerFeedbackStore,
  Severity,
  TriageStatus,
} from "@/lib/report-types";

type ReportsIndexResponse = {
  reports?: ReportSummaryCard[];
  meta?: {
    totalReports: number;
    activeReports: number;
    archiveReports: number;
    includeArchive: boolean;
    recentLimit: number;
  };
  error?: string;
};

type ReportDetailResponse = {
  report?: NormalizedReport;
  error?: string;
};

type ScanApiResponse = {
  scan?: {
    selectedReportPath?: string | null;
    summary?: {
      files_scanned?: number;
      total_vulnerabilities?: number;
      duration_seconds?: number;
      errors?: string[];
    };
    ai?: {
      requested?: boolean;
      enabled?: boolean;
      error?: string | null;
    };
  };
  error?: string;
};

type ScanJobStatus = "queued" | "running" | "completed" | "partial" | "failed";

type ScanJobProgress = {
  stage: string | null;
  message: string | null;
  totalFiles: number | null;
  filesScanned: number | null;
  filesProcessed: number | null;
  findings: number | null;
  errors: number | null;
  currentFile: string | null;
  indexedFunctions: number | null;
  durationSeconds: number | null;
};

type ScanJobResponse = {
  job?: {
    id: string;
    status: ScanJobStatus;
    targetPath: string;
    enableAi: boolean;
    maxDepth: number;
    progressEvery: number;
    startedAt: string;
    updatedAt: string;
    finishedAt: string | null;
    progress: ScanJobProgress;
    logs: string[];
    result: ScanApiResponse["scan"] | null;
    error: string | null;
  };
  error?: string;
};

const emptyFilters: QueueFilters = {
  search: "",
  status: "all",
  severity: "all",
  language: "all",
  family: "all",
  includeMuted: false,
  page: 1,
  sort: "default",
};

const defaultReportsMeta = {
  totalReports: 0,
  activeReports: 0,
  archiveReports: 0,
  includeArchive: false,
  recentLimit: 12,
};

const emptyScanJobProgress: ScanJobProgress = {
  stage: null,
  message: null,
  totalFiles: null,
  filesScanned: null,
  filesProcessed: null,
  findings: null,
  errors: null,
  currentFile: null,
  indexedFunctions: null,
  durationSeconds: null,
};

function normalizePath(path: string): string {
  return path.replace(/\\/g, "/").replace(/\/+/g, "/").toLowerCase();
}

function matchesSelectedPath(filePath: string, selectedPath: string): boolean {
  const normalizedFilePath = normalizePath(filePath).replace(/\/+$/, "");
  const normalizedSelectedPath = normalizePath(selectedPath).replace(/\/+$/, "");

  if (!normalizedFilePath || !normalizedSelectedPath) {
    return false;
  }

  if (
    normalizedFilePath === normalizedSelectedPath ||
    normalizedFilePath.startsWith(`${normalizedSelectedPath}/`)
  ) {
    return true;
  }

  return false;
}

function backendJobToUiJob(job: BackendScanJob): NonNullable<ScanJobResponse["job"]> {
  const latest = job.progress.at(-1) ?? {};
  const numberValue = (key: string): number | null =>
    typeof latest[key] === "number" ? latest[key] as number : null;
  const stringValue = (key: string): string | null =>
    typeof latest[key] === "string" ? latest[key] as string : null;

  const summary = job.result?.summary;
  return {
    id: job.scan_id,
    status: (job.status as ScanJobStatus) || "queued",
    targetPath: String(job.target_path ?? job.result?.summary.target ?? ""),
    enableAi: job.result?.ai.enabled ?? false,
    maxDepth: 5,
    progressEvery: 1,
    startedAt: job.started_at,
    updatedAt: job.finished_at ?? job.started_at,
    finishedAt: job.finished_at ?? null,
    progress: {
      ...emptyScanJobProgress,
      stage: ["completed", "partial", "failed"].includes(job.status) ? job.status : stringValue("stage") ?? job.status,
      message: stringValue("message"),
      totalFiles: numberValue("total_files"),
      filesScanned: numberValue("files_scanned") ?? summary?.files_scanned ?? null,
      filesProcessed: numberValue("files_processed") ?? summary?.files_scanned ?? null,
      findings:
        numberValue("findings") ?? summary?.total_vulnerabilities ?? null,
      errors:
        numberValue("errors") ??
        (summary?.errors ? summary.errors.length : null),
      currentFile: stringValue("current_file"),
      indexedFunctions: numberValue("indexed_functions"),
      durationSeconds:
        numberValue("duration_seconds") ?? summary?.duration_seconds ?? null,
    },
    logs: job.progress
      .map((event) => stringValueForEvent(event))
      .filter((message): message is string => Boolean(message)),
    result: null,
    error: job.error ?? null,
  };
}

function stringValueForEvent(event: Record<string, unknown>): string | null {
  if (typeof event.message === "string" && event.message.trim()) {
    return event.message;
  }
  if (typeof event.event === "string") {
    return event.event;
  }
  return null;
}

function sortByTimestamp<
  T extends { timestamp: string | null; totalFindings: number; id?: string; sourcePath?: string },
>(values: T[]): T[] {
  return [...values].sort((left, right) => {
    const leftTime = left.timestamp ? Date.parse(left.timestamp) : 0;
    const rightTime = right.timestamp ? Date.parse(right.timestamp) : 0;

    if (leftTime !== rightTime) {
      return rightTime - leftTime;
    }

    if (left.totalFindings !== right.totalFindings) {
      return right.totalFindings - left.totalFindings;
    }

    return (left.id ?? left.sourcePath ?? "").localeCompare(
      right.id ?? right.sourcePath ?? "",
    );
  });
}

function isKnownSeverity(
  value: Severity,
): value is Exclude<Severity, "unknown"> {
  return value !== "unknown";
}

function isKnownStatus(
  value: TriageStatus,
): value is Exclude<TriageStatus, "unknown"> {
  return value !== "unknown";
}

function createImportId(fileName: string): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return `imported/${crypto.randomUUID()}-${fileName}`;
  }

  return `imported/${Date.now()}-${Math.random().toString(16).slice(2)}-${fileName}`;
}

function sortFindings(
  findings: NormalizedFinding[],
  feedbackStore: ReviewerFeedbackStore,
): NormalizedFinding[] {
  return [...findings].sort((left, right) => {
    const leftMuted = feedbackStore[left.key]?.muted === true ? 1 : 0;
    const rightMuted = feedbackStore[right.key]?.muted === true ? 1 : 0;

    if (leftMuted !== rightMuted) {
      return leftMuted - rightMuted;
    }

    const statusDelta = triageRank(left.status) - triageRank(right.status);
    if (statusDelta !== 0) {
      return statusDelta;
    }

    const severityDelta =
      severityRank(left.severity) - severityRank(right.severity);
    if (severityDelta !== 0) {
      return severityDelta;
    }

    const confidenceDelta = (right.confidence ?? -1) - (left.confidence ?? -1);
    if (confidenceDelta !== 0) {
      return confidenceDelta;
    }

    return (left.line ?? 0) - (right.line ?? 0);
  });
}

function useHydrated() {
  return useSyncExternalStore(
    () => () => undefined,
    () => true,
    () => false,
  );
}

function readDashboardLocationState(searchParams: {
  get(name: string): string | null;
}, routeScanId?: string | null) {
  const requestedReportId =
    searchParams.get("report")?.trim() ||
    (routeScanId ? `api:${routeScanId}` : null);
  const showArchiveReports =
    searchParams.get("archive") === "1" || requestedReportId !== null;
  const page = Number.parseInt(searchParams.get("page") ?? "1", 10);
  const requestedSort = searchParams.get("sort");

  return {
    requestedReportId,
    showArchiveReports,
    selectedPath: searchParams.get("file")?.trim() || null,
    filters: {
      ...emptyFilters,
      search: searchParams.get("search")?.trim() || "",
      status: searchParams.get("status")?.trim() || "all",
      severity: searchParams.get("severity")?.trim() || "all",
      family: searchParams.get("family")?.trim() || "all",
      page: Number.isFinite(page) && page > 0 ? page : 1,
      sort:
        requestedSort === "path" || requestedSort === "confidence"
          ? requestedSort
          : "default",
    } satisfies QueueFilters,
  };
}

function buildDashboardReportHref(
  pathname: string,
  reportPath: string,
  includeArchive: boolean,
) {
  const params = new URLSearchParams();
  params.set("report", reportPath);

  if (includeArchive) {
    params.set("archive", "1");
  }

  return `${pathname}?${params.toString()}`;
}

function SummaryStatCard({
  label,
  value,
  accent = "default",
}: {
  label: string;
  value: string | number;
  accent?: "default" | "primary" | "warning";
}) {
  return (
    <div className="rounded-xl border border-border bg-background px-3 py-3">
      <div className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-muted-foreground">
        {label}
      </div>
      <div
        className={[
          "mt-1 num text-[20px] font-semibold tracking-tight",
          accent === "primary"
            ? "text-primary"
            : accent === "warning"
              ? "text-sev-high"
              : "text-foreground",
        ].join(" ")}
      >
        {value}
      </div>
    </div>
  );
}

function SelectedReportPanel({
  report,
  totalFindings,
  selectedFindings,
  reviewedLocally,
}: {
  report: ReportEntry | null;
  totalFindings: number;
  selectedFindings: number;
  reviewedLocally: number;
}) {
  if (!report) {
    return (
      <div className="rounded-2xl border border-dashed border-border bg-surface px-4 py-5">
        <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
          Current workspace
        </div>
        <h2 className="mt-1 text-[18px] font-semibold tracking-tight text-foreground">
          No report selected
        </h2>
        <p className="mt-2 max-w-2xl text-[12.5px] leading-6 text-muted-foreground">
          Import a JSON report or run a local scan to populate the review queue.
        </p>
      </div>
    );
  }

  const sourceDescriptor = describeReportSource(report.sourcePath);
  const actionable = report.triageSummary.confirmed + report.triageSummary.likely;

  return (
    <div className="rounded-2xl border border-border bg-surface px-4 py-4">
      <div className="flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-between">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <MetaTag className="border-primary/25 bg-primary/8 text-primary">
              {sourceDescriptor.label}
            </MetaTag>
            <MetaTag>{formatLabel(report.reportKind)}</MetaTag>
            <MetaTag>{formatLabel(report.scanProfile)}</MetaTag>
          </div>
          <h2 className="mt-3 text-[18px] font-semibold tracking-tight text-foreground">
            {report.shortName}
          </h2>
          <p className="mt-1 text-[12.5px] leading-6 text-muted-foreground">
            {sourceDescriptor.detail}
          </p>
          <div className="mt-3 space-y-1 text-[12px] text-muted-foreground">
            <div className="font-mono">{shortenPath(report.target, 6)}</div>
            <div>
              Last updated {formatDateTime(report.timestamp)}
              {report.frameworkHints.length
                ? ` | ${report.frameworkHints.map((item) => formatLabel(item)).join(", ")}`
                : ""}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 xl:min-w-[420px]">
          <SummaryStatCard label="Total findings" value={totalFindings} />
          <SummaryStatCard label="Visible now" value={selectedFindings} accent="primary" />
          <SummaryStatCard label="Actionable" value={actionable} accent="warning" />
          <SummaryStatCard label="Local memory" value={reviewedLocally} />
        </div>
      </div>
    </div>
  );
}

function DashboardShellContent({ hydrated }: { hydrated: boolean }) {
  const pathname = usePathname();
  const router = useRouter();
  const routeParams = useParams<{ scanId?: string }>();
  const routeScanId = typeof routeParams.scanId === "string" ? routeParams.scanId : null;
  const searchParams = useSearchParams();
  const {
    requestedReportId,
    showArchiveReports: initialArchivePreference,
    selectedPath: initialSelectedPath,
    filters: initialFilters,
  } = readDashboardLocationState(searchParams, routeScanId);
  const initialSearch = initialFilters.search;
  const initialStatus = initialFilters.status;
  const initialSeverity = initialFilters.severity;
  const initialFamily = initialFilters.family;
  const [scanHistory, setScanHistory] = useState<BackendScanJob[]>([]);
  const [loadingSavedScan, setLoadingSavedScan] = useState(false);
  const [historyError, setHistoryError] = useState<string|null>(null);
  const [manifests, setManifests] = useState<Record<string,string[]>>({});
  const scanSelectionVersion = useRef(0);
  useEffect(() => { let cancelled = false; listBackendScans().then(jobs => {if(!cancelled) setScanHistory(jobs);}).catch(error=>{if(!cancelled)setHistoryError(String(error));}); return ()=>{cancelled=true;}; }, []);
  async function selectSavedScan(job: BackendScanJob) {
    const version = ++scanSelectionVersion.current;
    setLoadingSavedScan((job.status === "completed" || job.status === "partial"));
    setSelectedFindingKey(null); setSelectedPath(null); setFilters(emptyFilters);
    setSelectedReportId(`api:${job.scan_id}`); setLoadedWorkspaceReport(null); setReportError(null);
    if((job.status !== "completed" && job.status !== "partial")) {
      setReportError(job.error || `Scan ${job.status}`);
      if(job.status === "queued" || job.status === "running") {
        setScanJobId(job.scan_id); setScanJobStatus(job.status);
        setScanTargetPath(job.target_path || ""); setScanSheetOpen(true);
      }
      return;
    }
    try {
      const result = await getBackendScanResults(job.scan_id);
      if(version !== scanSelectionVersion.current) return;
      const report = normalizeBackendScanResult(result);
      setImportedReports(current=>[report,...current.filter(r=>r.id!==report.id)]);
      if(result.scanned_files) setManifests(current=>({...current,[report.id]:result.scanned_files!}));
      setSelectedReportId(report.id);
    } catch(error) {if(version===scanSelectionVersion.current)setReportError(String(error));}
    finally {if(version===scanSelectionVersion.current)setLoadingSavedScan(false);}
  }
  const [workspaceReports, setWorkspaceReports] = useState<ReportSummaryCard[]>([]);
  const [importedReports, setImportedReports] = useState<NormalizedReport[]>([]);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(
    requestedReportId,
  );
  const [loadedWorkspaceReport, setLoadedWorkspaceReport] =
    useState<NormalizedReport | null>(null);
  const [selectedFindingKey, setSelectedFindingKey] = useState<string | null>(null);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [loadingWorkspaceReports, setLoadingWorkspaceReports] = useState(true);
  const [listError, setListError] = useState<string | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);
  const [reportsMeta, setReportsMeta] = useState(defaultReportsMeta);
  const [reviewStore, setReviewStore] = useState<ReviewerFeedbackStore>(() =>
    hydrated ? readReviewStore() : {},
  );
  const [filters, setFilters] = useState<QueueFilters>(emptyFilters);
  const [showArchiveReports, setShowArchiveReports] = useState(
    initialArchivePreference,
  );
  const [explorerOpen, setExplorerOpen] = useState(false);
  const [detailOpen, setDetailOpen] = useState(false);
  const [activeAppTab, setActiveAppTab] = useState<string>("scans");
  const [selectedQuickFamily, setSelectedQuickFamily] = useState<string | null>(null);
  const [scanSheetOpen, setScanSheetOpen] = useState(false);
  const [scanTargetPath, setScanTargetPath] = useState("");
  const [scanEngine, setScanEngine] = useState<"semgrep"|"deterministic">("semgrep");
  const [scanProfile, setScanProfile] = useState<"auto"|"semgrep-python-core4"|"semgrep-oss-full">("auto");
  const [scanEnableAi, setScanEnableAi] = useState(false);
  const [scanMaxDepth, setScanMaxDepth] = useState("5");
  const [scanJobId, setScanJobId] = useState<string | null>(null);
  const [scanJobStatus, setScanJobStatus] = useState<ScanJobStatus | null>(null);
  const [scanJobProgress, setScanJobProgress] =
    useState<ScanJobProgress>(emptyScanJobProgress);
  const [scanJobLogs, setScanJobLogs] = useState<string[]>([]);
  const [scanJobResult, setScanJobResult] =
    useState<ScanApiResponse["scan"] | null>(null);
  const [scanJobError, setScanJobError] = useState<string | null>(null);
  useEffect(() => {
    if (!routeScanId || importedReports.some((report) => report.id === `api:${routeScanId}`)) {
      return;
    }

    let cancelled = false;
    void getBackendScanResults(routeScanId)
      .then((result) => {
        if (cancelled) {
          return;
        }
        const report = normalizeBackendScanResult(result);
        setImportedReports((current) => [
          report,
          ...current.filter((item) => item.id !== report.id),
        ]);
        if (result.scanned_files) {
          setManifests((current) => ({ ...current, [report.id]: result.scanned_files ?? [] }));
        }
        setReportError(null);
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setReportError(error instanceof Error ? error.message : "Unable to load scan results.");
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingSavedScan(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [importedReports, routeScanId]);
  // Keep the server snapshot and the client's first render identical. Persisted
  // inventory is loaded after hydration so it cannot change button/div shape
  // during React's hydration pass.
  const [scannedTargets, setScannedTargets] = useState<ScannedTarget[]>([]);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const handledScanJobRef = useRef<string | null>(null);
  const appliedLocationStateRef = useRef<string | null>(null);
  const missingLinkedReportRef = useRef<string | null>(null);
  const deferredSearch = useDeferredValue(filters.search);
  const scanRunning = scanJobStatus === "queued" || scanJobStatus === "running";

  useEffect(() => {
    if (!hydrated) {
      return;
    }

    writeReviewStore(reviewStore);
  }, [hydrated, reviewStore]);

  useEffect(() => {
    const nextLocationKey = `${requestedReportId ?? ""}|${
      initialArchivePreference ? "1" : "0"
    }`;

    if (appliedLocationStateRef.current === nextLocationKey) {
      return;
    }

    appliedLocationStateRef.current = nextLocationKey;
    setShowArchiveReports(initialArchivePreference);
    setLoadedWorkspaceReport(null);
    setReportError(null);

    startTransition(() => {
      setSelectedReportId(requestedReportId);
      setSelectedFindingKey(null);
      setSelectedPath(initialSelectedPath);
      setFilters({
        ...emptyFilters,
        search: initialSearch,
        status: initialStatus,
        severity: initialSeverity,
        family: initialFamily,
        page: initialFilters.page,
        sort: initialFilters.sort,
      });
    });
  }, [
    initialArchivePreference,
    initialFamily,
    initialSearch,
    initialSeverity,
    initialStatus,
    initialSelectedPath,
    initialFilters.page,
    initialFilters.sort,
    requestedReportId,
  ]);

  async function refreshWorkspaceReports(
    showToast = false,
    includeArchive = showArchiveReports,
  ): Promise<ReportSummaryCard[]> {
    setLoadingWorkspaceReports(true);

    try {
      const response = await fetch(
        includeArchive ? "/api/reports?includeArchive=1" : "/api/reports",
        { cache: "no-store" },
      );
      const data = (await response.json()) as ReportsIndexResponse;

      if (!response.ok) {
        throw new Error(data.error ?? "Unable to load workspace reports.");
      }

      const nextReports = sortByTimestamp(data.reports ?? []);
      setWorkspaceReports(nextReports);
      setReportsMeta({
        ...defaultReportsMeta,
        ...data.meta,
        includeArchive,
      });
      setListError(null);

      if (showToast) {
        toast.success("Reports refreshed", {
          description: includeArchive
            ? `${nextReports.length} report${
                nextReports.length === 1 ? "" : "s"
              } loaded.`
            : `${nextReports.length} recent scan${
                nextReports.length === 1 ? "" : "s"
              } shown.`,
        });
      }

      return nextReports;
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : "Unable to load workspace reports.";

      setWorkspaceReports([]);
      setReportsMeta({
        ...defaultReportsMeta,
        includeArchive,
      });
      setListError(message);

      if (showToast) {
        toast.error("Refresh failed", { description: message });
      }

      return [];
    } finally {
      setLoadingWorkspaceReports(false);
    }
  }

  useEffect(() => {
    let cancelled = false;

    void (async () => {
      try {
        const response = await fetch(
          showArchiveReports ? "/api/reports?includeArchive=1" : "/api/reports",
          { cache: "no-store" },
        );
        const data = (await response.json()) as ReportsIndexResponse;

        if (!response.ok) {
          throw new Error(data.error ?? "Unable to load workspace reports.");
        }

        if (!cancelled) {
          setWorkspaceReports(sortByTimestamp(data.reports ?? []));
          setReportsMeta({
            ...defaultReportsMeta,
            ...data.meta,
            includeArchive: showArchiveReports,
          });
          setListError(null);
        }
      } catch (error) {
        if (!cancelled) {
          setWorkspaceReports([]);
          setReportsMeta({
            ...defaultReportsMeta,
            includeArchive: showArchiveReports,
          });
          setListError(
            error instanceof Error
              ? error.message
              : "Unable to load workspace reports.",
          );
        }
      } finally {
        if (!cancelled) {
          setLoadingWorkspaceReports(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [showArchiveReports]);

  const importedEntries: ReportEntry[] = sortByTimestamp(
    importedReports.map((report) => ({
      ...summarizeReport(report),
      origin: "imported" as const,
    })),
  );
  const workspaceEntries: ReportEntry[] = workspaceReports.map((report) => ({
    ...report,
    origin: "workspace" as const,
  }));
  const reportEntries = sortByTimestamp([...importedEntries, ...workspaceEntries]);

  useEffect(() => {
    if (!requestedReportId || loadingWorkspaceReports) {
      return;
    }

    if (reportEntries.some((report) => report.id === requestedReportId)) {
      missingLinkedReportRef.current = null;
      return;
    }

    if (missingLinkedReportRef.current === requestedReportId) {
      return;
    }

    missingLinkedReportRef.current = requestedReportId;
    toast.error("Linked report not found", {
      description:
        "The requested report is unavailable in this workspace. Showing the newest available report instead.",
    });
  }, [loadingWorkspaceReports, reportEntries, requestedReportId]);

  const effectiveSelectedReportId = selectedReportId ?? reportEntries[0]?.id ?? null;

  const selectedImportedReport =
    importedReports.find((report) => report.id === effectiveSelectedReportId) ?? null;
  const selectedWorkspaceReport =
    workspaceReports.find((report) => report.id === effectiveSelectedReportId) ?? null;
  const selectedReportSummary =
    reportEntries.find((report) => report.id === effectiveSelectedReportId) ?? null;
  const shareableWorkspaceReport =
    selectedReportSummary?.origin === "workspace" ? selectedReportSummary : null;

  function handleOpenScanSheet() {
    if (!scanTargetPath.trim() && selectedReportSummary?.target) {
      setScanTargetPath(selectedReportSummary.target);
    }

    setScanSheetOpen(true);
  }

  function applyScanJob(job: NonNullable<ScanJobResponse["job"]>) {
    setScanJobId(job.id);
    setScanJobStatus(job.status);
    setScanJobProgress(job.progress ?? emptyScanJobProgress);
    setScanJobLogs(job.logs ?? []);
    setScanJobResult(job.result ?? null);
    setScanJobError(job.error ?? null);
  }

  const finalizeCompletedScan = useEffectEvent(
    async (job: NonNullable<ScanJobResponse["job"]>) => {
      if (handledScanJobRef.current === job.id) {
        return;
      }

      handledScanJobRef.current = job.id;

      const result = await getBackendScanResults(job.id);
      const finalErrors = result.summary.errors ?? [];
      const finalProgress: ScanJobProgress = {
        ...scanJobProgress,
        stage: job.status,
        message: job.status === "partial" ? "Scan incomplete; findings retained." : "Scan completed.",
        totalFiles: result.summary.files_scanned,
        filesScanned: result.summary.files_scanned,
        filesProcessed: result.summary.files_scanned,
        findings: result.summary.total_vulnerabilities,
        errors: finalErrors.length,
        durationSeconds: result.summary.duration_seconds ?? scanJobProgress.durationSeconds,
      };
      setScanJobProgress(finalProgress);
      setScanJobResult({ ...job.result, summary: result.summary });
      const apiReport = normalizeBackendScanResult(result);
      setScanHistory(await listBackendScans());
      if(result.scanned_files) setManifests(current=>({...current,[apiReport.id]:result.scanned_files!}));
      setSelectedPath(null);
      const targetPath = result.summary.target;
      const targetName = targetPath.split(/[\\/]/).filter(Boolean).pop() || targetPath;
      setScannedTargets((current) => [
        {
          path: targetPath,
          reportId: apiReport.id,
          name: targetName,
          findings: result.summary.total_vulnerabilities,
          filesScanned: result.summary.files_scanned,
          errors: finalErrors.length,
          scannedAt: new Date().toISOString(),
        },
        ...current.filter((target) => target.path !== targetPath),
      ]);
      setImportedReports((current) =>
        sortByTimestamp([
          apiReport,
          ...current.filter((report) => report.id !== apiReport.id),
        ]),
      );
      const nextSelectedReportId = apiReport.id;

      if (nextSelectedReportId) {
        startTransition(() => {
          setSelectedReportId(nextSelectedReportId);
          setSelectedFindingKey(null);
          setFilters(emptyFilters);
        });
        setLoadedWorkspaceReport(null);
        setReportError(null);
      }
      await refreshWorkspaceReports(false);

      const filesScanned = result.summary.files_scanned;
      const findings = result.summary.total_vulnerabilities;
      const aiRequested = result.ai.requested === true;
      const aiEnabled = result.ai.enabled === true;
      const aiDetail = aiRequested
        ? aiEnabled
          ? "AI triage overlay applied."
          : result.ai.error
            ? `AI unavailable: ${result.ai.error}`
            : "AI triage unavailable for this run."
        : "Deterministic triage only.";

      if (job.status === "partial" || finalErrors.length) {
        toast.warning("Scan incomplete", {description: finalErrors.join(" ") || "Analysis only partially completed."});
        return;
      }

      if (filesScanned === 0) {
        toast("Scan finished with no supported files", {
          description: `Check the target path or local analyzer availability. ${aiDetail}`,
        });
        return;
      }

      toast.success("Local scan complete", {
        description: `${filesScanned} file${
          filesScanned === 1 ? "" : "s"
        } scanned, ${findings} finding${
          findings === 1 ? "" : "s"
        }. ${aiDetail}`,
      });
    },
  );

  const finalizeFailedScan = useEffectEvent(
    (job: NonNullable<ScanJobResponse["job"]>) => {
      if (handledScanJobRef.current === job.id) {
        return;
      }

      handledScanJobRef.current = job.id;
      toast.error("Scan failed", {
        description: job.error ?? "Unable to run the local scan.",
      });
    },
  );

  useEffect(() => {
    if (!scanJobId || !scanRunning) {
      return;
    }

    let cancelled = false;

    const pollJob = async () => {
      try {
        const backendJob = await getBackendScanStatus(scanJobId);
        const data = backendJobToUiJob(backendJob);

        if (cancelled) {
          return;
        }

        setScanHistory(current=>[backendJob,...current.filter(j=>j.scan_id!==backendJob.scan_id)]);
        applyScanJob(data);

        if (data.status === "completed" || data.status === "partial") {
          await finalizeCompletedScan(data);
        } else if (data.status === "failed") {
          finalizeFailedScan(data);
        }
      } catch (error) {
        if (cancelled) {
          return;
        }

        const message =
          error instanceof Error ? error.message : "Unable to load scan status.";
        setScanJobStatus("failed");
        setScanJobError(message);
        toast.error("Scan status failed", { description: message });
      }
    };

    void pollJob();
    const intervalId = window.setInterval(() => {
      void pollJob();
    }, 1500);

    return () => {
      cancelled = true;
      window.clearInterval(intervalId);
    };
  }, [scanJobId, scanRunning]);

  useEffect(() => {
    if (
      !effectiveSelectedReportId ||
      selectedImportedReport ||
      !selectedWorkspaceReport
    ) {
      return;
    }

    if (loadedWorkspaceReport?.id === effectiveSelectedReportId) {
      return;
    }

    let cancelled = false;

    void (async () => {
      try {
        const response = await fetch(
          `/api/reports?path=${encodeURIComponent(selectedWorkspaceReport.sourcePath)}`,
          { cache: "no-store" },
        );
        const data = (await response.json()) as ReportDetailResponse;

        if (!response.ok || !data.report) {
          throw new Error(data.error ?? "Unable to load selected report.");
        }

        if (!cancelled) {
          setLoadedWorkspaceReport(data.report);
          setReportError(null);
        }
      } catch (error) {
        if (!cancelled) {
          const message =
            error instanceof Error
              ? error.message
              : "Unable to load selected report.";

          setLoadedWorkspaceReport(null);
          setReportError(message);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [
    effectiveSelectedReportId,
    loadedWorkspaceReport?.id,
    selectedImportedReport,
    selectedWorkspaceReport,
  ]);

  const selectedReport =
    selectedImportedReport ??
    (loadedWorkspaceReport?.id === effectiveSelectedReportId
      ? loadedWorkspaceReport
      : null);
  const loadingSelectedReport = loadingSavedScan || Boolean(
    effectiveSelectedReportId &&
      !selectedImportedReport &&
      selectedWorkspaceReport &&
      loadedWorkspaceReport?.id !== effectiveSelectedReportId &&
      !reportError,
  );

  const allFindings = selectedReport?.findings ?? [];

  const statusOptions = Array.from(
    new Set(allFindings.map((finding) => finding.status).filter(isKnownStatus)),
  ).sort((left, right) => triageRank(left) - triageRank(right));
  const severityOptions = Array.from(
    new Set(allFindings.map((finding) => finding.severity).filter(isKnownSeverity)),
  ).sort((left, right) => severityRank(left) - severityRank(right));
  const languageOptions = Array.from(
    new Set(
      allFindings
        .map((finding) => finding.language)
        .filter((language) => language && language !== "unknown"),
    ),
  ).sort((left, right) => left.localeCompare(right));
  const familyOptions = Array.from(
    new Set(allFindings.map((finding) => finding.family)),
  ).sort((left, right) => left.localeCompare(right));

  const searchNeedle = deferredSearch.trim().toLowerCase();
  const pathFilteredFindings = selectedPath
    ? allFindings.filter((finding) => {
        const matched = matchesSelectedPath(finding.filePath, selectedPath);
        if (process.env.NODE_ENV !== "production") {
          console.log({
            selectedFolder: selectedPath,
            sampleFindingPath: finding.filePath,
            normalizedSelected: normalizePath(selectedPath),
            normalizedFinding: normalizePath(finding.filePath),
            matched,
          });
        }
        return matched;
      })
    : allFindings;

  const filteredFindings = sortFindings(
    pathFilteredFindings.filter((finding) => {
      const feedback = reviewStore[finding.key];

      if (!filters.includeMuted && feedback?.muted) {
        return false;
      }

      if (filters.status === "actionable" && !["confirmed", "likely"].includes(finding.status)) return false;
      if (filters.status !== "all" && filters.status !== "actionable" && finding.status !== filters.status) {
        return false;
      }

      if (filters.severity !== "all" && finding.severity !== filters.severity) {
        return false;
      }

      if (filters.language !== "all" && finding.language !== filters.language) {
        return false;
      }

      if (filters.family !== "all" && finding.family !== filters.family) {
        return false;
      }

      if (!searchNeedle) {
        return true;
      }

      const haystack = [
        finding.id,
        finding.cweId ?? "",
        finding.ruleId,
        finding.sinkFunction ?? "",
        finding.family,
        finding.message,
        finding.filePath,
        finding.explanation,
        finding.recommendation,
        finding.knowledgeCards.join(" "),
        finding.reasonCodes.join(" "),
        finding.reasoningNotes.join(" "),
        feedback?.note ?? "",
      ]
        .join(" ")
        .toLowerCase();

      return haystack.includes(searchNeedle);
    }),
    reviewStore,
  );

  const effectiveSelectedFindingKey =
    selectedFindingKey &&
    filteredFindings.some((finding) => finding.key === selectedFindingKey)
      ? selectedFindingKey
      : null;

  const selectedFinding =
    filteredFindings.find((finding) => finding.key === effectiveSelectedFindingKey) ??
    null;

  function handleSelectReport(reportId: string) {
    scanSelectionVersion.current++;
    setLoadingSavedScan(false);
    startTransition(() => {
      setSelectedReportId(reportId);
      setSelectedFindingKey(null);
      setSelectedPath(null);
      setFilters(emptyFilters);
    });
    setReportError(null);
    setExplorerOpen(false);
  }

  function handleSelectPath(path: string) {
    const target = scannedTargets.find((item) => item.path === path);
    if (target?.reportId) {
      setSelectedReportId(target.reportId);
    }
    setSelectedPath((current) => (current === path ? null : path));
    setSelectedFindingKey(null);
    setFilters(emptyFilters);
    const scanId = effectiveSelectedReportId?.replace(/^api:/, "");
    if (scanId) {
      router.replace(
        `/scans/${encodeURIComponent(scanId)}/findings?report=${encodeURIComponent(effectiveSelectedReportId ?? "")}${path ? `&file=${encodeURIComponent(path)}` : ""}`,
      );
    }
  }

  function handleExplorerPath(path: string | null) {
    if (path) {
      handleSelectPath(path);
      return;
    }
    setSelectedPath(null);
    setSelectedFindingKey(null);
    setFilters(emptyFilters);
    const scanId = effectiveSelectedReportId?.replace(/^api:/, "");
    if (scanId) {
      router.replace(`/scans/${encodeURIComponent(scanId)}/findings?report=${encodeURIComponent(effectiveSelectedReportId ?? "")}`);
    }
  }

  function handleOpenPath(path: string) {
    handleSelectPath(path);
    setActiveAppTab("code");
  }

  function handleSelectFinding(findingKey: string) {
    const scanId = effectiveSelectedReportId?.replace(/^api:/, "");
    if (scanId) {
      const returnParams = new URLSearchParams();
      returnParams.set("report", effectiveSelectedReportId ?? "");
      if (selectedPath) returnParams.set("file", selectedPath);
      if (filters.search) returnParams.set("search", filters.search);
      if (filters.status !== "all") returnParams.set("status", filters.status);
      if (filters.severity !== "all") returnParams.set("severity", filters.severity);
      if (filters.family !== "all") returnParams.set("family", filters.family);
      if (filters.page > 1) returnParams.set("page", String(filters.page));
      if (filters.sort !== "default") returnParams.set("sort", filters.sort);
      router.push(
        `/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingKey)}?return=${encodeURIComponent(`/scans/${encodeURIComponent(scanId)}/findings?${returnParams.toString()}`)}`,
      );
      return;
    }

    startTransition(() => {
      setSelectedFindingKey(findingKey);
    });
    if (typeof window !== "undefined" && window.innerWidth < 1024) {
      setDetailOpen(true);
    }
  }

  function handleFiltersChange(nextFilters: QueueFilters) {
    const filtersChanged =
      nextFilters.search !== filters.search ||
      nextFilters.status !== filters.status ||
      nextFilters.severity !== filters.severity ||
      nextFilters.family !== filters.family ||
      nextFilters.language !== filters.language ||
      nextFilters.includeMuted !== filters.includeMuted ||
      nextFilters.sort !== filters.sort;
    const persistedFilters = filtersChanged
      ? { ...nextFilters, page: 1 }
      : nextFilters;
    setFilters(persistedFilters);
    const scanId = effectiveSelectedReportId?.replace(/^api:/, "");
    if (!scanId) {
      return;
    }

    const params = new URLSearchParams();
    params.set("report", effectiveSelectedReportId ?? "");
    if (selectedPath) params.set("file", selectedPath);
    if (persistedFilters.search) params.set("search", persistedFilters.search);
    if (persistedFilters.status !== "all") params.set("status", persistedFilters.status);
    if (persistedFilters.severity !== "all") params.set("severity", persistedFilters.severity);
    if (persistedFilters.family !== "all") params.set("family", persistedFilters.family);
    if (persistedFilters.page > 1) params.set("page", String(persistedFilters.page));
    if (persistedFilters.sort !== "default") params.set("sort", persistedFilters.sort);
    router.replace(`/scans/${encodeURIComponent(scanId)}/findings?${params.toString()}`);
  }

  function handleImportRequest() {
    fileInputRef.current?.click();
  }

  async function handleCopyReportLink() {
    if (!shareableWorkspaceReport) {
      toast.error("No shareable link available", {
        description:
          "Select a workspace report to copy a dashboard link for the demo flow.",
      });
      return;
    }

    const relativeHref = buildDashboardReportHref(
      pathname,
      shareableWorkspaceReport.sourcePath,
      showArchiveReports,
    );
    const absoluteHref =
      typeof window !== "undefined"
        ? new URL(relativeHref, window.location.origin).toString()
        : relativeHref;

    try {
      await navigator.clipboard.writeText(absoluteHref);
      toast.success("Report link copied", {
        description: `${shareableWorkspaceReport.shortName} is ready to share.`,
      });
    } catch (error) {
      const message =
        error instanceof Error ? error.message : "Clipboard access was denied.";

      toast.error("Copy failed", {
        description: `${message} Use this link instead: ${absoluteHref}`,
      });
    }
  }

  async function handleRunScan() {
    const targetPath = scanTargetPath.trim();
    if (!targetPath) {
      toast.error("Target path is required", {
        description: "Enter a local file or repository path before starting a scan.",
      });
      return;
    }

    const parsedDepth = Number(scanMaxDepth);
    const maxDepth = Number.isFinite(parsedDepth)
      ? Math.max(1, Math.min(parsedDepth, 20))
      : 5;

    setScanJobId(null);
    setScanJobStatus("queued");
    setScanJobProgress({
      ...emptyScanJobProgress,
      stage: "queued",
      message: "Submitting local scan request.",
    });
    setScanJobLogs(["Preparing local scan request..."]);
    setScanJobResult(null);
    setScanJobError(null);
    handledScanJobRef.current = null;

    try {
      const backendJob = await startBackendScan({
        path: targetPath,
        language: "auto",
        config: {
          enable_ai_verification: scanEnableAi,
          max_analysis_depth: maxDepth,
          scan_engine: scanEngine,
          rule_profile: scanProfile,
          rules_path: null,
          allow_deterministic_fallback: false,
        },
      });
      setScanHistory(current=>[backendJob,...current.filter(j=>j.scan_id!==backendJob.scan_id)]);
      applyScanJob(backendJobToUiJob(backendJob));
      toast("Backend scan started", {
        description: "Progress and logs will update live in this panel.",
      });
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : "Unable to start the local scan.";

      setScanJobStatus("failed");
      setScanJobError(message);
      setScanJobLogs((current) => [...current, `Failed to start scan: ${message}`]);
      toast.error("Scan failed", { description: message });
    }
  }

  async function handleImportFiles(files: FileList | null) {
    if (!files?.length) {
      return;
    }

    const nextReports: NormalizedReport[] = [];
    const issues: string[] = [];

    for (const file of Array.from(files)) {
      try {
        const content = await file.text();
        const parsed = JSON.parse(content) as unknown;
        const report = normalizeReport(parsed, createImportId(file.name));

        if (!report) {
          issues.push(`${file.name}: unsupported report shape.`);
          continue;
        }

        nextReports.push(report);
      } catch {
        issues.push(`${file.name}: invalid JSON.`);
      }
    }

    if (nextReports.length) {
      setImportedReports((current) => sortByTimestamp([...nextReports, ...current]));
      setReportError(null);

      startTransition(() => {
        setSelectedReportId(nextReports[0].id);
        setSelectedFindingKey(null);
        setFilters(emptyFilters);
      });

      toast.success("Imported report bundle", {
        description: `${nextReports.length} report${
          nextReports.length === 1 ? "" : "s"
        } loaded into the dashboard.`,
      });
    }

    if (issues.length) {
      toast("Some files were skipped", {
        description: issues.join(" "),
      });
    }
  }

  function handleExportFeedback() {
    const content = serializeReviewStore(reviewStore);
    const blob = new Blob([content], { type: "application/json" });
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement("a");
    const timestamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");

    link.href = url;
    link.download = `aegis-review-feedback-${timestamp}.json`;
    link.click();

    window.URL.revokeObjectURL(url);

    toast.success("Feedback exported", {
      description: `Saved ${Object.keys(reviewStore).length} local review entr${
        Object.keys(reviewStore).length === 1 ? "y" : "ies"
      }.`,
    });
  }

  async function handleExportSarif() {
    if (!selectedReport) {
      toast.error("No active report selected to export.");
      return;
    }
    try {
      const data = await reportSarif(selectedReport);
      saveJsonDownload(data, `aegis-report-${selectedReport.scanId || "local"}.sarif`);
      toast.success("SARIF ready; download requested");
    } catch (error) {
      toast.error("SARIF export failed", { description: String(error) });
    }
  }

  function handleExportPatch() {
    const patches: string[] = [];
    allFindings.forEach((f, i) => {
      const patch = f.remediationPatch;
      if (patch && patch.diffLines && patch.diffLines.length > 0) {
        const diffBody = patch.diffLines.map((d) => d.text).join("\n");
        const hunk = patch.hunkHeader ? `${patch.hunkHeader}\n` : "";
        patches.push(
          `# ========================================================\n# Patch ${i + 1}: ${f.title} [${f.severity}]\n# Target: ${patch.filePath || f.filePath}\n# Explanation: ${patch.explanation || "Automated remediation patch"}\n# ========================================================\n${hunk}${diffBody}`
        );
      }
    });

    if (patches.length === 0) {
      toast.error("No AI remediation patches available for this report.");
      return;
    }

    const content = patches.join("\n\n");
    const blob = new Blob([content], { type: "text/x-diff" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `aegis-remediation-${Date.now()}.patch`;
    a.click();
    URL.revokeObjectURL(url);
    toast.success("Patch document downloaded", {
      description: `Exported ${patches.length} fix patches for git apply.`,
    });
  }

  function handleClearMemory() {
    setReviewStore({});
    toast.success("Local review state cleared", {
      description: "Reviewer dispositions, notes, and muted flags were removed.",
    });
  }

  function handleSetDisposition(
    findingKey: string,
    disposition: ReviewerDisposition | null,
  ) {
    setReviewStore((current) =>
      updateReviewStore(current, findingKey, { disposition }),
    );
    if (disposition) {
      const fingerprint = allFindings.find(finding => finding.key === findingKey)?.fingerprint;
      if (fingerprint) {
        void syncReviewerDisposition(fingerprint, disposition).catch(error => {
          toast.error("Review saved locally; backend sync failed", { description: String(error) });
        });
      } else {
        toast.warning("Review saved locally; stable fingerprint unavailable in this report.");
      }
    }
  }

  function handleSetMuted(findingKey: string, muted: boolean) {
    setReviewStore((current) => updateReviewStore(current, findingKey, { muted }));
  }

  function handleSaveNote(findingKey: string, note: string) {
    setReviewStore((current) => updateReviewStore(current, findingKey, { note }));
    toast.success("Note saved locally");
  }

  function handleClearFeedback(findingKey: string) {
    setReviewStore((current) => clearReviewEntry(current, findingKey));
    toast.success("Local review reset", {
      description: "Disposition, note, and mute state were removed for this finding.",
    });
  }

  const scanProgressPercent =
    scanJobProgress.totalFiles &&
    scanJobProgress.totalFiles > 0 &&
    scanJobProgress.filesProcessed !== null
      ? Math.max(
          0,
          Math.min(
            100,
            Math.round(
              (scanJobProgress.filesProcessed / scanJobProgress.totalFiles) * 100,
            ),
          ),
        )
      : null;

  const scanStatusLabel =
    scanJobStatus === "queued"
      ? "Queued"
      : scanJobStatus === "running"
        ? "Running"
        : scanJobStatus === "completed"
          ? "Completed"
          : scanJobStatus === "partial"
            ? "Partial — review scan errors"
          : scanJobStatus === "failed"
            ? "Failed"
            : "Idle";

  const scanStatusClassName =
    scanJobStatus === "completed"
      ? "border-emerald-300 bg-emerald-50 text-emerald-700"
      : scanJobStatus === "failed"
        ? "border-destructive/30 bg-destructive/10 text-destructive"
        : scanRunning
          ? "border-primary/25 bg-primary/8 text-primary"
          : "border-border bg-surface text-muted-foreground";

  const explorer = (
    <ReportSidebar
      reports={reportEntries}
      selectedReportId={effectiveSelectedReportId}
      onSelectReport={handleSelectReport}
      onRefresh={() => {void refreshWorkspaceReports(true);void listBackendScans().then(setScanHistory).catch(error=>setHistoryError(String(error)));}}
      onImportRequest={handleImportRequest}
      onExportFeedback={handleExportFeedback}
      onClearMemory={handleClearMemory}
      feedbackStore={reviewStore}
      loading={loadingWorkspaceReports}
      error={listError}
      showArchiveReports={showArchiveReports}
      onToggleArchiveReports={() =>
        setShowArchiveReports((current) => !current)
      }
      totalReports={reportsMeta.totalReports}
      archiveReports={reportsMeta.archiveReports}
      recentLimit={reportsMeta.recentLimit}
    />
  );

  const currentFindingIndex = Math.max(
    1,
    filteredFindings.findIndex((f) => f.key === effectiveSelectedFindingKey) + 1
  );

  const handleNavigateFinding = (direction: "prev" | "next") => {
    const currentIndex = filteredFindings.findIndex(
      (f) => f.key === effectiveSelectedFindingKey
    );
    if (currentIndex === -1 && filteredFindings.length > 0) {
      handleSelectFinding(filteredFindings[0].key);
      return;
    }
    if (direction === "prev" && currentIndex > 0) {
      handleSelectFinding(filteredFindings[currentIndex - 1].key);
    } else if (direction === "next" && currentIndex < filteredFindings.length - 1) {
      handleSelectFinding(filteredFindings[currentIndex + 1].key);
    }
  };

  const handleSelectQuickFamily = (family: string | null) => {
    setSelectedQuickFamily(family);
    if (!family) {
      setFilters((prev) => ({ ...prev, family: "all" }));
      return;
    }
    if (family === "CWE-89") setFilters((prev) => ({ ...prev, family: "SQL_INJECTION" }));
    else if (family === "CWE-78") setFilters((prev) => ({ ...prev, family: "COMMAND_INJECTION" }));
    else if (family === "CWE-22") setFilters((prev) => ({ ...prev, family: "PATH_TRAVERSAL" }));
    else if (family === "CWE-502") setFilters((prev) => ({ ...prev, family: "INSECURE_DESERIALIZATION" }));
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-background">
      <input
        ref={fileInputRef}
        type="file"
        accept=".json,application/json"
        multiple
        className="sr-only"
        onChange={(event) => {
          void handleImportFiles(event.target.files);
          event.target.value = "";
        }}
      />

      {/* Far Left: Slim App Rail */}
      <div className="hidden lg:flex">
        <AppRail
          activeTab={activeAppTab}
          onTabChange={setActiveAppTab}
          findingsCount={allFindings.length}
          activeProjectName={selectedReportSummary?.shortName}
          lastScanDuration="n/a"
          lastScanStatus={scanHistory.find(job => job.scan_id === selectedReport?.scanId)?.status ?? selectedReport?.scanCompleteness ?? "Unavailable"}
        />
      </div>

      {/* Main Workspace Area */}
      <div className="flex flex-1 flex-col overflow-hidden min-w-0">
        {/* TopBar */}
        <TopBar
          report={selectedReportSummary}
          reportsLoaded={reportEntries.length}
          reviewedLocally={Object.keys(reviewStore).length}
          selectedFamily={selectedQuickFamily}
          onSelectFamily={handleSelectQuickFamily}
          onImport={handleImportRequest}
          onCopyLink={() => void handleCopyReportLink()}
          onRefresh={() => {void refreshWorkspaceReports(true);void listBackendScans().then(setScanHistory).catch(error=>setHistoryError(String(error)));}}
          onExport={() => {
            if(!selectedReport) return;
            const url=URL.createObjectURL(new Blob([JSON.stringify(selectedReport,null,2)],{type:"application/json"}));
            const link=document.createElement("a");link.href=url;link.download="aegis-scan.json";link.click();URL.revokeObjectURL(url);
          }}
          onExportSarif={handleExportSarif}
          onExportPatch={handleExportPatch}
          onRunScan={handleOpenScanSheet}
          copyLinkDisabled={!shareableWorkspaceReport}
          scanPending={scanRunning}
          findings={allFindings}
          onOpenExplorer={() => setExplorerOpen(true)}
        />

        {/* Dynamic Page Router based on activeAppTab */}
        {selectedReport && (selectedReport.errors.length > 0 || selectedReport.scanCompleteness === "PARTIAL") && (
          <div role="alert" className="border-b border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
            Scan incomplete. Findings are retained; this is not a clean scan result.
            {selectedReport.errors.map((error, index) => <p key={index}>{error}</p>)}
          </div>
        )}
        {activeAppTab === "dashboard" ? (
          <DashboardOverviewPage
            reports={reportEntries}
            activeReport={selectedReport}
            onOpenReport={(p) => handleSelectReport(p)}
            onNavigateTab={setActiveAppTab}
            onRunScan={handleOpenScanSheet}
            scanPending={scanRunning}
          />
        ) : activeAppTab === "vulnerabilities" ? (
          <VulnerabilityDeepDivePage
            finding={selectedFinding}
            allFindings={filteredFindings}
            reportTimestamp={selectedReport?.timestamp}
            onSelectFinding={handleSelectFinding}
            onBackToWorkbench={() => setActiveAppTab("scans")}
          />
        ) : activeAppTab === "code" ? (
          <CodeBrowserPage
            findings={pathFilteredFindings}
            activeProjectName={selectedReportSummary?.shortName}
            selectedFilePath={
              selectedPath && !selectedPath.includes(".")
                ? pathFilteredFindings[0]?.filePath ?? null
                : selectedPath
            }
            onSelectFinding={handleSelectFinding}
            onOpenFindingDeepDive={(f) => {
              handleSelectFinding(f.key);
              setActiveAppTab("vulnerabilities");
            }}
          />
        ) : activeAppTab === "ai" ? (
          <AiTriagePage
            findings={allFindings}
            reviewStore={reviewStore}
            onOpenFindingDeepDive={(f) => {
              handleSelectFinding(f.key);
              setActiveAppTab("vulnerabilities");
            }}
            onSetDisposition={(k, d) => handleSetDisposition(k, d)}
          />
        ) : activeAppTab === "reports" ? (
          <ReportsPage
            reports={reportEntries}
            loadedReports={importedReports}
            onOpenReport={(p) => handleSelectReport(p)}
            onNavigateTab={setActiveAppTab}
            onRunScan={handleOpenScanSheet}
            scanPending={scanRunning}
          />
        ) : activeAppTab === "integrations" ? (
          <IntegrationsPage />
        ) : activeAppTab === "settings" ? (
          <SettingsPage />
          ) : (
          /* Default: 3-Column Tri-Pane Workbench (Scans) */
          <ReviewWorkspace explorer={<ScanExplorer jobs={scanHistory} activeId={effectiveSelectedReportId?.replace(/^api:/, "") ?? null} files={manifests[effectiveSelectedReportId ?? ""]} findings={allFindings} selectedPath={selectedPath} onScan={job=>void selectSavedScan(job)} onPath={handleExplorerPath} error={historyError}/>} findings={<>
              <button className="text-xs p-2 text-left" onClick={()=>setSelectedFindingKey(null)}>Clear finding selection</button>
              <FindingQueue
                findings={filteredFindings}
                total={allFindings.length}
                feedbackStore={reviewStore}
                filters={filters}
                onFiltersChange={handleFiltersChange}
                selectedFindingKey={effectiveSelectedFindingKey}
                onSelectFinding={handleSelectFinding}
                languages={languageOptions}
                families={familyOptions}
                statuses={statusOptions}
                severities={severityOptions}
                loading={loadingSelectedReport}
                error={reportError}
              />
            </>} details={(expand)=>
              <FindingDetail
                key={selectedFinding?.key ?? "empty-detail"}
                finding={selectedFinding}
                feedback={selectedFinding ? reviewStore[selectedFinding.key] : undefined}
                loading={loadingSelectedReport}
                currentIndex={currentFindingIndex}
                totalCount={filteredFindings.length}
                onNavigate={handleNavigateFinding}
                onExpand={expand}
                onDisposition={(disposition) => selectedFinding && handleSetDisposition(selectedFinding.key, disposition)}
                onMuteToggle={() => selectedFinding && handleSetMuted(selectedFinding.key, !reviewStore[selectedFinding.key]?.muted)}
                onSaveNote={(note) => selectedFinding && handleSaveNote(selectedFinding.key, note)}
                onReset={() => selectedFinding && handleClearFeedback(selectedFinding.key)}
              />
            } />
        )}
      </div>

      {/* Expanded Modal (Image 2) */}
      <Sheet open={explorerOpen} onOpenChange={setExplorerOpen}>
        <SheetContent side="left" className="w-[300px] p-0">
          <SheetTitle className="sr-only">Reports</SheetTitle>
          {explorer}
        </SheetContent>
      </Sheet>

      <Sheet open={detailOpen} onOpenChange={setDetailOpen}>
        <SheetContent side="right" className="w-full p-0 sm:max-w-[440px]">
          <SheetTitle className="sr-only">Finding detail</SheetTitle>
          <FindingDetail
            key={selectedFinding?.key ?? "mobile-empty-detail"}
            finding={selectedFinding}
            feedback={selectedFinding ? reviewStore[selectedFinding.key] : undefined}
            loading={loadingSelectedReport}
            currentIndex={currentFindingIndex}
            totalCount={filteredFindings.length}
            onNavigate={handleNavigateFinding}
            onExpand={() => {
              setDetailOpen(false);
              setActiveAppTab("vulnerabilities");
            }}
            onDisposition={(disposition) => selectedFinding && handleSetDisposition(selectedFinding.key, disposition)}
            onMuteToggle={() => selectedFinding && handleSetMuted(selectedFinding.key, !reviewStore[selectedFinding.key]?.muted)}
            onSaveNote={(note) => selectedFinding && handleSaveNote(selectedFinding.key, note)}
            onReset={() => selectedFinding && handleClearFeedback(selectedFinding.key)}
          />
        </SheetContent>
      </Sheet>

      {scanSheetOpen ? (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/45"
          onClick={(e) => {
            if (e.target === e.currentTarget) setScanSheetOpen(false);
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="run-local-scan-title"
            className="flex h-full w-full max-w-[460px] flex-col border-l border-border bg-background shadow-2xl"
          >
            <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-5">
              <div>
                <h2
                  id="run-local-scan-title"
                  className="text-left text-[18px] font-semibold text-foreground"
                >
                  Run local scan
                </h2>
                <p className="mt-2 text-[13px] leading-6 text-muted-foreground">
                  Trigger the Python scan pipeline from the dashboard, export a
                  fresh JSON report, and reopen it here automatically. Large
                  repositories can take several minutes to finish.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setScanSheetOpen(false)}
                className="rounded-sm p-1.5 text-muted-foreground transition-colors hover:bg-surface-muted hover:text-foreground"
                aria-label="Close scan panel"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 space-y-5 overflow-y-auto px-5 py-5">
              <div className={`rounded-lg border px-4 py-3 ${scanStatusClassName}`}>
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-[11px] font-semibold uppercase tracking-[0.16em]">
                      Scan status
                    </div>
                    <div className="mt-1 text-[15px] font-semibold">
                      {scanStatusLabel}
                    </div>
                  </div>

                  {scanProgressPercent !== null ? (
                    <div className="text-right">
                      <div className="num text-[18px] font-semibold">
                        {scanProgressPercent}%
                      </div>
                      <div className="text-[11px] text-current/80">
                        {scanJobProgress.filesProcessed ?? 0}/
                        {scanJobProgress.totalFiles ?? 0} files
                      </div>
                    </div>
                  ) : null}
                </div>

                <div className="mt-3 h-2 overflow-hidden rounded-full bg-black/8">
                  <div
                    className="h-full rounded-full bg-current transition-[width]"
                    style={{
                      width:
                        scanProgressPercent !== null ? `${scanProgressPercent}%` : "0%",
                    }}
                  />
                </div>

                <div className="mt-3 grid gap-2 text-[12px] sm:grid-cols-2">
                  <div>
                    <span className="text-current/75">Stage:</span>{" "}
                    <span className="font-medium">
                      {scanJobProgress.stage ?? "not started"}
                    </span>
                  </div>
                  <div>
                    <span className="text-current/75">Findings:</span>{" "}
                    <span className="num font-medium">
                      {scanJobProgress.findings ?? 0}
                    </span>
                  </div>
                  <div>
                    <span className="text-current/75">Files scanned:</span>{" "}
                    <span className="num font-medium">
                      {scanJobProgress.filesScanned ?? 0}
                    </span>
                  </div>
                  <div>
                    <span className="text-current/75">Errors:</span>{" "}
                    <span className="num font-medium">
                      {scanJobProgress.errors ?? 0}
                    </span>
                  </div>
                </div>

                {scanJobProgress.message ? (
                  <p className="mt-3 text-[12px] leading-5 text-current/85">
                    {scanJobProgress.message}
                  </p>
                ) : null}

                {scanJobProgress.currentFile ? (
                  <p className="mt-2 truncate font-mono text-[11.5px] text-current/80">
                    {scanJobProgress.currentFile}
                  </p>
                ) : null}

                {scanJobStatus === "completed" && scanJobResult?.selectedReportPath ? (
                  <p className="mt-2 truncate font-mono text-[11.5px] text-current/80">
                    Report: {scanJobResult.selectedReportPath}
                  </p>
                ) : null}

                {scanJobError ? (
                  <p className="mt-2 text-[12px] leading-5 text-current">
                    {scanJobError}
                  </p>
                ) : null}
              </div>

              <div className="space-y-2">
                <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
                  Target path (local file, folder, or repository)
                </div>
                <Input
                  autoFocus
                  value={scanTargetPath}
                  onChange={(event) => setScanTargetPath(event.target.value)}
                  placeholder="C:\\path\\to\\repo or examples/vulnerable_rce.py"
                  className="h-11 rounded-lg border-border bg-surface text-[13px]"
                  disabled={scanRunning}
                />
                <label className="block mt-3">Engine <select aria-label="Engine" value={scanEngine} onChange={e=>setScanEngine(e.target.value as typeof scanEngine)}><option value="semgrep">Semgrep</option><option value="deterministic">Deterministic</option></select></label>
                <label className="block mt-3">Rule profile <select aria-label="Rule profile" value={scanProfile} onChange={e=>setScanProfile(e.target.value as typeof scanProfile)}><option value="auto">Auto</option><option value="semgrep-python-core4">Python core</option><option value="semgrep-oss-full">OSS full</option></select></label>

                <p className="text-[12px] leading-5 text-muted-foreground">
                  Relative paths resolve from the Aegis-SAST repo root.
                </p>
              </div>

              <div className="grid gap-4 sm:grid-cols-[140px_minmax(0,1fr)]">
                <div className="space-y-2">
                  <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
                    Max depth
                  </div>
                  <Input
                    type="number"
                    min={1}
                    max={20}
                    value={scanMaxDepth}
                    onChange={(event) => setScanMaxDepth(event.target.value)}
                    className="h-11 rounded-lg border-border bg-surface text-[13px]"
                    disabled={scanRunning}
                  />
                </div>

                <div className="rounded-lg border border-border bg-surface px-4 py-3">
                  <label className="flex items-start gap-3">
                    <Checkbox
                      checked={scanEnableAi}
                      onCheckedChange={(checked) => setScanEnableAi(checked === true)}
                      className="mt-0.5"
                      disabled={scanRunning}
                    />
                    <div>
                      <div className="text-[13px] font-medium text-foreground">
                        Enable AI triage overlay
                      </div>
                      <p className="mt-1 text-[12px] leading-5 text-muted-foreground">
                        Keep deterministic detection as the source of truth, then
                        let AI re-review each triage record if Gemini is available.
                      </p>
                    </div>
                  </label>
                </div>
              </div>

              <div className="rounded-lg border border-border bg-surface-muted px-4 py-3">
                <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
                  Safe defaults
                </div>
                <p className="mt-2 text-[12.5px] leading-6 text-foreground">
                  Directory scans automatically skip common dependency, cache,
                  and build-output folders such as <code>node_modules</code>,
                  <code>.venv</code>, <code>.next</code>, and <code>dist</code>.
                </p>
                <p className="mt-2 text-[12px] leading-5 text-muted-foreground">
                  For large codebases like PyTorch, start with AI off and a max
                  depth of 3.
                </p>
              </div>

              <div className="rounded-lg border border-border bg-background">
                <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
                  <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
                    Live log
                  </div>
                  <div className="num text-[11.5px] text-muted-foreground">
                    {scanJobLogs.length} line{scanJobLogs.length === 1 ? "" : "s"}
                  </div>
                </div>
                <div className="max-h-[240px] overflow-y-auto px-4 py-3 font-mono text-[11.5px] leading-6 text-foreground">
                  {scanJobLogs.length ? (
                    scanJobLogs.map((line, index) => (
                      <div key={`${line}-${index}`} className="break-words">
                        {line}
                      </div>
                    ))
                  ) : (
                    <div className="text-muted-foreground">
                      Start a scan to see detector progress and exported artifact logs here.
                    </div>
                  )}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap justify-end gap-2 border-t border-border px-5 py-4">
              <Button
                variant="outline"
                onClick={() => setScanSheetOpen(false)}
              >
                {scanRunning ? "Hide panel" : "Close"}
              </Button>
              <Button
                onClick={() => void handleRunScan()}
                disabled={scanRunning || !scanTargetPath.trim()}
              >
                {scanRunning ? "Running scan..." : "Start scan"}
              </Button>
            </div>
          </div>
        </div>
      ) : null}

      <Toaster position="bottom-left" />
    </div>
  );
}

export function DashboardShell() {
  const hydrated = useHydrated();

  return (
    <Suspense
      fallback={
        <div className="flex min-h-[100dvh] items-center justify-center bg-background px-4">
          <div className="rounded-xl border border-border bg-surface px-4 py-3 text-[12.5px] text-muted-foreground">
            Loading dashboard...
          </div>
        </div>
      }
    >
      <DashboardShellContent
        key={hydrated ? "dashboard-hydrated" : "dashboard-ssr"}
        hydrated={hydrated}
      />
    </Suspense>
  );
}
