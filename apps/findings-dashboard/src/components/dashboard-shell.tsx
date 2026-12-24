'use client';

import { DEFAULT_ANALYSIS_DEPTH, isScanLanguage, readScanDefaults, type ScanLanguage } from "@/lib/scan-defaults";

import {
  Suspense,
  startTransition,
  useCallback,
  useDeferredValue,
  useEffect,
  useEffectEvent,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { toast } from "sonner";

import { FindingDetail } from "@/components/finding-detail";
import { FindingQueue, type QueueFilters } from "@/components/finding-queue";
import { ReportSidebar, type ReportEntry } from "@/components/report-sidebar";
import { AppRail } from "@/components/app-rail";
import { ScanInventory, type ScannedTarget } from "@/components/scan-inventory";
import { TopBar } from "@/components/top-bar";
import { CopilotLayer } from "@/components/copilot/copilot-layer";
import { DashboardOverviewPage } from "@/components/pages/dashboard-overview-page";
import { AutonomousAgentPage } from "@/components/pages/autonomous-agent-page";
import { NewScanPage, type ScanSourceMode } from "@/components/pages/new-scan-page";
import { toScanEvents, type ScanEvent } from "@/lib/scan-events";
import { ScanResultsPage } from "@/components/pages/scan-results-page";
import { VulnerabilityDetailsPage } from "@/components/vulnerability-details-page";
import { VulnerabilityDeepDivePage } from "@/components/pages/vulnerability-deepdive-page";
import { CodeBrowserPage } from "@/components/pages/code-browser-page";
import { AiTriagePage } from "@/components/pages/ai-triage-page";
import { EvaluatePage } from "@/components/pages/evaluate-page";
import { ReportsPage } from "@/components/pages/reports-page";
import { IntegrationsPage } from "@/components/pages/integrations-page";
import { TeamAccessPage } from "@/components/pages/team-access-page";
import { SettingsPage } from "@/components/pages/settings-page";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { Toaster } from "@/components/ui/sonner";
import { severityRank, triageRank } from "@/lib/dashboard-ui";
import {
  normalizeBackendScanResult,
  normalizeReport,
  summarizeReport,
} from "@/lib/report-adapter";
import {
  cancelBackendScan,
  deleteBackendProject,
  deleteBackendScan,
  getBackendScanResults,
  getBackendScanStatus,
  getBackendScanStreamUrl,
  getExportSarifUrl,
  listBackendProjects,
  syncReviewerDisposition,
  startBackendGitScan,
  startBackendScan,
  startBackendSnippetScan,
  startBackendUploadScan,
  type BackendProject,
  type BackendProjectScan,
  type BackendScanJob,
} from "@/lib/aegis-api";
import { reportScanId } from "@/lib/report-identity";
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

type ScanJobStatus = "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";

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
    events?: Array<Record<string, unknown>>;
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

  // A report may contain paths relative to the scanned root while the
  // inventory stores the absolute target path.
  const selectedSegments = normalizedSelectedPath.split("/").filter(Boolean);
  const selectedName = selectedSegments.at(-1);
  if (!selectedName) {
    return false;
  }

  return (
    normalizedFilePath === selectedName ||
    normalizedFilePath.startsWith(`${selectedName}/`) ||
    normalizedFilePath.includes(`/${selectedName}/`)
  );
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
    targetPath: String(job.result?.summary.target ?? ""),
    enableAi: job.result?.ai.enabled ?? false,
    maxDepth: 5,
    progressEvery: 1,
    startedAt: job.started_at,
    updatedAt: job.finished_at ?? job.started_at,
    finishedAt: job.finished_at ?? null,
    progress: {
      ...emptyScanJobProgress,
      stage: stringValue("stage") ?? (job.status === "completed" ? "completed" : job.status),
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
    events: job.progress,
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
}) {
  const requestedReportId = searchParams.get("report")?.trim() || null;
  const showArchiveReports =
    searchParams.get("archive") === "1" || requestedReportId !== null;

  return {
    requestedReportId,
    showArchiveReports,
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

function DashboardShellContent({ hydrated }: { hydrated: boolean }) {
  const pathname = usePathname();
  const router = useRouter();
  const searchParams = useSearchParams();
  const { requestedReportId, showArchiveReports: initialArchivePreference } =
    readDashboardLocationState(searchParams);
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
  const [backendProjects, setBackendProjects] = useState<BackendProject[]>([]);
  const [loadingBackendProjects, setLoadingBackendProjects] = useState(true);
  const [backendProjectsError, setBackendProjectsError] = useState<string | null>(null);
  const [historyProjectId, setHistoryProjectId] = useState<string | null>(null);
  const [historyScanId, setHistoryScanId] = useState<string | null>(null);
  const [historyResultLoading, setHistoryResultLoading] = useState(false);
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
  const [activeAppTab, setActiveAppTab] = useState<string>(() => {
    if (pathname.startsWith("/scans/")) return "scan-results";
    return searchParams.get("view") || "dashboard";
  });
  // Keep the open page in the URL (?view=...) so refresh, Back/Forward and shared links land on the same page.
  const urlView = pathname === "/" ? searchParams.get("view") || "dashboard" : null;
  const [syncedView, setSyncedView] = useState(urlView);
  if (urlView !== syncedView) {
    // Back/Forward changed the URL: follow it (state adjusted during render, as React recommends).
    setSyncedView(urlView);
    if (urlView && urlView !== activeAppTab) setActiveAppTab(urlView);
  }
  useEffect(() => {
    if (pathname !== "/" || activeAppTab === urlView) return;
    const params = new URLSearchParams(window.location.search);
    if (activeAppTab === "dashboard") params.delete("view");
    else params.set("view", activeAppTab);
    const query = params.toString();
    window.history.pushState(null, "", query ? `?${query}` : "/");
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only push when the user opens another page
  }, [activeAppTab]);
  const [selectedQuickFamily, setSelectedQuickFamily] = useState<string | null>(null);
  const [scanTargetPath, setScanTargetPath] = useState(() => searchParams.get("target") || "");
  const [scanGitUrl, setScanGitUrl] = useState("");
  const [scanGitBranch, setScanGitBranch] = useState("");
  const [scanSnippetCode, setScanSnippetCode] = useState("");
  const [scanSnippetFilename, setScanSnippetFilename] = useState("app.py");
  const [scanLanguage, setScanLanguage] = useState<ScanLanguage>(() => readScanDefaults().language);
  const [scanEnableAi, setScanEnableAi] = useState(() => readScanDefaults().enableAi);
  const [scanMaxDepth, setScanMaxDepth] = useState(String(DEFAULT_ANALYSIS_DEPTH));
  const [scanJobId, setScanJobId] = useState<string | null>(null);
  const [scanJobStatus, setScanJobStatus] = useState<ScanJobStatus | null>(null);
  const [scanJobProgress, setScanJobProgress] =
    useState<ScanJobProgress>(emptyScanJobProgress);
  const [, setScanJobLogs] = useState<string[]>([]);
  const [scanEvents, setScanEvents] = useState<ScanEvent[]>([]);
  const [scanSourceMode, setScanSourceMode] = useState<ScanSourceMode>(() => searchParams.get("target") ? "folder" : "zip");
  const [scanZipFile, setScanZipFile] = useState<File | null>(null);
  const [scanUploadPercent, setScanUploadPercent] = useState<number | null>(null);
  const [scanJobError, setScanJobError] = useState<string | null>(null);
  // Keep the server snapshot and the client's first render identical. Persisted
  // inventory is loaded after hydration so it cannot change button/div shape
  // during React's hydration pass.
  const [scannedTargets, setScannedTargets] = useState<ScannedTarget[]>([]);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const handledScanJobRef = useRef<string | null>(null);
  const appliedLocationStateRef = useRef<string | null>(null);
  const missingLinkedReportRef = useRef<string | null>(null);
  const scannedTargetsLoadedRef = useRef(false);
  const historyLoadRequestRef = useRef(0);
  const projectRefreshRef = useRef<Promise<void> | null>(null);
  const pendingFindingIdRef = useRef<string | null>(null);
  const deferredSearch = useDeferredValue(filters.search);
  const scanRunning = scanJobStatus === "queued" || scanJobStatus === "running";

  const refreshBackendProjects = useCallback(() => {
    if (projectRefreshRef.current) return projectRefreshRef.current;
    const request = listBackendProjects()
      .then((projects) => {
        setBackendProjects(projects);
        setBackendProjectsError(null);
      })
      .catch((error: unknown) => {
        setBackendProjectsError(error instanceof Error ? error.message : "Unable to load scan history.");
      })
      .finally(() => {
        projectRefreshRef.current = null;
        setLoadingBackendProjects(false);
      });
    projectRefreshRef.current = request;
    return request;
  }, []);

  useEffect(() => {
    if (!hydrated) return;
    void refreshBackendProjects();
    const intervalId = window.setInterval(() => {
      if (document.visibilityState !== "hidden") void refreshBackendProjects();
    }, activeAppTab === "dashboard" ? 5000 : 30_000);
    return () => window.clearInterval(intervalId);
  }, [activeAppTab, hydrated, refreshBackendProjects]);

  useEffect(() => {
    if (!hydrated || scannedTargetsLoadedRef.current) {
      return;
    }

    scannedTargetsLoadedRef.current = true;
    try {
      const stored = window.localStorage.getItem("aegis-scan-inventory");
      const parsed = stored ? JSON.parse(stored) : [];
      if (Array.isArray(parsed)) {
        // The persisted inventory is intentionally loaded after hydration.
        // eslint-disable-next-line react-hooks/set-state-in-effect
        setScannedTargets(parsed as ScannedTarget[]);
      }
    } catch {
      // Ignore malformed persisted inventory and keep the empty initial state.
    }
  }, [hydrated]);

  useEffect(() => {
    if (!hydrated || !scannedTargetsLoadedRef.current) {
      return;
    }

    window.localStorage.setItem(
      "aegis-scan-inventory",
      JSON.stringify(scannedTargets),
    );
  }, [hydrated, scannedTargets]);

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
      setFilters(emptyFilters);
    });
  }, [initialArchivePreference, requestedReportId]);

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

  const effectiveSelectedReportId = historyProjectId
    ? historyScanId
      ? reportEntries.find((report) => report.scanId === historyScanId)?.id ?? null
      : null
    : selectedReportId && reportEntries.some((report) => report.id === selectedReportId)
      ? selectedReportId
      : reportEntries[0]?.id ?? null;

  const selectedImportedReport =
    importedReports.find((report) => report.id === effectiveSelectedReportId) ?? null;
  const selectedWorkspaceReport =
    workspaceReports.find((report) => report.id === effectiveSelectedReportId) ?? null;
  const selectedReportSummary =
    reportEntries.find((report) => report.id === effectiveSelectedReportId) ?? null;
  const shareableWorkspaceReport =
    selectedReportSummary?.origin === "workspace" ? selectedReportSummary : null;

  function handleSelectHistoryScan(scanId: string, projectId?: string) {
    const requestId = ++historyLoadRequestRef.current;
    const project = backendProjects.find((item) => item.id === projectId)
      ?? backendProjects.find((item) => item.scans.some((scan) => scan.scan_id === scanId));
    const scan = project?.scans.find((item) => item.scan_id === scanId);
    setHistoryProjectId(project?.id ?? projectId ?? historyProjectId);
    setHistoryScanId(scanId);
    setSelectedFindingKey(null);
    setReportError(null);
    setActiveAppTab("scan-results");

    const cachedReport = importedReports.find((report) => report.scanId === scanId);
    if (cachedReport) {
      setSelectedReportId(cachedReport.id);
    }

    if (!cachedReport) setSelectedReportId(null);
    setLoadedWorkspaceReport(null);
    if (scan && scan.status !== "completed") {
      setHistoryResultLoading(false);
      return;
    }

    setHistoryResultLoading(true);
    void getBackendScanResults(scanId)
      .then((result) => {
        if (requestId !== historyLoadRequestRef.current) return;
        const report = normalizeBackendScanResult(result);
        setImportedReports((current) =>
          sortByTimestamp([report, ...current.filter((item) => item.id !== report.id)]),
        );
        setSelectedReportId(report.id);
      })
      .catch((error) => {
        if (requestId !== historyLoadRequestRef.current) return;
        setReportError(
          error instanceof Error ? error.message : "Unable to load the selected scan.",
        );
      })
      .finally(() => {
        if (requestId === historyLoadRequestRef.current) setHistoryResultLoading(false);
      });
  }

  function handleSelectHistoryProject(projectId: string) {
    ++historyLoadRequestRef.current;
    const project = backendProjects.find((item) => item.id === projectId);
    setHistoryProjectId(projectId);
    const scan = project?.scans.find((item) => item.status === "completed")
      ?? project?.scans[0];
    if (scan) {
      handleSelectHistoryScan(scan.scan_id, projectId);
      return;
    }

    setHistoryScanId(null);
    setSelectedReportId(null);
    setLoadedWorkspaceReport(null);
    setSelectedFindingKey(null);
    setHistoryResultLoading(false);
    setReportError(null);
    setActiveAppTab("scan-results");
  }

  // Auto-load the latest completed Backend DB scans on startup so Dashboard, Issues, Reports, and Assistant use live DB data.
  const autoLoadedBackendScanRef = useRef(false);
  useEffect(() => {
    if (!hydrated || loadingBackendProjects || autoLoadedBackendScanRef.current) return;
    const recent = backendProjects
      .flatMap((project) => project.scans)
      .filter((scan) => scan.status === "completed")
      .sort((a, b) => (b.started_at ?? "").localeCompare(a.started_at ?? ""))
      .slice(0, 6);
    if (!recent.length) return;
    autoLoadedBackendScanRef.current = true;
    void Promise.allSettled(recent.map((scan) => getBackendScanResults(scan.scan_id))).then((outcomes) => {
      const reports = outcomes.flatMap((outcome) =>
        outcome.status === "fulfilled" ? [normalizeBackendScanResult(outcome.value)] : [],
      );
      if (!reports.length) {
        autoLoadedBackendScanRef.current = false;
        return;
      }
      setImportedReports((current) => {
        const ids = new Set(reports.map((report) => report.id));
        return sortByTimestamp([...reports, ...current.filter((item) => !ids.has(item.id))]);
      });
      setSelectedReportId(reports[0].id);
    });
  }, [hydrated, loadingBackendProjects, backendProjects]);

  function handleNavigateToNewScan() {
    if (!scanTargetPath.trim() && selectedReportSummary?.target) {
      setScanTargetPath(selectedReportSummary.target);
      setScanSourceMode("folder");
    }
    setActiveAppTab("new-scan");
  }

  function handleRescanProject(project: BackendProject, scan: BackendProjectScan) {
    resetScanMonitor();
    const defaults = readScanDefaults();
    setScanLanguage(isScanLanguage(scan.language) ? scan.language : defaults.language);
    setScanEnableAi(scan.ai_requested ?? defaults.enableAi);
    setScanMaxDepth(String(scan.max_analysis_depth ?? DEFAULT_ANALYSIS_DEPTH));
    if (project.path.startsWith("https://")) {
      setScanSourceMode("git");
      setScanGitUrl(project.path);
      setScanGitBranch(scan.git_branch ?? "");
    } else if (project.path.startsWith("Uploaded:")) {
      setScanSourceMode("zip");
      setScanZipFile(null);
    } else if (project.path.startsWith("Snippet:")) {
      setScanSourceMode("snippet");
      setScanSnippetCode("");
      setScanSnippetFilename("snippet.py");
    } else {
      setScanSourceMode("folder");
      setScanTargetPath(project.path);
    }
    setActiveAppTab("new-scan");
  }

  function resetScanMonitor() {
    if (!scanJobId) return;
    setScanJobId(null);
    setScanJobStatus(null);
    setScanJobProgress(emptyScanJobProgress);
    setScanEvents([]);
    setScanJobError(null);
  }

  function handleNewScanFromDashboard() {
    resetScanMonitor();
    handleNavigateToNewScan();
  }

  async function handleDeleteProject(projectId: string, projectName: string) {
    if (typeof window !== "undefined" && !window.confirm(`Delete project "${projectName}" and all its saved audits?`)) {
      return;
    }
    try {
      await deleteBackendProject(projectId);
      setImportedReports((current) => current.filter((r) => r.projectId !== projectId));
      if (historyProjectId === projectId) {
        setHistoryProjectId(null);
        setHistoryScanId(null);
      }
      await refreshBackendProjects();
      toast.success("Project deleted", { description: `Removed "${projectName}" from audit history.` });
    } catch (error) {
      toast.error("Delete failed", {
        description: error instanceof Error ? error.message : "Unable to delete project.",
      });
    }
  }

  async function handleCancelScan() {
    if (!scanJobId) return;
    try {
      const updated = await cancelBackendScan(scanJobId);
      applyScanJob(backendJobToUiJob(updated));
      if (updated.status === "queued" || updated.status === "running") {
        toast("Cancellation requested", { description: "The scan will stop at the next checkpoint." });
      }
    } catch (error) {
      toast.error("Cancel failed", {
        description: error instanceof Error ? error.message : "Unable to cancel scan.",
      });
    }
  }

  async function handleDeleteScan(scanId: string) {
    if (typeof window !== "undefined" && !window.confirm("Delete this audit run from history?")) {
      return;
    }
    try {
      await deleteBackendScan(scanId);
      setImportedReports((current) => current.filter((r) => r.scanId !== scanId));
      if (historyScanId === scanId) {
        setHistoryScanId(null);
      }
      await refreshBackendProjects();
      toast.success("Audit deleted");
    } catch (error) {
      toast.error("Delete failed", {
        description: error instanceof Error ? error.message : "Unable to delete scan.",
      });
    }
  }

  function applyScanJob(job: NonNullable<ScanJobResponse["job"]>) {
    setScanJobId(job.id);
    setScanJobStatus(job.status);
    setScanJobProgress(job.progress ?? emptyScanJobProgress);
    setScanJobLogs(job.logs ?? []);
    if (job.events) setScanEvents(toScanEvents(job.events));
    setScanJobError(job.error ?? null);
  }

  const finalizeCompletedScan = useEffectEvent(
    async (job: NonNullable<ScanJobResponse["job"]>) => {
      if (handledScanJobRef.current === job.id) {
        return;
      }

      handledScanJobRef.current = job.id;

      let result;
      try {
        result = await getBackendScanResults(job.id);
      } catch {
        setScanJobError("The scan finished, but its report could not be loaded. Reopen it from the overview page.");
        void refreshBackendProjects();
        return;
      }
      const finalErrors = result.summary.errors ?? [];
      const finalProgress: ScanJobProgress = {
        ...scanJobProgress,
        stage: "completed",
        message: "Scan completed.",
        totalFiles: result.summary.files_scanned,
        filesScanned: result.summary.files_scanned,
        filesProcessed: result.summary.files_scanned,
        findings: result.summary.total_vulnerabilities,
        errors: finalErrors.length,
        durationSeconds: result.summary.duration_seconds ?? scanJobProgress.durationSeconds,
      };
      setScanJobProgress(finalProgress);
      const apiReport = normalizeBackendScanResult(result);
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

      if (activeAppTab === "new-scan") {
        setHistoryProjectId(apiReport.projectId ?? null);
        setHistoryScanId(result.scan_id);
        setHistoryResultLoading(false);
        startTransition(() => {
          setSelectedReportId(nextSelectedReportId);
          setSelectedFindingKey(null);
          setFilters(emptyFilters);
        });
        setLoadedWorkspaceReport(null);
        setReportError(null);
      }
      await refreshWorkspaceReports(false);
      await refreshBackendProjects();
      if (activeAppTab === "new-scan") {
        setActiveAppTab((current) => current === "new-scan" ? "scan-results" : current);
      }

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
        : "AI triage was off for this run.";

      if (filesScanned === 0) {
        toast("Scan finished with no supported files", {
          description: `Check the target path or local analyzer availability. ${aiDetail}`,
        });
        return;
      }

      const notify = finalErrors.length || (aiRequested && !aiEnabled) ? toast.warning : toast.success;
      notify(finalErrors.length ? "Scan complete with analysis warnings" : "Local scan complete", {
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
      void refreshBackendProjects();
      if (job.status === "cancelled") {
        toast("Scan cancelled");
      } else {
        toast.error("Scan failed", { description: job.error ?? "Unable to run the local scan." });
      }
    },
  );

  useEffect(() => {
    if (!scanJobId || !scanRunning) {
      return;
    }

    let cancelled = false;
    let intervalId: number | null = null;
    let source: EventSource | null = null;
    let polling = false;

    const handleBackendUpdate = async (backendJob: BackendScanJob) => {
      if (cancelled) return;
      const data = backendJobToUiJob(backendJob);
      applyScanJob(data);
      if (data.status === "completed") {
        source?.close();
        await finalizeCompletedScan(data);
      } else if (data.status === "failed" || data.status === "cancelled") {
        source?.close();
        finalizeFailedScan(data);
      }
    };

    const pollJob = async () => {
      if (polling) return;
      polling = true;
      try {
        const backendJob = await getBackendScanStatus(scanJobId);
        await handleBackendUpdate(backendJob);
      } catch {
        if (cancelled) return;
        setScanJobError("Lost connection to the server. The dashboard is retrying…");
      } finally {
        polling = false;
      }
    };

    const startPolling = () => {
      if (intervalId !== null) return;
      void pollJob();
      intervalId = window.setInterval(() => {
        void pollJob();
      }, 1500);
    };

    if (typeof EventSource !== "undefined") {
      try {
        source = new EventSource(getBackendScanStreamUrl(scanJobId));
        source.addEventListener("status", (event) => {
          try {
            const parsed = JSON.parse((event as MessageEvent<string>).data) as BackendScanJob;
            void handleBackendUpdate(parsed);
          } catch {
            // ignore malformed frame
          }
        });
        source.onerror = () => {
          source?.close();
          source = null;
          if (!cancelled) startPolling();
        };
      } catch {
        startPolling();
      }
    } else {
      startPolling();
    }

    return () => {
      cancelled = true;
      source?.close();
      if (intervalId !== null) window.clearInterval(intervalId);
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
  const loadingSelectedReport = Boolean(
    effectiveSelectedReportId &&
      !selectedImportedReport &&
      selectedWorkspaceReport &&
      loadedWorkspaceReport?.id !== effectiveSelectedReportId &&
      !reportError,
  );

  const allFindings = selectedReport?.findings ?? [];

  useEffect(() => {
    const wanted = pendingFindingIdRef.current;
    if (!wanted) return;
    const target = allFindings.find((f) => f.id === wanted);
    if (target) {
      pendingFindingIdRef.current = null;
      handleOpenFinding(target);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [allFindings]);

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

      if (filters.status !== "all" && finding.status !== filters.status) {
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
      : filteredFindings[0]?.key ?? null;

  const selectedFinding =
    filteredFindings.find((finding) => finding.key === effectiveSelectedFindingKey) ??
    null;

  function handleSelectReport(reportId: string) {
    ++historyLoadRequestRef.current;
    setHistoryProjectId(null);
    setHistoryScanId(null);
    setHistoryResultLoading(false);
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
  }

  function handleOpenPath(path: string) {
    handleSelectPath(path);
    setActiveAppTab("code");
  }

  function handleSelectFinding(findingKey: string) {
    startTransition(() => {
      setSelectedFindingKey(findingKey);
    });
    if (typeof window !== "undefined" && window.innerWidth < 1024) {
      setDetailOpen(true);
    }
  }

  function handleSelectFindingByValue(finding: NormalizedFinding) {
    handleSelectFinding(finding.key);
  }

  const latestBackendScan = backendProjects
    .flatMap((project) => project.scans.map((scan) => ({ project, scan })))
    .filter((item) => item.scan.status === "completed")
    .sort((a, b) => (b.scan.started_at ?? "").localeCompare(a.scan.started_at ?? ""))[0];
  const openReportScanId = selectedReportSummary ? reportScanId(selectedReportSummary) : null;
  // The Copilot follows the open scan; with none open it falls back to the newest completed scan.
  const copilotScanId = openReportScanId ?? latestBackendScan?.scan.scan_id ?? null;
  const copilotScanLabel = openReportScanId ? (selectedReportSummary?.shortName ?? null) : (latestBackendScan?.project.name ?? null);

  function handleOpenFindingById(findingId: string) {
    const finding = allFindings.find((item) => item.id === findingId);
    if (!finding) {
      toast.error("Finding not in the open scan", { description: "Open the scan this answer was about, then click the reference again." });
      return;
    }
    handleOpenFinding(finding);
  }

  function handleOpenFinding(finding: NormalizedFinding) {
    handleSelectFinding(finding.key);
    setActiveAppTab("finding-details");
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
    const parsedDepth = Number(scanMaxDepth.trim() || DEFAULT_ANALYSIS_DEPTH);
    const maxDepth = Number.isFinite(parsedDepth)
      ? Math.max(1, Math.min(Math.trunc(parsedDepth), 20))
      : DEFAULT_ANALYSIS_DEPTH;
    if (scanSourceMode === "zip") {
      if (!scanZipFile) {
        toast.error("Choose a zip file", { description: "Drop a .zip of the source code before starting a scan." });
        return;
      }
      setScanJobId(null);
      setScanJobStatus("queued");
      setScanJobProgress({ ...emptyScanJobProgress, stage: "upload", message: "Uploading archive." });
      setScanJobLogs([]);
      setScanEvents([]);
      setScanJobError(null);
      setScanUploadPercent(0);
      handledScanJobRef.current = null;
      try {
        const backendJob = await startBackendUploadScan(
          scanZipFile,
          { enableAi: scanEnableAi, language: scanLanguage, maxAnalysisDepth: maxDepth },
          setScanUploadPercent,
        );
        setScanUploadPercent(null);
        applyScanJob(backendJobToUiJob(backendJob));
        toast("Archive received", { description: "The audit is running. Follow it in the console." });
      } catch (error) {
        const message = error instanceof Error ? error.message : "Unable to upload the archive.";
        setScanUploadPercent(null);
        setScanJobStatus("failed");
        setScanJobError(message);
        toast.error("Upload failed", { description: message });
      }
      return;
    }

    if (scanSourceMode === "git") {
      const repoUrl = scanGitUrl.trim();
      if (!repoUrl) {
        toast.error("Repository URL is required", {
          description: "Enter a public https:// Git repository URL before starting an audit.",
        });
        return;
      }
      setScanJobId(null);
      setScanJobStatus("queued");
      setScanJobProgress({ ...emptyScanJobProgress, stage: "upload", message: "Cloning repository..." });
      setScanJobLogs([]);
      setScanEvents([]);
      setScanJobError(null);
      handledScanJobRef.current = null;
      try {
        const backendJob = await startBackendGitScan({
          repo_url: repoUrl,
          branch: scanGitBranch.trim() || undefined,
          language: scanLanguage,
          strategy: scanEnableAi ? "S1" : "S0",
          enable_ai_verification: scanEnableAi,
          max_analysis_depth: maxDepth,
        });
        applyScanJob(backendJobToUiJob(backendJob));
        toast("Repository cloned", { description: "The audit is running. Follow progress below." });
      } catch (error) {
        const message = error instanceof Error ? error.message : "Unable to clone repository.";
        setScanJobStatus("failed");
        setScanJobError(message);
        toast.error("Git audit failed", { description: message });
      }
      return;
    }

    if (scanSourceMode === "snippet") {
      if (!scanSnippetCode.trim()) {
        toast.error("Code snippet is empty", {
          description: "Paste Python or Java code (or load a sample) before starting an audit.",
        });
        return;
      }
      setScanJobId(null);
      setScanJobStatus("queued");
      setScanJobProgress({ ...emptyScanJobProgress, stage: "upload", message: "Preparing code snippet..." });
      setScanJobLogs([]);
      setScanEvents([]);
      setScanJobError(null);
      handledScanJobRef.current = null;
      try {
        const backendJob = await startBackendSnippetScan({
          code: scanSnippetCode,
          filename: scanSnippetFilename.trim() || "snippet.py",
          language: scanLanguage,
          strategy: scanEnableAi ? "S1" : "S0",
          enable_ai_verification: scanEnableAi,
          max_analysis_depth: maxDepth,
        });
        applyScanJob(backendJobToUiJob(backendJob));
        toast("Snippet submitted", { description: "Running static analysis and AI triage." });
      } catch (error) {
        const message = error instanceof Error ? error.message : "Unable to scan code snippet.";
        setScanJobStatus("failed");
        setScanJobError(message);
        toast.error("Snippet audit failed", { description: message });
      }
      return;
    }

    if (!targetPath) {
      toast.error("Target path is required", {
        description: "Enter a repository folder path before starting a scan.",
      });
      return;
    }

    setScanJobId(null);
    setScanJobStatus("queued");
    setScanJobProgress({
      ...emptyScanJobProgress,
      stage: "queued",
      message: "Submitting local scan request.",
    });
    setScanJobLogs(["Preparing local scan request..."]);
    setScanEvents([]);
    setScanJobError(null);
    handledScanJobRef.current = null;

    try {
      const backendJob = await startBackendScan({
        path: targetPath,
        language: scanLanguage,
        config: {
          enable_ai_verification: scanEnableAi,
          max_analysis_depth: maxDepth,
        },
      });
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

  function handleExportSarif() {
    if (!selectedReport) {
      toast.error("No active report selected to export.");
      return;
    }
    const record = selectedReport as unknown as Record<string, unknown>;
    const scanId = (record.scanId || record.id || record.scan_id) as string | undefined;
    if (scanId && typeof scanId === "string") {
      window.open(getExportSarifUrl(scanId), "_blank");
      toast.success("SARIF export started", {
        description: "Downloading standardized SARIF v2.1.0 document.",
      });
      return;
    }

    // Client-side fallback if running against legacy static JSON
    const sarifDoc = {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Aegis-SAST", version: "3.0" } },
          results: allFindings.map((f) => ({
            ruleId: f.ruleId,
            message: { text: f.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.filePath },
                  region: { startLine: f.line || 1, startColumn: 1 },
                },
              },
            ],
          })),
        },
      ],
    };
    const blob = new Blob([JSON.stringify(sarifDoc, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `aegis-report-${Date.now()}.sarif`;
    a.click();
    URL.revokeObjectURL(url);
    toast.success("SARIF downloaded", {
      description: `Exported ${allFindings.length} findings as SARIF v2.1.0.`,
    });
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
      const fingerprint = allFindings.find((finding) => finding.key === findingKey)?.fingerprint;
      if (fingerprint) {
        void syncReviewerDisposition(fingerprint, disposition).catch((error: unknown) => {
          toast.warning("Review saved locally", {
            description: error instanceof Error ? error.message : "Unable to sync this decision to the scanner.",
          });
        });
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

  const explorer = (
    <ReportSidebar
      reports={reportEntries}
      selectedReportId={effectiveSelectedReportId}
      onSelectReport={handleSelectReport}
      onRefresh={() => void refreshWorkspaceReports(true)}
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
      <div className="hidden md:flex">
        <AppRail
          activeTab={activeAppTab === "finding-details" ? "scan-results" : activeAppTab}
          onTabChange={setActiveAppTab}
          findingsCount={allFindings.filter((f) => f.status !== "suppressed").length}
        />
      </div>

      {/* Main Workspace Area */}
      <div className="flex flex-1 flex-col overflow-hidden min-w-0">
        <nav className="flex gap-1 overflow-x-auto border-b border-border bg-surface px-3 py-2 md:hidden">
          {[
            ["dashboard", "Dashboard"],
            ["autonomous", "Autonomous Agent"],
            ["scan-results", "Issues"],
            ["new-scan", "Scans"],
            ["evaluate", "Evaluate"],
            ["integrations", "CI/CD"],
            ["reports", "Reports"],
            ["team", "Team"],
            ["settings", "Settings"],
          ].map(([tab, label]) => (
            <button
              key={tab}
              type="button"
              onClick={() => setActiveAppTab(tab)}
              aria-current={activeAppTab === tab ? "page" : undefined}
              className={`whitespace-nowrap rounded px-2.5 py-1.5 text-[12px] font-medium ${
                activeAppTab === tab
                  ? "bg-primary/10 text-primary"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {label}
            </button>
          ))}
        </nav>
        {/* TopBar */}
        <TopBar
          report={selectedReportSummary}
          reportsLoaded={reportEntries.length}
          reviewedLocally={Object.keys(reviewStore).length}
          selectedFamily={selectedQuickFamily}
          onSelectFamily={handleSelectQuickFamily}
          onImport={handleImportRequest}
          onCopyLink={() => void handleCopyReportLink()}
          onRefresh={() => void refreshWorkspaceReports(true)}
          onExport={handleExportFeedback}
          onExportSarif={handleExportSarif}
          onExportPatch={handleExportPatch}
          onRunScan={handleNavigateToNewScan}
          copyLinkDisabled={!shareableWorkspaceReport}
          scanPending={scanRunning}
          findings={allFindings}
          onOpenExplorer={() => setExplorerOpen(true)}
        />

        {/* Dynamic Page Router based on activeAppTab */}
        {activeAppTab === "dashboard" ? (
          <DashboardOverviewPage
            projects={backendProjects}
            onOpenScan={(scanId, projectId) => handleSelectHistoryScan(scanId, projectId)}
            onRescanProject={handleRescanProject}
            onDeleteProject={(projectId, projectName) => void handleDeleteProject(projectId, projectName)}
            onDeleteScan={(scanId) => void handleDeleteScan(scanId)}
            onNavigateTab={setActiveAppTab}
            onRefresh={refreshBackendProjects}
            onNewScan={handleNewScanFromDashboard}
            loading={loadingBackendProjects}
            error={backendProjectsError}
          />
        ) : activeAppTab === "autonomous" ? (
          <AutonomousAgentPage
            projects={backendProjects}
            defaultTargetPath={selectedReportSummary?.target || ""}
            scanId={copilotScanId}
            scanLabel={copilotScanLabel}
            onOpenFinding={(findingId, runId) => {
              if (allFindings.some((f) => f.id === findingId)) {
                handleOpenFindingById(findingId);
                return;
              }
              if (runId) {
                // Cảnh báo thuộc lượt chạy tự trị khác lượt quét đang mở: nạp lượt quét của run đó rồi mở cảnh báo.
                pendingFindingIdRef.current = findingId;
                handleSelectHistoryScan(runId);
              } else {
                handleOpenFindingById(findingId);
              }
            }}
            onRunCompleted={() => {
              void refreshBackendProjects();
            }}
          />
        ) : activeAppTab === "new-scan" ? (
          <NewScanPage
            sourceMode={scanSourceMode}
            onSourceModeChange={setScanSourceMode}
            zipFile={scanZipFile}
            onZipFileChange={setScanZipFile}
            uploadPercent={scanUploadPercent}
            gitUrl={scanGitUrl}
            onGitUrlChange={setScanGitUrl}
            gitBranch={scanGitBranch}
            onGitBranchChange={setScanGitBranch}
            snippetCode={scanSnippetCode}
            onSnippetCodeChange={setScanSnippetCode}
            snippetFilename={scanSnippetFilename}
            onSnippetFilenameChange={setScanSnippetFilename}
            targetPath={scanTargetPath}
            onTargetPathChange={setScanTargetPath}
            language={scanLanguage}
            onLanguageChange={setScanLanguage}
            maxDepth={scanMaxDepth}
            onMaxDepthChange={setScanMaxDepth}
            enableAi={scanEnableAi}
            onEnableAiChange={setScanEnableAi}
            status={scanJobStatus}
            events={scanEvents}
            error={scanJobError}
            scanPending={scanRunning || scanUploadPercent !== null}
            activeReport={selectedReportSummary}
            onStart={() => void handleRunScan()}
            onCancel={scanRunning && scanJobId ? () => void handleCancelScan() : undefined}
            onOpenResults={() => scanJobId && scanJobStatus === "completed"
              ? handleSelectHistoryScan(scanJobId)
              : setActiveAppTab("scan-results")}
          />
        ) : activeAppTab === "scan-results" ? (
          <ScanResultsPage
            report={selectedReport}
            summary={selectedReportSummary}
            loading={loadingSelectedReport || loadingWorkspaceReports || historyResultLoading}
            error={reportError || listError}
            projects={backendProjects}
            selectedProjectId={historyProjectId ?? selectedReportSummary?.projectId ?? null}
            selectedScanId={historyProjectId ? historyScanId : selectedReportSummary?.scanId ?? null}
            historyLoading={loadingBackendProjects}
            historyError={backendProjectsError}
            onSelectProject={handleSelectHistoryProject}
            onSelectScan={(scanId) => handleSelectHistoryScan(scanId)}
            onOpenFinding={handleOpenFinding}
            onBulkDisposition={(keys, disposition) => {
              keys.forEach((k) => handleSetDisposition(k, disposition));
            }}
            onExportSarif={handleExportSarif}
            onRescan={handleNavigateToNewScan}
            onOpenFixQueue={() => setActiveAppTab("integrations")}
          />
        ) : activeAppTab === "finding-details" && selectedFinding ? (
          <VulnerabilityDetailsPage
            key={selectedFinding.key}
            finding={{
              ...selectedFinding,
              reviewerDisposition: reviewStore[selectedFinding.key]?.disposition ?? selectedFinding.reviewerDisposition,
            }}
            projectName={selectedReportSummary?.shortName}
            scanId={selectedReportSummary ? reportScanId(selectedReportSummary) : null}
            allFindings={filteredFindings}
            onBack={() => setActiveAppTab("scan-results")}
            onSelectFinding={handleSelectFindingByValue}
            onFalsePositive={() => handleSetDisposition(selectedFinding.key, "false-positive")}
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
        ) : activeAppTab === "evaluate" ? (
          <EvaluatePage
            scanId={selectedReportSummary ? reportScanId(selectedReportSummary) : null}
            projectName={selectedReportSummary?.shortName}
            findings={allFindings}
            onOpenFinding={(key) => {
              handleSelectFinding(key);
              setActiveAppTab("finding-details");
            }}
          />
        ) : activeAppTab === "reports" ? (
          <ReportsPage
            projects={backendProjects}
            onOpenScan={(scanId, projectId) => handleSelectHistoryScan(scanId, projectId)}
            onDeleteScan={(scanId) => void handleDeleteScan(scanId)}
            onRunScan={handleNavigateToNewScan}
            scanPending={scanRunning}
          />
        ) : activeAppTab === "integrations" ? (
          <IntegrationsPage
            projects={backendProjects}
            onScanStarted={(scanId) => {
              void refreshBackendProjects();
              setActiveAppTab("new-scan");
              setScanJobId(scanId);
              setScanJobStatus("running");
            }}
          />
        ) : activeAppTab === "team" ? (
          <TeamAccessPage />
        ) : activeAppTab === "settings" ? (
          <SettingsPage />
        ) : (
          <ScanResultsPage
            report={selectedReport}
            summary={selectedReportSummary}
            loading={loadingSelectedReport || loadingWorkspaceReports || historyResultLoading}
            error={reportError || listError}
            projects={backendProjects}
            selectedProjectId={historyProjectId ?? selectedReportSummary?.projectId ?? null}
            selectedScanId={historyProjectId ? historyScanId : selectedReportSummary?.scanId ?? null}
            historyLoading={loadingBackendProjects}
            historyError={backendProjectsError}
            onSelectProject={handleSelectHistoryProject}
            onSelectScan={(scanId) => handleSelectHistoryScan(scanId)}
            onOpenFinding={handleOpenFinding}
            onBulkDisposition={(keys, disposition) => {
              keys.forEach((k) => handleSetDisposition(k, disposition));
            }}
            onExportSarif={handleExportSarif}
            onRescan={handleNavigateToNewScan}
            onOpenFixQueue={() => setActiveAppTab("integrations")}
          />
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

      {hydrated && (
        <CopilotLayer
          scanId={copilotScanId}
          scanLabel={copilotScanLabel}
          finding={
            (activeAppTab === "finding-details" || activeAppTab === "vulnerabilities") && selectedFinding
              ? { id: selectedFinding.id, title: `${selectedFinding.family.replace(/_/g, " ").toLowerCase()} · ${selectedFinding.fileName}:${selectedFinding.line ?? "?"}` }
              : null
          }
          findings={allFindings}
          projects={backendProjects}
          onNavigate={setActiveAppTab}
          onOpenFinding={handleOpenFinding}
          onOpenFindingById={handleOpenFindingById}
          onOpenScan={(scanId, projectId) => {
            handleSelectHistoryScan(scanId, projectId);
            setActiveAppTab("scan-results");
          }}
          onImport={handleImportRequest}
          onExportSarif={selectedReportSummary ? handleExportSarif : undefined}
        />
      )}

      <Toaster position="bottom-right" />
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
