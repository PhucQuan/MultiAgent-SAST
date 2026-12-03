"use client";

import {
  ChevronRight,
  Download,
  FileCode,
  FolderGit2,
  Moon,
  PanelLeft,
  Play,
  RefreshCw,
  Search,
  Sparkles,
  Sun,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { useTheme } from "@/lib/theme";
import { openCommandPalette, toggleCopilot } from "@/components/copilot/copilot-layer";
import type { NormalizedFinding, ReportSummaryCard } from "@/lib/report-types";

interface TopBarProps {
  report: ReportSummaryCard | null;
  reportsLoaded: number;
  reviewedLocally: number;
  selectedFamily?: string | null;
  onSelectFamily?: (family: string | null) => void;
  onImport: () => void;
  onCopyLink: () => void;
  onRefresh: () => void;
  onExport: () => void;
  onExportSarif?: () => void;
  onExportPatch?: () => void;
  onRunScan: () => void;
  copyLinkDisabled: boolean;
  scanPending: boolean;
  findings: NormalizedFinding[];
  onOpenExplorer?: () => void;
}

export function TopBar({
  report,
  selectedFamily,
  onSelectFamily,
  onImport,
  onRefresh,
  onExportSarif,
  onExportPatch,
  onRunScan,
  scanPending,
  findings,
  onOpenExplorer,
}: TopBarProps) {
  const { theme, toggleTheme } = useTheme();

  const actionable =
    (report?.triageSummary.confirmed ?? 0) + (report?.triageSummary.likely ?? 0);
  const suppressed = report?.triageSummary.suppressed ?? 0;

  const familyPills = [
    { id: "CWE-89", name: "CWE-89 SQLi", family: "SQL_INJECTION" },
    { id: "CWE-78", name: "CWE-78 Command", family: "COMMAND_INJECTION" },
    { id: "CWE-22", name: "CWE-22 Path Traversal", family: "PATH_TRAVERSAL" },
    { id: "CWE-502", name: "CWE-502 Deser", family: "INSECURE_DESERIALIZATION" },
  ].map((pill) => ({
    ...pill,
    count: findings.filter((finding) => finding.family === pill.family).length,
  }));

  const precision = report?.metrics.precision;
  const owaspScore = report?.metrics.owaspScore;

  return (
    <header className="flex h-16 w-full items-center justify-between border-b border-border bg-white px-5 select-none dark:bg-slate-900">
      {/* Left: Breadcrumbs */}
      <div className="flex min-w-0 items-center gap-3 pr-3">
        {/* Breadcrumb */}
        <div className="flex shrink-0 items-center gap-1.5 text-[13px] font-medium text-slate-500 dark:text-slate-400">
          <FolderGit2 className="h-4 w-4 text-slate-400 shrink-0" />
          <span className="hover:text-slate-800 dark:hover:text-slate-200">
            Projects
          </span>
          <ChevronRight className="h-3.5 w-3.5 text-slate-300 dark:text-slate-600 shrink-0" />
          <span
            title={report ? `${report.scanProfile} · ${report.timestamp ?? ""}` : undefined}
            className="font-semibold text-slate-900 dark:text-slate-100 max-w-[260px] truncate"
          >
            {(report?.shortName || "Workspace").replace(/^aegis[-._]/i, "")}
          </span>
        </div>
      </div>

      {/* Center: global search / command palette */}
      <button
        type="button"
        onClick={openCommandPalette}
        aria-label="Search or jump to (Ctrl+K)"
        className="mx-3 hidden h-9 w-full max-w-[380px] flex-1 items-center gap-2.5 rounded-lg border border-slate-200 bg-slate-50 px-3 text-left text-[12.5px] text-slate-400 transition hover:border-slate-300 hover:bg-white md:flex"
      >
        <Search className="h-3.5 w-3.5" />
        <span className="flex-1 truncate">Search findings, files, CWE, or ask...</span>
        <kbd className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-500">Ctrl K</kbd>
      </button>

      {/* Right: Telemetry Badges, Theme Toggle, Actions */}
      <div className="flex shrink-0 items-center gap-2.5">
        <button
          type="button"
          onClick={onOpenExplorer}
          aria-label="Open scan explorer"
          title="Open scan explorer"
          className="flex h-8.5 w-8.5 items-center justify-center rounded-lg border border-border text-muted-foreground hover:bg-surface-muted hover:text-foreground lg:hidden"
        >
          <PanelLeft className="h-4 w-4" />
        </button>
        {/* Metrics */}
        <div className="hidden items-center gap-2 lg:flex">
          {precision != null && (
            <div className="flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-[12px] font-medium text-slate-700 dark:border-slate-800 dark:bg-slate-850 dark:text-slate-300">
              <span className="text-slate-500">Precision:</span>
              <span className="font-mono font-bold text-slate-900 dark:text-slate-100">{`${(precision * 100).toFixed(1)}%`}</span>
            </div>
          )}

          <div className="flex items-center gap-1.5 rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[12px] font-medium text-rose-700 dark:border-rose-900/40 dark:bg-rose-950/40 dark:text-rose-400">
            <span className="font-mono font-bold">{actionable}</span>
            <span>Actionable</span>
          </div>

          <div className="flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-100 px-2.5 py-1 text-[12px] font-medium text-slate-700 dark:border-slate-800 dark:bg-slate-800 dark:text-slate-300">
            <span className="font-mono font-bold">{suppressed}</span>
            <span>Suppressed</span>
          </div>
        </div>

        <button
          type="button"
          onClick={toggleCopilot}
          title="Ask the Copilot (Ctrl+J)"
          aria-label="Toggle Copilot"
          className="flex h-8 items-center gap-1.5 rounded-md border border-[#cfd8f5] bg-[#f6f8ff] px-2.5 text-[12px] font-semibold text-[#3659c9] transition-colors hover:bg-[#e8edff]"
        >
          <Sparkles className="h-3.5 w-3.5" />
          <span className="hidden xl:inline">Copilot</span>
        </button>

        {/* Theme Toggle Button */}
        <button
          type="button"
          onClick={toggleTheme}
          title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
          aria-label="Toggle Light/Dark Theme"
          className="flex h-8 w-8 items-center justify-center rounded-md border border-slate-200 text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 dark:border-slate-800 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
        >
          {theme === "dark" ? (
            <Sun className="h-4 w-4 text-amber-400" />
          ) : (
            <Moon className="h-4 w-4 text-slate-700" />
          )}
        </button>

        {/* Export Actions */}
        {onExportSarif && (
          <Button
            variant="outline"
            size="sm"
            onClick={onExportSarif}
            title="Download SARIF v2.1.0 document"
            className="hidden h-8 gap-1.5 rounded-md border-slate-200 bg-white px-2.5 text-[12px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700 lg:inline-flex"
          >
            <Download className="h-3.5 w-3.5 text-slate-500" />
            <span>SARIF</span>
          </Button>
        )}

        {onExportPatch && (
          <Button
            variant="outline"
            size="sm"
            onClick={onExportPatch}
            title="Download unified diff patch"
            className="hidden h-8 gap-1.5 rounded-md border-slate-200 bg-white px-2.5 text-[12px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700 lg:inline-flex"
          >
            <FileCode className="h-3.5 w-3.5 text-blue-600" />
            <span>.patch</span>
          </Button>
        )}

        {/* Trigger Scan Button */}
        <Button
          size="sm"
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
    </header>
  );
}
