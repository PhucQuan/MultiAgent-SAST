"use client";

import {
  ChevronRight,
  Download,
  FileCode,
  MessageSquare,
  Moon,
  PanelLeft,
  Play,
  RefreshCw,
  Search,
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
  onExportSarif,
  onExportPatch,
  onRunScan,
  scanPending,
  onOpenExplorer,
}: TopBarProps) {
  const { theme, toggleTheme } = useTheme();

  const suppressed = report?.triageSummary.suppressed ?? 0;
  const openCount = Math.max(0, (report?.totalFindings ?? 0) - suppressed);

  return (
    <header className="flex h-13 w-full shrink-0 items-center justify-between border-b border-border bg-surface px-4 select-none sm:px-5">
      {/* Left: Clean Breadcrumb */}
      <div className="flex min-w-0 items-center gap-2 pr-3">
        <button
          type="button"
          onClick={onOpenExplorer}
          aria-label="Open scan explorer"
          title="Open scan explorer"
          className="flex h-7.5 w-7.5 items-center justify-center rounded border border-border text-muted-foreground hover:bg-surface-muted hover:text-foreground lg:hidden"
        >
          <PanelLeft className="h-3.5 w-3.5" />
        </button>
        <div className="flex min-w-0 items-center gap-1.5 text-[12.5px] text-muted-foreground">
          <span>Projects</span>
          <ChevronRight className="h-3.5 w-3.5 shrink-0 opacity-50" />
          <span
            title={report ? `${report.scanProfile} · ${report.timestamp ?? ""}` : undefined}
            className="max-w-[240px] truncate font-semibold text-foreground"
          >
            {(report?.shortName || "All Projects").replace(/^aegis[-._]/i, "")}
          </span>
        </div>
      </div>

      {/* Center: Compact Enterprise Search */}
      <button
        type="button"
        onClick={openCommandPalette}
        aria-label="Search or jump to (Ctrl+K)"
        className="mx-3 hidden h-8 w-full max-w-[360px] flex-1 items-center gap-2 rounded border border-border bg-surface-muted px-2.5 text-left text-[12px] text-muted-foreground transition-colors hover:border-input hover:bg-surface md:flex"
      >
        <Search strokeWidth={1.6} className="h-3.5 w-3.5 shrink-0" />
        <span className="flex-1 truncate">Filter issues, CWE, files...</span>
        <kbd className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
          Ctrl K
        </kbd>
      </button>

      {/* Right: Operational Controls */}
      <div className="flex shrink-0 items-center gap-2">
        <div className="hidden items-center gap-3 border-r border-border pr-3 text-[11.5px] xl:flex">
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <i className="h-2 w-2 rounded-xs bg-[#d92d20]" />
            <strong className="font-mono text-foreground">{openCount}</strong> Open
          </span>
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <i className="h-2 w-2 rounded-xs bg-[#079455]" />
            <strong className="font-mono text-foreground">{suppressed}</strong> Dismissed
          </span>
        </div>

        <button
          type="button"
          onClick={toggleCopilot}
          title="Security Assistant (Ctrl+J)"
          aria-label="Toggle Assistant"
          className="flex h-8 items-center gap-1.5 rounded border border-border bg-surface px-2.5 text-[12px] font-medium text-foreground transition-colors hover:bg-surface-muted"
        >
          <MessageSquare strokeWidth={1.6} className="h-3.5 w-3.5 text-muted-foreground" />
          <span className="hidden xl:inline">Assistant</span>
        </button>

        <button
          type="button"
          onClick={toggleTheme}
          title={theme === "dark" ? "Light theme" : "Dark theme"}
          aria-label="Toggle Light/Dark Theme"
          className="flex h-8 w-8 items-center justify-center rounded border border-border bg-surface text-muted-foreground transition-colors hover:bg-surface-muted hover:text-foreground"
        >
          {theme === "dark" ? (
            <Sun strokeWidth={1.6} className="h-3.5 w-3.5" />
          ) : (
            <Moon strokeWidth={1.6} className="h-3.5 w-3.5" />
          )}
        </button>

        {onExportSarif && (
          <Button
            variant="outline"
            size="sm"
            onClick={onExportSarif}
            title="Export SARIF v2.1.0"
            className="hidden h-8 gap-1.5 rounded border-border bg-surface px-2.5 text-[12px] font-medium text-foreground hover:bg-surface-muted lg:inline-flex"
          >
            <Download strokeWidth={1.6} className="h-3.5 w-3.5 text-muted-foreground" />
            <span>SARIF</span>
          </Button>
        )}

        {onExportPatch && (
          <Button
            variant="outline"
            size="sm"
            onClick={onExportPatch}
            title="Export Unified Diff Patch"
            className="hidden h-8 gap-1.5 rounded border-border bg-surface px-2.5 text-[12px] font-medium text-foreground hover:bg-surface-muted lg:inline-flex"
          >
            <FileCode strokeWidth={1.6} className="h-3.5 w-3.5 text-muted-foreground" />
            <span>.patch</span>
          </Button>
        )}

        <Button
          size="sm"
          onClick={onRunScan}
          disabled={scanPending}
          className="h-8 gap-1.5 rounded bg-primary px-3 text-[12px] font-medium text-primary-foreground hover:opacity-95"
        >
          {scanPending ? (
            <RefreshCw className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Play className="h-3 w-3 fill-current" />
          )}
          <span>{scanPending ? "Scanning..." : "Run Scan"}</span>
        </Button>
      </div>
    </header>
  );
}
