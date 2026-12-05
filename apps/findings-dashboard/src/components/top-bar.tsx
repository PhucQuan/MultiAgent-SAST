"use client";

import {
  ChevronDown,
  ChevronRight,
  Download,
  FileCode,
  Moon,
  PanelLeft,
  Play,
  RefreshCw,
  Search,
  Sun,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { useTheme } from "@/lib/theme";
import { openCommandPalette } from "@/components/copilot/copilot-layer";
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

export function ThemeToggle() {
  const { theme, toggleTheme } = useTheme();
  return (
    <button
      type="button"
      onClick={toggleTheme}
      title={theme === "dark" ? "Light theme" : "Dark theme"}
      aria-label="Toggle Light/Dark Theme"
      className="flex h-8 w-8 items-center justify-center rounded-md border border-border bg-surface text-muted-foreground transition-colors hover:bg-surface-2 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
    >
      {theme === "dark" ? (
        <Sun strokeWidth={1.6} className="h-4 w-4" />
      ) : (
        <Moon strokeWidth={1.6} className="h-4 w-4" />
      )}
    </button>
  );
}

export function TopBar({
  report,
  onExportSarif,
  onExportPatch,
  onRunScan,
  scanPending,
  onOpenExplorer,
}: TopBarProps) {
  return (
    <header className="flex h-12 w-full shrink-0 items-center justify-between border-b border-border bg-surface px-3 select-none sm:px-4">
      <div className="flex min-w-0 items-center gap-2 pr-3">
        <button
          type="button"
          onClick={onOpenExplorer}
          aria-label="Open scan explorer"
          title="Open scan explorer"
          className="flex h-8 w-8 items-center justify-center rounded-md border border-border text-muted-foreground hover:bg-surface-2 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent lg:hidden"
        >
          <PanelLeft className="h-4 w-4" />
        </button>
        <div className="flex min-w-0 items-center gap-1.5 text-[12px] text-muted-foreground">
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

      <button
        type="button"
        onClick={openCommandPalette}
        aria-label="Search or jump to (Ctrl+K)"
        className="mx-3 hidden h-8 w-full max-w-[360px] flex-1 items-center gap-2 rounded-md border border-border bg-surface-2 px-2.5 text-left text-[12px] text-muted-foreground transition-colors hover:border-accent hover:bg-surface md:flex focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
      >
        <Search strokeWidth={1.6} className="h-4 w-4 shrink-0" />
        <span className="flex-1 truncate">Filter issues, CWE, files...</span>
        <kbd className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
          Ctrl K
        </kbd>
      </button>

      <div className="flex shrink-0 items-center gap-1.5">
        <ThemeToggle />

        {(onExportSarif || onExportPatch) && (
          <details className="group relative">
            <summary className="flex h-8 cursor-pointer list-none items-center gap-1.5 rounded-md border border-border bg-surface px-2.5 text-[12px] font-medium text-foreground transition-colors hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent">
              <Download className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.7} />
              Export
              <ChevronDown className="h-3 w-3 text-muted-foreground transition-transform group-open:rotate-180" />
            </summary>
            <div className="absolute right-0 top-full z-30 mt-1 min-w-36 rounded-md border border-border bg-surface p-1 shadow-sm">
              {onExportSarif && (
                <button
                  type="button"
                  onClick={onExportSarif}
                  className="flex w-full items-center gap-2 rounded px-2.5 py-2 text-left text-[12px] text-foreground hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                >
                  <Download className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.7} />
                  Export SARIF
                </button>
              )}
              {onExportPatch && (
                <button
                  type="button"
                  onClick={onExportPatch}
                  className="flex w-full items-center gap-2 rounded px-2.5 py-2 text-left text-[12px] text-foreground hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                >
                  <FileCode className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.7} />
                  Export .patch
                </button>
              )}
            </div>
          </details>
        )}

        <Button
          size="sm"
          onClick={onRunScan}
          disabled={scanPending}
          className="h-8 gap-1.5 rounded-md bg-primary px-3 text-[12px] font-medium text-primary-foreground hover:opacity-90 focus-visible:ring-2 focus-visible:ring-accent disabled:cursor-not-allowed disabled:opacity-60"
        >
          {scanPending ? (
            <RefreshCw className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Play className="h-3.5 w-3.5 fill-current" />
          )}
          <span>{scanPending ? "Scanning..." : "Run Scan"}</span>
        </Button>
      </div>
    </header>
  );
}
