"use client";

import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Clock3,
  FolderOpen,
  LoaderCircle,
  Play,
  ShieldAlert,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { ReportSummaryCard } from "@/lib/report-types";

export interface ScanProgressView {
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
}

interface NewScanPageProps {
  targetPath: string;
  onTargetPathChange: (path: string) => void;
  maxDepth: string;
  onMaxDepthChange: (depth: string) => void;
  enableAi: boolean;
  onEnableAiChange: (enabled: boolean) => void;
  status: string | null;
  progress: ScanProgressView;
  logs: string[];
  error: string | null;
  scanPending: boolean;
  activeReport: ReportSummaryCard | null;
  onStart: () => void;
  onOpenResults: () => void;
}

export function NewScanPage({
  targetPath,
  onTargetPathChange,
  maxDepth,
  onMaxDepthChange,
  enableAi,
  onEnableAiChange,
  status,
  progress,
  logs,
  error,
  scanPending,
  activeReport,
  onStart,
  onOpenResults,
}: NewScanPageProps) {
  const processed = progress.filesProcessed ?? progress.filesScanned;
  const percent =
    progress.totalFiles && processed !== null
      ? Math.min(100, Math.round((processed / progress.totalFiles) * 100))
      : null;
  const complete = status === "completed" || status === "partial";

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-[#f5f6f8] p-4 sm:p-6">
      <div className="mx-auto w-full max-w-[1180px] space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <p className="text-xs font-medium text-[#7b818c]">Projects / New scan</p>
            <h1 className="mt-1 text-[24px] font-semibold tracking-[-0.03em] text-[#20232a]">
              New Scan
            </h1>
            <p className="mt-1 text-sm text-[#737984]">
              Scan a source path available to the backend and follow its live pipeline progress.
            </p>
          </div>
          {complete && (
            <Button variant="outline" onClick={onOpenResults} className="gap-2">
              View scan results <ArrowRight className="h-4 w-4" />
            </Button>
          )}
        </div>

        <div className="grid gap-5 lg:grid-cols-[minmax(0,1.15fr)_minmax(320px,.85fr)]">
          <section className="dashboard-card p-5 sm:p-6">
            <div className="flex items-center gap-2">
              <FolderOpen className="h-4 w-4 text-[#3659c9]" />
              <h2 className="text-sm font-semibold text-[#252a33]">Source folder</h2>
            </div>

            <div className="mt-4 rounded-xl border border-dashed border-[#cbd1dc] bg-[#fafbfc] px-4 py-8 text-center sm:px-8">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-full bg-[#eef2ff] text-[#3659c9]">
                <FolderOpen className="h-5 w-5" />
              </div>
              <p className="mt-3 text-sm font-semibold text-[#303641]">
                Enter the repository folder path
              </p>
              <p className="mt-1 text-xs text-[#818793]">
                The scanner reads the folder directly from the computer running the backend.
              </p>
            </div>

            <label className="mt-5 block text-xs font-semibold text-[#535a66]" htmlFor="scan-target-path">
              Repository folder path
            </label>
            <Input
              id="scan-target-path"
              value={targetPath}
              onChange={(event) => onTargetPathChange(event.target.value)}
              placeholder="C:\Users\you\source\project"
              className="mt-2 h-10 rounded-lg border-[#dfe2e7] bg-white text-[13px] text-slate-900 placeholder:text-slate-400"
              disabled={scanPending}
            />
            <p className="mt-2 text-[11px] text-[#858b95]">
              Enter a folder, not a file. Relative paths resolve from the backend project root.
            </p>

            {activeReport && (
              <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#e6e8ec] bg-[#fafbfc] px-3.5 py-3">
                <div className="min-w-0">
                  <div className="text-[11px] font-medium text-[#858b95]">Last analyzed source</div>
                  <div className="mt-0.5 truncate font-mono text-xs text-[#343a45]" title={activeReport.target}>
                    {activeReport.target}
                  </div>
                  <div className="mt-1 text-[11px] text-[#777e89]">
                    {activeReport.metrics.filesScanned ?? "—"} files · {activeReport.totalFindings} findings
                  </div>
                </div>
                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
              </div>
            )}

            <div className="mt-5 grid gap-4 sm:grid-cols-[150px_minmax(0,1fr)]">
              <div>
                <label htmlFor="scan-max-depth" className="text-xs font-semibold text-[#535a66]">
                  Max depth
                </label>
                <Input
                  id="scan-max-depth"
                  type="number"
                  min={1}
                  max={20}
                  value={maxDepth}
                  onChange={(event) => onMaxDepthChange(event.target.value)}
                  className="mt-2 h-10 rounded-lg border-[#dfe2e7] bg-white text-slate-900"
                  disabled={scanPending}
                />
              </div>
              <label className="flex items-start gap-3 rounded-lg border border-[#e6e8ec] bg-white px-3.5 py-3">
                <input
                  type="checkbox"
                  checked={enableAi}
                  onChange={(event) => onEnableAiChange(event.target.checked)}
                  disabled={scanPending}
                  className="mt-0.5 accent-[#3659c9]"
                />
                <span>
                  <span className="block text-xs font-semibold text-[#343a45]">Enable AI verification</span>
                  <span className="mt-1 block text-[11px] leading-5 text-[#777e89]">
                    Uses the existing backend scan configuration; it does not change deterministic detection.
                  </span>
                </span>
              </label>
            </div>

            <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-[#eceef1] pt-4">
              <div className="flex items-center gap-2 text-xs text-[#777e89]">
                <ShieldAlert className="h-4 w-4 text-[#88909c]" />
                The folder must be accessible on the backend computer.
              </div>
              <Button
                onClick={onStart}
                disabled={scanPending || !targetPath.trim()}
                className="min-w-36 gap-2 bg-[#3659c9] text-white hover:bg-[#2f4fb5]"
              >
                {scanPending ? <LoaderCircle className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                {scanPending ? "Scanning..." : "Start Scan"}
              </Button>
            </div>
            {error && (
              <div role="alert" className="mt-4 flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2.5 text-xs text-rose-700">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}
          </section>

          <div className="space-y-5">
            <section className="dashboard-card p-5">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-[#252a33]">Scan status</h2>
                  <p className="mt-1 text-xs text-[#818793]">
                    {progress.message || "Waiting for a scan to start."}
                  </p>
                </div>
                <span className={`rounded-full px-2.5 py-1 text-[11px] font-semibold ${
                  status === "failed"
                    ? "bg-rose-50 text-rose-700"
                    : scanPending
                      ? "bg-blue-50 text-blue-700"
                      : complete
                        ? "bg-emerald-50 text-emerald-700"
                        : "bg-[#f1f2f4] text-[#6f7682]"
                }`}>
                  {status || "Idle"}
                </span>
              </div>
              <div className="mt-5 flex items-center justify-between text-xs text-[#777e89]">
                <span>Progress</span>
                <span className="font-mono font-semibold text-[#343a45]">{percent === null ? (scanPending ? "Running" : "—") : `${percent}%`}</span>
              </div>
              <div className="mt-2 h-2 overflow-hidden rounded-full bg-[#eceef1]">
                <div
                  className={`h-full rounded-full bg-[#496bd0] transition-[width] ${scanPending && percent === null ? "w-1/3 animate-pulse" : ""}`}
                  style={{ width: percent === null ? undefined : `${percent}%` }}
                />
              </div>
              <div className="mt-4 grid grid-cols-2 gap-3">
                <ProgressMetric label="Files processed" value={processed ?? "—"} />
                <ProgressMetric label="Findings" value={progress.findings ?? "—"} />
                <ProgressMetric label="Stage" value={progress.stage ?? "—"} />
                <ProgressMetric label="Errors" value={progress.errors ?? "—"} />
              </div>
              {progress.currentFile && (
                <p className="mt-3 truncate rounded-md bg-[#f7f8fa] px-2.5 py-2 font-mono text-[10px] text-[#777e89]" title={progress.currentFile}>
                  {progress.currentFile}
                </p>
              )}
            </section>

            <section className="dashboard-card p-5">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-[#252a33]">Pipeline activity</h2>
                <Clock3 className="h-4 w-4 text-[#9298a2]" />
              </div>
              <p className="mt-1 text-[11px] leading-5 text-[#818793]">
                Agent-level states and per-finding stream are not returned by the current API. Showing recorded backend events only.
              </p>
              <div className="mt-3 max-h-[250px] space-y-2 overflow-y-auto rounded-lg bg-[#20242c] p-3 font-mono text-[10px] leading-5 text-[#d3d8e0]">
                {logs.length ? logs.map((line, index) => (
                  <p key={`${index}-${line}`} className="break-words">{line}</p>
                )) : <p className="text-[#9298a2]">No scan events yet.</p>}
              </div>
            </section>
          </div>
        </div>
      </div>
    </main>
  );
}

function ProgressMetric({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="rounded-lg bg-[#f7f8fa] px-3 py-2">
      <div className="text-[10px] text-[#858b95]">{label}</div>
      <div className="mt-1 truncate text-xs font-semibold text-[#343a45]" title={String(value)}>{value}</div>
    </div>
  );
}
