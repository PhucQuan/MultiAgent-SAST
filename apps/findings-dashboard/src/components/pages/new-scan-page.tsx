"use client";

import { useRef, useState } from "react";
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  FileArchive,
  FolderOpen,
  LoaderCircle,
  Play,
  ShieldAlert,
  UploadCloud,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ScanConsole } from "@/components/scan-console";
import type { ScanEvent } from "@/lib/scan-events";
import type { ReportSummaryCard } from "@/lib/report-types";
import type { BackendProject } from "@/lib/aegis-api";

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

export type ScanSourceMode = "zip" | "folder";

interface NewScanPageProps {
  projects: BackendProject[];
  selectedProjectId: string | null;
  onSelectProject: (projectId: string) => void;
  sourceMode: ScanSourceMode;
  onSourceModeChange: (mode: ScanSourceMode) => void;
  zipFile: File | null;
  onZipFileChange: (file: File | null) => void;
  uploadPercent: number | null;
  targetPath: string;
  onTargetPathChange: (path: string) => void;
  maxDepth: string;
  onMaxDepthChange: (depth: string) => void;
  enableAi: boolean;
  onEnableAiChange: (enabled: boolean) => void;
  status: string | null;
  events: ScanEvent[];
  error: string | null;
  scanPending: boolean;
  activeReport: ReportSummaryCard | null;
  onStart: () => void;
  onOpenResults: () => void;
}

const MAX_ZIP_MB = 100;

function formatSize(bytes: number): string {
  return bytes >= 1024 * 1024 ? `${(bytes / 1024 / 1024).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

export function NewScanPage({
  projects,
  selectedProjectId,
  onSelectProject,
  sourceMode,
  onSourceModeChange,
  zipFile,
  onZipFileChange,
  uploadPercent,
  targetPath,
  onTargetPathChange,
  maxDepth,
  onMaxDepthChange,
  enableAi,
  onEnableAiChange,
  status,
  events,
  error,
  scanPending,
  activeReport,
  onStart,
  onOpenResults,
}: NewScanPageProps) {
  const complete = status === "completed" || status === "partial";
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const ready = sourceMode === "zip" ? Boolean(zipFile) : Boolean(targetPath.trim());

  const accept = (file: File | undefined | null) => {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".zip")) {
      setFileError("Only .zip archives are supported.");
      return;
    }
    if (file.size > MAX_ZIP_MB * 1024 * 1024) {
      setFileError(`The archive is ${formatSize(file.size)}. The limit is ${MAX_ZIP_MB} MB.`);
      return;
    }
    setFileError(null);
    onZipFileChange(file);
  };

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-[#f5f6f8] p-4 sm:p-6">
      <div className="mx-auto w-full max-w-[1180px] space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <p className="text-xs font-medium text-[#7b818c]">Projects / Scan</p>
            <h1 className="mt-1 text-[24px] font-semibold tracking-[-0.03em] text-[#20232a]">Run a scan</h1>
            <p className="mt-1 text-sm text-[#737984]">
              Upload a source archive or point to a folder, then watch the pipeline work in the console below.
            </p>
          </div>
          {complete && (
            <Button variant="outline" onClick={onOpenResults} className="gap-2">
              View scan results <ArrowRight className="h-4 w-4" />
            </Button>
          )}
        </div>

        <section className="dashboard-card p-5 sm:p-6">
          <div className="inline-flex rounded-lg bg-[#f1f2f4] p-0.5 text-xs font-semibold" role="tablist" aria-label="Source type">
            {([
              ["zip", "Upload zip", UploadCloud],
              ["folder", "Server folder", FolderOpen],
            ] as const).map(([mode, label, Icon]) => (
              <button
                key={mode}
                type="button"
                role="tab"
                aria-selected={sourceMode === mode}
                disabled={scanPending}
                onClick={() => onSourceModeChange(mode)}
                className={`flex items-center gap-1.5 rounded-md px-3.5 py-1.5 transition-colors ${
                  sourceMode === mode ? "bg-white text-[#3659c9] shadow-sm" : "text-[#6f7682] hover:text-[#343a45]"
                }`}
              >
                <Icon className="h-3.5 w-3.5" /> {label}
              </button>
            ))}
          </div>

          <label className="mt-4 block max-w-lg text-xs font-semibold text-[#535a66]">
            Add this scan to a project
            <select
              aria-label="Add this scan to a project"
              value={selectedProjectId ?? ""}
              disabled={scanPending}
              onChange={(event) => onSelectProject(event.target.value)}
              className="mt-1.5 h-9 w-full rounded-md border border-[#dfe2e7] bg-white px-2.5 text-xs font-normal text-[#343a45]"
            >
              <option value="">Match project from source automatically</option>
              {projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
            </select>
          </label>

          {sourceMode === "zip" ? (
            <div className="mt-4">
              <input
                ref={inputRef}
                type="file"
                accept=".zip,application/zip"
                className="hidden"
                data-testid="zip-input"
                onChange={(event) => {
                  accept(event.target.files?.[0]);
                  event.target.value = "";
                }}
              />
              {zipFile ? (
                <div className="flex items-center justify-between gap-3 rounded-xl border border-[#d6dcf0] bg-[#f6f8ff] px-4 py-3.5">
                  <div className="flex min-w-0 items-center gap-3">
                    <FileArchive className="h-8 w-8 shrink-0 text-[#3659c9]" />
                    <div className="min-w-0">
                      <div className="truncate text-sm font-semibold text-[#252a33]" title={zipFile.name}>{zipFile.name}</div>
                      <div className="text-xs text-[#777e89]">{formatSize(zipFile.size)} · ready to scan</div>
                    </div>
                  </div>
                  <button
                    type="button"
                    aria-label="Remove file"
                    disabled={scanPending}
                    onClick={() => onZipFileChange(null)}
                    className="rounded-md p-1.5 text-[#777e89] hover:bg-white hover:text-[#343a45] disabled:opacity-40"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
              ) : (
                <div
                  role="button"
                  tabIndex={0}
                  onClick={() => inputRef.current?.click()}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") inputRef.current?.click();
                  }}
                  onDragOver={(event) => {
                    event.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={(event) => {
                    event.preventDefault();
                    setDragging(false);
                    accept(event.dataTransfer.files?.[0]);
                  }}
                  className={`cursor-pointer rounded-xl border-2 border-dashed px-4 py-9 text-center transition-colors ${
                    dragging ? "border-[#3659c9] bg-[#eef2ff]" : "border-[#cbd1dc] bg-[#fafbfc] hover:border-[#9db0e8]"
                  }`}
                >
                  <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-full bg-[#eef2ff] text-[#3659c9]">
                    <UploadCloud className="h-5 w-5" />
                  </div>
                  <p className="mt-3 text-sm font-semibold text-[#303641]">Drop a .zip of your source code here, or click to browse</p>
                  <p className="mt-1 text-xs text-[#818793]">
                    Python or Java projects, up to {MAX_ZIP_MB} MB. node_modules, .git and symbolic links are skipped.
                  </p>
                </div>
              )}
              {fileError && <p role="alert" className="mt-2 text-xs text-rose-700">{fileError}</p>}
            </div>
          ) : (
            <div className="mt-4">
              <label className="block text-xs font-semibold text-[#535a66]" htmlFor="scan-target-path">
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
                The folder is read directly from the computer running the scan service. Relative paths resolve from the project root.
              </p>
            </div>
          )}

          {activeReport && !scanPending && (
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#e6e8ec] bg-[#fafbfc] px-3.5 py-3">
              <div className="min-w-0">
                <div className="text-[11px] font-medium text-[#858b95]">Last analyzed source</div>
                <div className="mt-0.5 truncate font-mono text-xs text-[#343a45]" title={activeReport.target}>{activeReport.target}</div>
                <div className="mt-1 text-[11px] text-[#777e89]">
                  {activeReport.metrics.filesScanned ?? "—"} files · {activeReport.totalFindings} findings
                </div>
              </div>
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
            </div>
          )}

          <div className="mt-5 grid gap-4 sm:grid-cols-[150px_minmax(0,1fr)]">
            <div>
              <label htmlFor="scan-max-depth" className="text-xs font-semibold text-[#535a66]">Max depth</label>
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
                <span className="block text-xs font-semibold text-[#343a45]">Enable AI triage</span>
                <span className="mt-1 block text-[11px] leading-5 text-[#777e89]">
                  The model may dismiss a finding only when it cites real code. Needs a configured model server (see Settings).
                </span>
              </span>
            </label>
          </div>

          <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-[#eceef1] pt-4">
            <div className="flex items-center gap-2 text-xs text-[#777e89]">
              <ShieldAlert className="h-4 w-4 text-[#88909c]" />
              {sourceMode === "zip" ? "Archives are unpacked on the scan service and never executed." : "The folder must be accessible on the scan service computer."}
            </div>
            <Button
              onClick={onStart}
              disabled={scanPending || !ready}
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

        <ScanConsole
          events={events}
          status={status}
          running={scanPending}
          withUpload={sourceMode === "zip"}
          uploadPercent={uploadPercent}
        />
      </div>
    </main>
  );
}
