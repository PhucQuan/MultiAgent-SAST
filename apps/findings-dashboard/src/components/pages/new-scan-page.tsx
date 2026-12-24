"use client";

import { useRef, useState } from "react";
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Code2,
  FileArchive,
  FolderOpen,
  GitBranch,
  LoaderCircle,
  Play,
  Shield,
  UploadCloud,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ScanConsole } from "@/components/scan-console";
import { useBackendStatus } from "@/lib/backend-status";
import { SCAN_LANGUAGE_OPTIONS, type ScanLanguage } from "@/lib/scan-defaults";
import type { ScanEvent } from "@/lib/scan-events";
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

export type ScanSourceMode = "zip" | "git" | "snippet" | "folder";

interface NewScanPageProps {
  sourceMode: ScanSourceMode;
  onSourceModeChange: (mode: ScanSourceMode) => void;
  zipFile: File | null;
  onZipFileChange: (file: File | null) => void;
  uploadPercent: number | null;
  gitUrl: string;
  onGitUrlChange: (url: string) => void;
  gitBranch: string;
  onGitBranchChange: (branch: string) => void;
  snippetCode: string;
  onSnippetCodeChange: (code: string) => void;
  snippetFilename: string;
  onSnippetFilenameChange: (filename: string) => void;
  targetPath: string;
  onTargetPathChange: (path: string) => void;
  language: ScanLanguage;
  onLanguageChange: (lang: ScanLanguage) => void;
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
  onCancel?: () => void;
  onOpenResults: () => void;
}

// Default server limit (AEGIS_MAX_ZIP_MB); the backend stays the authority and reports its own limit.
const MAX_ZIP_MB = 1024;
const MAX_ZIP_LABEL = "1 GB";

const PYTHON_SAMPLE = `import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/user")
def get_user():
    username = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    query = f"SELECT id, email FROM users WHERE username = '{username}'"
    cur.execute(query)
    return str(cur.fetchall())

@app.route("/ping")
def ping_host():
    host = request.args.get("host", "127.0.0.1")
    return os.popen(f"ping -c 1 {host}").read()
`;

const JAVA_SAMPLE = `import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class UserController {
    public void findUser(Connection conn, HttpServletRequest request) throws Exception {
        String userId = request.getParameter("id");
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM accounts WHERE id = '" + userId + "'");
    }

    public void runTool(HttpServletRequest request) throws Exception {
        String cmd = request.getParameter("cmd");
        Runtime.getRuntime().exec("sh -c " + cmd);
    }
}
`;

function formatSize(bytes: number): string {
  return bytes >= 1024 * 1024
    ? `${(bytes / 1024 / 1024).toFixed(1)} MB`
    : `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

export function NewScanPage({
  sourceMode,
  onSourceModeChange,
  zipFile,
  onZipFileChange,
  uploadPercent,
  gitUrl,
  onGitUrlChange,
  gitBranch,
  onGitBranchChange,
  snippetCode,
  onSnippetCodeChange,
  snippetFilename,
  onSnippetFilenameChange,
  targetPath,
  onTargetPathChange,
  language,
  onLanguageChange,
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
  onCancel,
  onOpenResults,
}: NewScanPageProps) {
  const complete = status === "completed" || status === "partial";
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const backend = useBackendStatus();
  const aiConfigured = backend.state === "online" && backend.ai?.configured === true;

  const ready =
    sourceMode === "zip"
      ? Boolean(zipFile)
      : sourceMode === "git"
        ? Boolean(gitUrl.trim())
        : sourceMode === "snippet"
          ? Boolean(snippetCode.trim())
          : Boolean(targetPath.trim());

  const accept = (file: File | undefined | null) => {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".zip")) {
      setFileError("Only .zip archives are supported.");
      return;
    }
    if (file.size > MAX_ZIP_MB * 1024 * 1024) {
      setFileError(`Archive is ${formatSize(file.size)}. Maximum supported size is ${MAX_ZIP_LABEL}.`);
      return;
    }
    setFileError(null);
    onZipFileChange(file);
  };

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background p-4 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-4">
        {/* Flat Enterprise Header */}
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
          <div>
            <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-foreground">
              Code Scanner
            </h1>
            <p className="mt-0.5 text-[12px] text-muted-foreground">
              Configure a target source (ZIP, Git repository, code snippet, or local folder) and monitor static + AI triage execution live.
            </p>
          </div>
          {complete && (
            <Button
              size="sm"
              variant="outline"
              onClick={onOpenResults}
              className="h-8 gap-1.5 rounded border-border bg-surface text-xs font-medium"
            >
              Inspect Findings <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          )}
        </header>

        {/* Split-Pane Enterprise Audit Studio */}
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1.2fr)_minmax(380px,0.8fr)]">
        {/* Scan Config Surface */}
        <section className="dashboard-card overflow-hidden">
          {/* Underline Tabs (Prisma Cloud / GitHub style) */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface-muted/60 px-5">
            <div className="flex items-center gap-5 text-xs font-medium" role="tablist" aria-label="Source type">
              {(
                [
                  ["zip", "Upload ZIP", UploadCloud],
                  ["git", "Git Repository", GitBranch],
                  ["snippet", "Paste Code", Code2],
                  ["folder", "Local Folder", FolderOpen],
                ] as const
              ).map(([mode, label, Icon]) => (
                <button
                  key={mode}
                  type="button"
                  role="tab"
                  aria-selected={sourceMode === mode}
                  disabled={scanPending}
                  onClick={() => onSourceModeChange(mode)}
                  className={`flex items-center gap-1.5 border-b-2 py-3 transition-colors ${
                    sourceMode === mode
                      ? "border-primary font-semibold text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground"
                  }`}
                >
                  <Icon strokeWidth={1.6} className="h-3.5 w-3.5" />
                  {label}
                </button>
              ))}
            </div>

            <div className="py-2 font-mono text-[11px] text-muted-foreground">
              {backend.state === "checking" ? "LLM: checking…" : backend.state === "offline" ? "LLM: server offline" : aiConfigured ? `LLM: ${backend.ai?.model}` : "LLM: not configured (static scan only)"}
            </div>
          </div>

          <div className="p-5">
            {sourceMode === "zip" ? (
              <div>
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
                  <div className="flex items-center justify-between gap-3 rounded border border-border bg-surface-muted px-4 py-3">
                    <div className="flex min-w-0 items-center gap-3">
                      <FileArchive strokeWidth={1.6} className="h-6 w-6 shrink-0 text-primary" />
                      <div className="min-w-0">
                        <div className="truncate text-xs font-semibold text-foreground" title={zipFile.name}>
                          {zipFile.name}
                        </div>
                        <div className="font-mono text-[11px] text-muted-foreground">
                          {formatSize(zipFile.size)} · Ready to scan
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      aria-label="Remove file"
                      disabled={scanPending}
                      onClick={() => onZipFileChange(null)}
                      className="rounded p-1 text-muted-foreground hover:bg-surface hover:text-foreground disabled:opacity-40"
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
                    className={`cursor-pointer rounded border border-dashed px-4 py-8 text-center transition-colors ${
                      dragging
                        ? "border-primary bg-primary/10"
                        : "border-input bg-surface-muted/50 hover:border-primary/60 hover:bg-surface-muted"
                    }`}
                  >
                    <UploadCloud strokeWidth={1.5} className="mx-auto h-6 w-6 text-muted-foreground" />
                    <p className="mt-2.5 text-xs font-semibold text-foreground">
                      Drop a .zip archive here, or click to select a file
                    </p>
                    <p className="mt-1 text-[11px] text-muted-foreground">
                      Polyglot source archives (Python, Java, JS/TS, Go, PHP, C/C++, C#, Ruby, Rust, IaC) up to {MAX_ZIP_LABEL}. Extracted statically with zip-slip protection.
                    </p>
                  </div>
                )}
                {fileError && (
                  <p role="alert" className="mt-2 text-xs text-[#d92d20]">
                    {fileError}
                  </p>
                )}
              </div>
            ) : sourceMode === "git" ? (
              <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_200px]">
                <div>
                  <label className="block text-xs font-medium text-foreground" htmlFor="scan-git-url">
                    Repository URL (HTTPS)
                  </label>
                  <Input
                    id="scan-git-url"
                    value={gitUrl}
                    onChange={(event) => onGitUrlChange(event.target.value)}
                    placeholder="https://github.com/organization/repository.git"
                    className="mt-1.5 h-9 rounded border-input bg-surface text-xs text-foreground"
                    disabled={scanPending}
                  />
                  <p className="mt-1.5 text-[11px] text-muted-foreground">
                    Shallow clone (<code>--depth 1</code>) with Git hooks disabled. Public <code>https://</code> repositories only.
                  </p>
                </div>
                <div>
                  <label className="block text-xs font-medium text-foreground" htmlFor="scan-git-branch">
                    Branch (optional)
                  </label>
                  <Input
                    id="scan-git-branch"
                    value={gitBranch}
                    onChange={(event) => onGitBranchChange(event.target.value)}
                    placeholder="main"
                    className="mt-1.5 h-9 rounded border-input bg-surface text-xs text-foreground"
                    disabled={scanPending}
                  />
                </div>
              </div>
            ) : sourceMode === "snippet" ? (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <label htmlFor="snippet-filename" className="text-xs font-medium text-foreground">
                      Filename
                    </label>
                    <Input
                      id="snippet-filename"
                      value={snippetFilename}
                      onChange={(event) => onSnippetFilenameChange(event.target.value)}
                      placeholder="app.py"
                      className="h-8 w-44 rounded border-input bg-surface font-mono text-xs text-foreground"
                      disabled={scanPending}
                    />
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={scanPending}
                      onClick={() => {
                        onSnippetFilenameChange("vulnerable_app.py");
                        onSnippetCodeChange(PYTHON_SAMPLE);
                        onLanguageChange("python");
                      }}
                      className="h-7.5 rounded text-[11px]"
                    >
                      Python Sample
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={scanPending}
                      onClick={() => {
                        onSnippetFilenameChange("UserController.java");
                        onSnippetCodeChange(JAVA_SAMPLE);
                        onLanguageChange("java");
                      }}
                      className="h-7.5 rounded text-[11px]"
                    >
                      Java Sample
                    </Button>
                  </div>
                </div>
                <textarea
                  value={snippetCode}
                  onChange={(event) => onSnippetCodeChange(event.target.value)}
                  disabled={scanPending}
                  rows={10}
                  spellCheck={false}
                  placeholder="Paste source code (Python, Java, JS/TS, Go, PHP, C/C++, C#, Ruby, Rust, Dockerfile, YAML, Terraform)..."
                  className="w-full rounded border border-border bg-[#0d1117] p-3.5 font-mono text-[12px] leading-5.5 text-[#e6edf3] placeholder:text-[#6e7681] focus:border-primary focus:outline-none"
                />
              </div>
            ) : (
              <div>
                <label className="block text-xs font-medium text-foreground" htmlFor="scan-target-path">
                  Local Directory Path
                </label>
                <Input
                  id="scan-target-path"
                  value={targetPath}
                  onChange={(event) => onTargetPathChange(event.target.value)}
                  placeholder="C:\Users\you\source\project"
                  className="mt-1.5 h-9 rounded border-input bg-surface font-mono text-xs text-foreground"
                  disabled={scanPending}
                />
                <p className="mt-1.5 text-[11px] text-muted-foreground">
                  Directory must be accessible on the scanner host. Relative paths resolve from the workspace root.
                </p>
              </div>
            )}

            {activeReport && !scanPending && (
              <div className="mt-4 flex items-center justify-between gap-3 rounded border border-border bg-surface-muted px-3.5 py-2">
                <div className="min-w-0 text-[11px]">
                  <span className="text-muted-foreground">Last target: </span>
                  <span className="font-mono text-foreground">{activeReport.shortName || activeReport.target}</span>
                  <span className="text-muted-foreground">
                    {" "}
                    ({activeReport.metrics.filesScanned ?? "—"} files · {activeReport.totalFindings} findings)
                  </span>
                </div>
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#079455]" />
              </div>
            )}

            {/* Policy Controls */}
            <div className="mt-4 grid gap-4 border-t border-border pt-4 md:grid-cols-[210px_130px_minmax(0,1fr)]">
              <div>
                <label htmlFor="scan-language" className="text-xs font-medium text-foreground">
                  Language
                </label>
                <select
                  id="scan-language"
                  value={language}
                  onChange={(event) => onLanguageChange(event.target.value as ScanLanguage)}
                  disabled={scanPending}
                  className="mt-1.5 h-9 w-full rounded border border-input bg-surface px-2.5 text-xs text-foreground outline-none focus:border-primary"
                >
                  {SCAN_LANGUAGE_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="scan-max-depth" className="text-xs font-medium text-foreground">
                  Python call depth
                </label>
                <Input
                  id="scan-max-depth"
                  type="number"
                  min={1}
                  max={20}
                  step={1}
                  aria-describedby="scan-depth-help"
                  value={maxDepth}
                  onChange={(event) => onMaxDepthChange(event.target.value)}
                  className="mt-1.5 h-9 rounded border-input bg-surface font-mono text-xs text-foreground"
                  disabled={scanPending || !["auto", "all", "python"].includes(language)}
                />
                <p id="scan-depth-help" className="mt-1 text-[11px] text-muted-foreground">
                  Applies when the scanner selects Python for route analysis.
                </p>
              </div>

              <label className="flex cursor-pointer items-start gap-2.5 rounded border border-border bg-surface-muted/50 px-3.5 py-2.5">
                <input
                  type="checkbox"
                  checked={enableAi}
                  onChange={(event) => onEnableAiChange(event.target.checked)}
                  disabled={scanPending}
                  className="mt-0.5 accent-primary"
                />
                <span className="min-w-0">
                  <span className="block text-xs font-medium text-foreground">
                    Evidence-Grounded AI Triage (Strategy S1)
                  </span>
                  <span className="mt-0.5 block text-[11px] text-muted-foreground">
                    Verifies static & taint-route candidates against source context; suppresses false positives only with real code citations.
                  </span>
                </span>
              </label>
            </div>

            {/* Footer Action Bar */}
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
              <div className="flex items-center gap-2 text-[11.5px] text-muted-foreground">
                <Shield strokeWidth={1.6} className="h-3.5 w-3.5 shrink-0" />
                <span>
                  Code never runs on this machine. Traced routes may be executed in a Docker sandbox (no network,
                  read-only) to confirm them; without Docker that step is skipped.
                </span>
              </div>
              <div className="flex items-center gap-2">
                {scanPending && onCancel && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={onCancel}
                    className="h-8.5 gap-1.5 rounded border-[#d92d20]/40 text-xs text-[#d92d20] hover:bg-[#d92d20]/10"
                  >
                    <X className="h-3.5 w-3.5" /> Cancel
                  </Button>
                )}
                <Button
                  size="sm"
                  onClick={onStart}
                  disabled={scanPending || !ready}
                  className="h-8.5 min-w-32 gap-1.5 rounded bg-primary px-4 text-xs font-medium text-primary-foreground hover:opacity-95"
                >
                  {scanPending ? (
                    <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3 w-3 fill-current" />
                  )}
                  {scanPending ? "Scanning..." : "Start Scan"}
                </Button>
              </div>
            </div>

            {error && (
              <div
                role="alert"
                className="mt-4 flex items-start gap-2 rounded border border-[#d92d20]/30 bg-[#d92d20]/8 px-3 py-2 text-xs text-[#d92d20]"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}
          </div>
        </section>

        <ScanConsole
          events={events}
          status={status}
          running={scanPending}
          withUpload={sourceMode === "zip" || sourceMode === "git" || sourceMode === "snippet"}
          uploadPercent={uploadPercent}
        />
        </div>
      </div>
    </main>
  );
}
