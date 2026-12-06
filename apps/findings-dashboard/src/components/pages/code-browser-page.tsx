"use client";

import { useState } from "react";
import { Copy, FileCode, FolderOpen, Search } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { EmptyState, SeverityTag } from "@/components/ds";
import { formatVulnerabilityTitle, shortenPath } from "@/lib/dashboard-ui";
import type { NormalizedFinding } from "@/lib/report-types";

interface CodeBrowserPageProps {
  findings: NormalizedFinding[];
  activeProjectName?: string;
  onOpenFindingDeepDive?: (finding: NormalizedFinding) => void;
  selectedFilePath?: string | null;
}

export function CodeBrowserPage({
  findings,
  activeProjectName = "Project",
  onOpenFindingDeepDive,
  selectedFilePath,
}: CodeBrowserPageProps) {
  const uniqueFiles = Array.from(
    new Set(findings.map((f) => f.filePath).filter(Boolean)),
  );
  const [fileChoice, setSelectedFile] = useState<string | null>(null);
  const selectedFile =
    fileChoice && uniqueFiles.includes(fileChoice)
      ? fileChoice
      : selectedFilePath && uniqueFiles.includes(selectedFilePath)
        ? selectedFilePath
        : uniqueFiles[0] || "";
  const [searchFilter, setSearchFilter] = useState("");

  const fileFindings = findings.filter((f) => f.filePath === selectedFile);
  const activeFinding = fileFindings[0] || findings[0];
  const filteredFiles = uniqueFiles.filter((f) =>
    f.toLowerCase().includes(searchFilter.toLowerCase()),
  );

  return (
    <main className="flex min-h-0 flex-1 overflow-hidden bg-background">
      {/* Left Pane: Repository File Tree */}
      <aside className="flex w-[280px] shrink-0 flex-col border-r border-border bg-surface">
        <div className="border-b border-border p-3.5">
          <div className="text-[13px] font-semibold text-foreground">Source Explorer</div>
          <div className="relative mt-2">
            <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
            <input
              type="text"
              placeholder="Filter files..."
              value={searchFilter}
              onChange={(e) => setSearchFilter(e.target.value)}
              className="h-8.5 w-full rounded border border-input bg-surface-muted pl-8 pr-3 text-[12.5px] text-foreground placeholder:text-muted-foreground outline-none focus:border-primary"
            />
          </div>
        </div>

        <div className="flex-1 space-y-0.5 overflow-y-auto p-2">
          <div className="flex items-center gap-1.5 px-2 py-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            <FolderOpen className="h-3.5 w-3.5" />
            <span className="truncate">{activeProjectName}</span>
          </div>

          {filteredFiles.map((file) => {
            const isSelected = selectedFile === file;
            const count = findings.filter((f) => f.filePath === file).length;
            return (
              <button
                key={file}
                type="button"
                onClick={() => setSelectedFile(file)}
                className={`flex w-full items-center justify-between gap-2 rounded px-2.5 py-2 text-left font-mono text-[12px] transition-colors ${
                  isSelected
                    ? "border-l-2 border-primary bg-primary/12 font-semibold text-foreground"
                    : "text-foreground hover:bg-surface-muted"
                }`}
              >
                <span className="flex min-w-0 items-center gap-2">
                  <FileCode className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                  <span className="truncate">{shortenPath(file, 2)}</span>
                </span>
                {count > 0 && (
                  <span className="rounded border border-border bg-surface-muted px-1.5 py-0.5 text-[10.5px] font-semibold text-foreground num">
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </aside>

      {/* Right Pane: Findings & Code Evidence */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden bg-background">
        <div className="flex items-center justify-between border-b border-border bg-surface px-5 py-3">
          <div className="flex min-w-0 items-center gap-2 font-mono text-[13px] text-foreground">
            <FileCode className="h-4 w-4 shrink-0 text-primary" />
            <span className="truncate font-semibold">{selectedFile || "No file selected"}</span>
            {selectedFile && (
              <span className="font-sans text-[12px] text-muted-foreground">
                · {fileFindings.length} issue{fileFindings.length === 1 ? "" : "s"}
              </span>
            )}
          </div>

          {selectedFile && (
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                void navigator.clipboard.writeText(selectedFile);
                toast.success("File path copied");
              }}
              className="h-7.5 gap-1.5 rounded text-[12px]"
            >
              <Copy className="h-3.5 w-3.5" /> Copy Path
            </Button>
          )}
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-5">
          {!selectedFile ? (
            <EmptyState
              title="No source files with findings"
              description="Open a completed scan report to browse annotated source files."
            />
          ) : (
            <>
              <div className="divide-y divide-border rounded border border-border bg-surface">
                {fileFindings.map((f) => (
                  <div
                    key={f.key}
                    className="flex flex-wrap items-start justify-between gap-3 p-4"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityTag severity={f.severity} />
                        <span className="font-semibold text-[13.5px] text-foreground">
                          {formatVulnerabilityTitle(f)}
                        </span>
                        <span className="font-mono text-[12px] text-muted-foreground">
                          Line {f.line ?? "—"}
                        </span>
                      </div>
                      <p className="text-[12.5px] text-muted-foreground">{f.message}</p>
                    </div>
                    {onOpenFindingDeepDive && (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => onOpenFindingDeepDive(f)}
                        className="h-8 rounded text-[12px]"
                      >
                        Inspect Taint & Fix
                      </Button>
                    )}
                  </div>
                ))}
              </div>

              {activeFinding && activeFinding.taintFlowSteps.length > 0 && (
                <div className="overflow-hidden rounded border border-border bg-[#0d1117] text-[#e6edf3]">
                  <div className="flex items-center justify-between border-b border-[#21262d] px-4 py-2 font-mono text-[11.5px] text-[#8b949e]">
                    <span>Source-to-Sink Evidence Trace</span>
                    <span>{activeFinding.language}</span>
                  </div>
                  <div className="divide-y divide-[#21262d] p-4 font-mono text-[12.5px] leading-6">
                    {activeFinding.taintFlowSteps.map((step, idx) => (
                      <div key={idx} className="py-2.5 first:pt-0 last:pb-0">
                        <div className="flex items-center justify-between text-[11px] text-[#8b949e]">
                          <span className="text-[#79c0ff]">
                            Step {idx + 1} · {step.label || step.role} (Line {step.line ?? "?"})
                          </span>
                          <span>{shortenPath(step.file || selectedFile, 2)}</span>
                        </div>
                        {step.subLabel && (
                          <pre className="mt-1 overflow-x-auto text-[#e6edf3]">
                            {step.subLabel}
                          </pre>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </main>
  );
}
