"use client";

import { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Circle,
  ClipboardCopy,
  Clock,
  LoaderCircle,
  Radio,
  Terminal,
} from "lucide-react";
import { toast } from "sonner";
import {
  estimatePercent,
  parseEventTime,
  pipelineSteps,
  type ScanEvent,
  type ScanEventLevel,
} from "@/lib/scan-events";

const STAGE_META: Record<string, { label: string; desc: string; tag: string }> = {
  upload: {
    label: "Source Ingestion",
    desc: "Unpack archive, shallow-clone repo, or stage snippet safely",
    tag: "INGEST",
  },
  detect: {
    label: "Static & Call-Graph Engine",
    desc: "Tree-sitter AST, call graph, taint routes & Semgrep rules",
    tag: "DETECT",
  },
  evidence: {
    label: "Evidence Pack Builder",
    desc: "Slice source-to-sink paths, callers, and sanitizer context",
    tag: "EVIDENCE",
  },
  triage: {
    label: "AI Evidence Triage Agent",
    desc: "Verify exploitability; suppress FPs only with real code citations",
    tag: "AI TRIAGE",
  },
  report: {
    label: "Report & SARIF Emitter",
    desc: "Persist findings to DB and emit SARIF v2.1.0 + Markdown",
    tag: "REPORT",
  },
};

const LEVEL_BADGE: Record<ScanEventLevel, string> = {
  debug: "text-muted-foreground",
  info: "text-foreground",
  success: "text-[#079455]",
  warning: "text-[#d97706]",
  error: "text-[#d92d20]",
};

function clock(timestamp: string | null): string {
  return timestamp ? timestamp.slice(11, 19) : "--:--:--";
}

function formatElapsed(ms: number): string {
  const seconds = Math.max(0, Math.round(ms / 1000));
  return seconds < 60
    ? `${seconds}s`
    : `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s`;
}

interface ScanConsoleProps {
  events?: ScanEvent[];
  status: string | null;
  running: boolean;
  withUpload: boolean;
  /** 0-100 while the browser is still sending the zip, otherwise null. */
  uploadPercent: number | null;
}

/** Enterprise Split-Pane Execution Monitor: vertical stage tree + structured event stream. */
export function ScanConsole({
  events = [],
  status,
  running,
  withUpload,
  uploadPercent,
}: ScanConsoleProps) {
  const [showDebug, setShowDebug] = useState(false);
  const [selectedStage, setSelectedStage] = useState<string>("all");
  const [now, setNow] = useState(() => Date.now());
  const logRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [running]);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [events.length, showDebug, selectedStage]);

  const steps = pipelineSteps(events, status, withUpload);
  const percent =
    uploadPercent !== null
      ? Math.round(uploadPercent * 0.08)
      : estimatePercent(events, status);

  const visible = events.filter((event) => {
    if (!showDebug && event.level === "debug") return false;
    if (selectedStage === "all") return true;
    if (selectedStage === "report") return event.stage === "complete" || event.stage === "report";
    return event.stage === selectedStage;
  });

  const last = [...events].reverse().find((event) => event.triaged !== null);
  const findings =
    [...events].reverse().find((event) => event.findings !== null)?.findings ?? null;
  const start = parseEventTime(events[0]?.timestamp ?? null);
  const end = running ? now : parseEventTime(events.at(-1)?.timestamp ?? null);
  const elapsed = start !== null && end !== null ? formatElapsed(end - start) : "0s";
  const failed = status === "failed" || status === "cancelled";

  const copy = async () => {
    const text = events
      .map((event) => `${clock(event.timestamp)} [${event.stage.toUpperCase()}] ${event.message}`)
      .join("\n");
    try {
      await navigator.clipboard.writeText(text);
      toast.success("Execution log copied");
    } catch {
      toast.error("Copy failed");
    }
  };

  return (
    <section className="dashboard-card flex flex-col overflow-hidden">
      {/* Header Bar */}
      <div className="flex items-center justify-between gap-2 border-b border-border bg-surface-muted px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Radio
            strokeWidth={1.7}
            className={`h-3.5 w-3.5 ${
              running
                ? "animate-pulse text-[#0052cc]"
                : status === "completed"
                  ? "text-[#079455]"
                  : failed
                    ? "text-[#d92d20]"
                    : "text-muted-foreground"
            }`}
          />
          <h2 className="text-[12.5px] font-semibold text-foreground">
            Execution Pipeline
          </h2>
          <span
            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
              running
                ? "border-primary/30 bg-accent text-primary"
                : status === "completed"
                  ? "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
                  : failed
                    ? "border-[#d92d20]/30 bg-[#d92d20]/10 text-[#d92d20]"
                    : "border-border bg-surface text-muted-foreground"
            }`}
          >
            {running ? "LIVE SSE" : status ? status : "STANDBY"}
          </span>
        </div>

        <div className="flex items-center gap-2.5 font-mono text-[11px] text-muted-foreground">
          <span className="flex items-center gap-1 num">
            <Clock className="h-3 w-3" />
            {elapsed}
          </span>
          <button
            type="button"
            onClick={() => void copy()}
            disabled={!events.length}
            title="Copy log"
            className="flex items-center gap-1 text-foreground hover:text-primary disabled:opacity-40"
          >
            <ClipboardCopy className="h-3 w-3" />
          </button>
        </div>
      </div>

      {/* Progress Hairline + Compact Counters */}
      <div className="border-b border-border px-4 py-3">
        <div className="flex items-center justify-between text-[11px]">
          <span className="font-medium text-muted-foreground">
            {uploadPercent !== null
              ? `Uploading archive (${uploadPercent}%)`
              : failed
                ? "Execution halted"
                : status === "completed"
                  ? "Audit completed"
                  : running
                    ? "Running analysis stages..."
                    : "Ready for target submission"}
          </span>
          <span className="font-mono font-semibold text-foreground num">
            {events.length || uploadPercent !== null ? `${percent}%` : "0%"}
          </span>
        </div>
        <div className="mt-1.5 h-1.5 overflow-hidden rounded-[2px] bg-surface-muted">
          <div
            className={`h-full transition-[width] duration-300 ${
              failed
                ? "bg-[#d92d20]"
                : status === "completed"
                  ? "bg-[#079455]"
                  : "bg-primary"
            }`}
            style={{ width: `${percent}%` }}
          />
        </div>

        <div className="mt-3 grid grid-cols-3 divide-x divide-border rounded border border-border bg-surface-muted/50 text-center">
          <div className="py-1.5">
            <div className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
              Candidates
            </div>
            <div className="font-mono text-xs font-semibold text-foreground num">
              {findings ?? "—"}
            </div>
          </div>
          <div className="py-1.5">
            <div className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
              AI Triaged
            </div>
            <div className="font-mono text-xs font-semibold text-foreground num">
              {last && last.total ? `${last.triaged}/${last.total}` : "—"}
            </div>
          </div>
          <div className="py-1.5">
            <div className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
              Events
            </div>
            <div className="font-mono text-xs font-semibold text-foreground num">
              {events.length}
            </div>
          </div>
        </div>
      </div>

      {/* Vertical Agent/Stage Execution Tree (DeepAudit-inspired) */}
      <div className="border-b border-border px-4 py-3">
        <div className="mb-2 flex items-center justify-between">
          <span className="text-[10.5px] font-semibold tracking-wider text-muted-foreground uppercase">
            Pipeline Stages
          </span>
          {selectedStage !== "all" && (
            <button
              type="button"
              onClick={() => setSelectedStage("all")}
              className="text-[10.5px] font-medium text-primary hover:underline"
            >
              Show all logs
            </button>
          )}
        </div>
        <ol className="space-y-1" aria-label="Pipeline stages">
          {steps.map((step) => {
            const meta = STAGE_META[step.id] ?? {
              label: step.label,
              desc: "",
              tag: step.id.toUpperCase(),
            };
            const stageCount = events.filter((e) =>
              step.id === "report"
                ? e.stage === "complete" || e.stage === "report"
                : e.stage === step.id,
            ).length;
            const isSelected = selectedStage === step.id;
            return (
              <li key={step.id}>
                <button
                  type="button"
                  onClick={() =>
                    setSelectedStage(isSelected ? "all" : step.id)
                  }
                  className={`flex w-full items-start gap-2.5 rounded px-2 py-1.5 text-left transition-colors ${
                    isSelected
                      ? "bg-accent text-foreground"
                      : "hover:bg-surface-muted"
                  }`}
                >
                  <span className="mt-0.5 shrink-0">
                    {step.state === "done" ? (
                      <CheckCircle2 className="h-3.5 w-3.5 text-[#079455]" />
                    ) : step.state === "active" ? (
                      <LoaderCircle className="h-3.5 w-3.5 animate-spin text-primary" />
                    ) : step.state === "failed" ? (
                      <AlertCircle className="h-3.5 w-3.5 text-[#d92d20]" />
                    ) : (
                      <Circle className="h-3.5 w-3.5 text-muted-foreground/40" />
                    )}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-[12px] font-medium text-foreground">
                        {meta.label}
                      </span>
                      {stageCount > 0 && (
                        <span className="rounded bg-surface-muted px-1.5 py-0.2 font-mono text-[10px] text-muted-foreground num">
                          {stageCount}
                        </span>
                      )}
                    </div>
                    <p className="truncate text-[10.5px] text-muted-foreground">
                      {meta.desc}
                    </p>
                  </div>
                </button>
              </li>
            );
          })}
        </ol>
      </div>

      {/* Structured Event Stream */}
      <div className="flex flex-1 flex-col bg-surface-muted/40">
        <div className="flex items-center justify-between border-b border-border px-4 py-1.5 text-[10.5px] text-muted-foreground">
          <span className="flex items-center gap-1.5 font-semibold uppercase tracking-wider">
            <Terminal className="h-3 w-3" />
            Event Stream {selectedStage !== "all" ? `(${selectedStage})` : ""}
          </span>
          <label className="flex cursor-pointer items-center gap-1.5">
            <input
              type="checkbox"
              checked={showDebug}
              onChange={(e) => setShowDebug(e.target.checked)}
              className="accent-primary"
            />
            Verbose
          </label>
        </div>

        <div
          ref={logRef}
          role="log"
          aria-live="polite"
          className="h-[220px] overflow-y-auto px-3 py-2 font-mono text-[11px] leading-5"
        >
          {visible.length ? (
            <div className="divide-y divide-border/50">
              {visible.map((event, index) => (
                <div
                  key={`${index}-${event.timestamp}-${event.message}`}
                  className="flex items-start gap-2 py-1"
                >
                  <span className="shrink-0 text-[10px] text-muted-foreground num">
                    {clock(event.timestamp)}
                  </span>
                  <span className="w-[58px] shrink-0 rounded bg-surface px-1 text-center text-[9.5px] font-semibold text-muted-foreground uppercase border border-border">
                    {event.stage.slice(0, 7)}
                  </span>
                  <span
                    className={`min-w-0 flex-1 whitespace-pre-wrap break-words ${LEVEL_BADGE[event.level]}`}
                  >
                    {event.message}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div className="flex h-full flex-col items-center justify-center text-center text-muted-foreground">
              <p className="text-[11.5px] font-medium">No execution events yet</p>
              <p className="mt-0.5 max-w-[260px] text-[10.5px]">
                Select a target on the left and click Start Scan to stream AST, taint-route, and AI triage events live.
              </p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
