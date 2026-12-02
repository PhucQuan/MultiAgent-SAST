"use client";

import { useEffect, useRef, useState } from "react";
import { AlertCircle, Check, Circle, ClipboardCopy, LoaderCircle, Terminal } from "lucide-react";
import { toast } from "sonner";
import {
  estimatePercent,
  parseEventTime,
  pipelineSteps,
  type ScanEvent,
  type ScanEventLevel,
} from "@/lib/scan-events";

const LEVEL_STYLE: Record<ScanEventLevel, string> = {
  debug: "text-slate-500",
  info: "text-slate-300",
  success: "text-emerald-400",
  warning: "text-amber-300",
  error: "text-rose-400",
};

const STAGE_LABEL: Record<string, string> = {
  upload: "UPLOAD",
  queued: "QUEUE",
  request: "SCAN",
  detect: "DETECT",
  evidence: "EVIDENCE",
  triage: "TRIAGE",
  complete: "DONE",
  error: "ERROR",
};

function clock(timestamp: string | null): string {
  return timestamp ? timestamp.slice(11, 19) : "--:--:--";
}

function formatElapsed(ms: number): string {
  const seconds = Math.max(0, Math.round(ms / 1000));
  return seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s`;
}

interface ScanConsoleProps {
  events: ScanEvent[];
  status: string | null;
  running: boolean;
  withUpload: boolean;
  /** 0-100 while the browser is still sending the zip, otherwise null. */
  uploadPercent: number | null;
}

/** Live pipeline monitor: stepper, progress, counters and a terminal-style event log. */
export function ScanConsole({ events, status, running, withUpload, uploadPercent }: ScanConsoleProps) {
  const [showDebug, setShowDebug] = useState(false);
  const [follow, setFollow] = useState(true);
  const [now, setNow] = useState(() => Date.now());
  const logRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [running]);

  useEffect(() => {
    if (follow && logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [events.length, follow, showDebug]);

  const steps = pipelineSteps(events, status, withUpload);
  const percent = uploadPercent !== null ? Math.round(uploadPercent * 0.08) : estimatePercent(events, status);
  const visible = events.filter((event) => showDebug || event.level !== "debug");
  const last = [...events].reverse().find((event) => event.triaged !== null);
  const findings = [...events].reverse().find((event) => event.findings !== null)?.findings ?? null;
  const start = parseEventTime(events[0]?.timestamp ?? null);
  const end = running ? now : parseEventTime(events.at(-1)?.timestamp ?? null);
  const elapsed = start !== null && end !== null ? formatElapsed(end - start) : "—";
  const failed = status === "failed";
  const lastTime = parseEventTime(events.at(-1)?.timestamp ?? null);
  const quietFor = running && lastTime !== null ? Math.round((now - lastTime) / 1000) : 0;

  const copy = async () => {
    const text = events.map((event) => `${clock(event.timestamp)} [${STAGE_LABEL[event.stage] ?? event.stage}] ${event.message}`).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      toast.success("Scan log copied");
    } catch {
      toast.error("Copy failed");
    }
  };

  return (
    <section className="dashboard-card overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#eceef1] px-5 py-3.5">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-[#3659c9]" />
          <h2 className="text-sm font-semibold text-[#252a33]">Scan console</h2>
          {running && (
            <span className="flex items-center gap-1.5 rounded-full bg-blue-50 px-2 py-0.5 text-[10px] font-semibold text-blue-700">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-blue-600" /> LIVE
            </span>
          )}
        </div>
        <div className="flex items-center gap-4 text-[11px] text-[#6f7682]">
          <label className="flex cursor-pointer items-center gap-1.5">
            <input type="checkbox" checked={showDebug} onChange={(e) => setShowDebug(e.target.checked)} className="accent-[#3659c9]" />
            Verbose
          </label>
          <label className="flex cursor-pointer items-center gap-1.5">
            <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} className="accent-[#3659c9]" />
            Follow
          </label>
          <button type="button" onClick={() => void copy()} disabled={!events.length} className="flex items-center gap-1 font-medium text-[#3659c9] disabled:opacity-40">
            <ClipboardCopy className="h-3.5 w-3.5" /> Copy
          </button>
        </div>
      </div>

      <div className="space-y-4 px-5 py-4">
        <ol className="flex flex-wrap items-center gap-x-2 gap-y-2" aria-label="Pipeline stages">
          {steps.map((step, index) => (
            <li key={step.id} className="flex items-center gap-2">
              <span
                className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold ${
                  step.state === "done"
                    ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                    : step.state === "active"
                      ? "border-blue-200 bg-blue-50 text-blue-700"
                      : step.state === "failed"
                        ? "border-rose-200 bg-rose-50 text-rose-700"
                        : "border-[#e3e6eb] bg-white text-[#9298a2]"
                }`}
              >
                {step.state === "done" ? <Check className="h-3 w-3" /> : step.state === "active" ? <LoaderCircle className="h-3 w-3 animate-spin" /> : step.state === "failed" ? <AlertCircle className="h-3 w-3" /> : <Circle className="h-3 w-3" />}
                {step.label}
              </span>
              {index < steps.length - 1 && <span className="h-px w-5 bg-[#dfe2e7]" />}
            </li>
          ))}
        </ol>

        <div>
          <div className="flex items-center justify-between text-[11px] text-[#777e89]">
            <span>
              {uploadPercent !== null ? `Uploading archive... ${uploadPercent}%` : failed ? "Scan failed" : status === "completed" ? "Scan complete" : running ? "Scanning..." : "Idle"}
            </span>
            <span className="font-mono font-semibold text-[#343a45]">{events.length || uploadPercent !== null ? `${percent}%` : "—"}</span>
          </div>
          <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-[#eceef1]">
            <div
              className={`h-full rounded-full transition-[width] duration-500 ${failed ? "bg-rose-500" : status === "completed" ? "bg-emerald-500" : "bg-[#496bd0]"}`}
              style={{ width: `${percent}%` }}
            />
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <Metric label="Elapsed" value={elapsed} />
          <Metric label="Candidates found" value={findings ?? "—"} />
          <Metric label="Triaged" value={last && last.total ? `${last.triaged}/${last.total}` : "—"} />
          <Metric label="Events" value={events.length} />
        </div>

        <div
          ref={logRef}
          role="log"
          aria-live="polite"
          className="h-[280px] overflow-y-auto rounded-lg bg-[#14181f] p-3 font-mono text-[11px] leading-5"
        >
          {visible.length ? (
            visible.map((event, index) => (
              <div key={`${index}-${event.timestamp}-${event.message}`} className={`flex gap-2 ${LEVEL_STYLE[event.level]}`}>
                <span className="shrink-0 text-slate-500">{clock(event.timestamp)}</span>
                <span className="w-[68px] shrink-0 font-semibold text-slate-400">{STAGE_LABEL[event.stage] ?? event.stage.toUpperCase()}</span>
                <span className="min-w-0 whitespace-pre-wrap break-words">{event.message}</span>
              </div>
            ))
          ) : (
            <p className="text-slate-500">Waiting for a scan. Events from the scanner appear here as they happen.</p>
          )}
          {running && quietFor >= 6 && (
            <div className="text-slate-500">... still working ({quietFor}s since the last event; Semgrep and the call graph can take a while on large projects)</div>
          )}
          {running && <span className="mt-1 inline-block h-3.5 w-1.5 animate-pulse bg-slate-400 align-middle" />}
        </div>
      </div>
    </section>
  );
}

function Metric({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="rounded-lg bg-[#f7f8fa] px-3 py-2">
      <div className="text-[10px] text-[#858b95]">{label}</div>
      <div className="mt-0.5 truncate text-sm font-semibold text-[#343a45]">{value}</div>
    </div>
  );
}
