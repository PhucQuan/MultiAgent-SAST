"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  ArrowDown,
  CheckCircle2,
  ClipboardCopy,
  Clock,
  Info,
  Maximize2,
  Minimize2,
  Network,
  Radio,
  Search,
  Terminal,
  X,
} from "lucide-react";
import { toast } from "sonner";
import {
  estimatePercent,
  parseEventTime,
  type ScanEvent,
  type ScanEventLevel,
} from "@/lib/scan-events";
import { buildScanGraph, scanNodeFor, type ProcessNode } from "@/lib/process-graph";
import { ProcessGraph, STATUS_COLOR } from "@/components/process-graph";

/** Text colour, row tint and icon for each log level. */
const LEVEL_STYLE: Record<ScanEventLevel, { text: string; row: string; bar: string }> = {
  debug: { text: "text-muted-foreground", row: "", bar: "transparent" },
  info: { text: "text-foreground", row: "", bar: "transparent" },
  success: { text: "text-[#067647]", row: "bg-[#079455]/[0.05]", bar: "#079455" },
  warning: { text: "text-[#b54708]", row: "bg-[#d97706]/[0.07]", bar: "#d97706" },
  error: { text: "text-[#b42318]", row: "bg-[#d92d20]/[0.08]", bar: "#d92d20" },
};

function LevelIcon({ level }: { level: ScanEventLevel }) {
  const cls = "mt-[3px] h-3 w-3 shrink-0";
  switch (level) {
    case "success":
      return <CheckCircle2 className={`${cls} text-[#079455]`} />;
    case "warning":
      return <AlertTriangle className={`${cls} text-[#d97706]`} />;
    case "error":
      return <AlertCircle className={`${cls} text-[#d92d20]`} />;
    default:
      return <Info className={`${cls} text-muted-foreground/60`} />;
  }
}

type LevelFilter = "all" | "problems" | "errors";

function clock(timestamp: string | null): string {
  return timestamp ? timestamp.slice(11, 19) : "--:--:--";
}

function formatElapsed(ms: number): string {
  const seconds = Math.max(0, Math.round(ms / 1000));
  return seconds < 60
    ? `${seconds}s`
    : `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s`;
}

/** Offset from the first event, e.g. "+1:05", so a long log reads as a timeline. */
function offset(timestamp: string | null, start: number | null): string {
  const t = parseEventTime(timestamp);
  if (t === null || start === null) return "";
  const s = Math.max(0, Math.round((t - start) / 1000));
  return `+${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** Numbers the backend only reports inside messages (kept/dismissed, PoC). */
function summarize(events: ScanEvent[]) {
  let kept: number | null = null;
  let dismissed: number | null = null;
  let pocConfirmed: number | null = null;
  let pocRun: number | null = null;
  for (const event of events) {
    const triage = /^Triage finished: (\d+) kept, (\d+) dismissed/.exec(event.message);
    if (triage) {
      kept = Number(triage[1]);
      dismissed = Number(triage[2]);
    }
    const poc = /^PoC witness finished: (\d+) of (\d+)/.exec(event.message);
    if (poc) {
      pocConfirmed = Number(poc[1]);
      pocRun = Number(poc[2]);
    }
  }
  return { kept, dismissed, pocConfirmed, pocRun };
}

interface ScanConsoleProps {
  events?: ScanEvent[];
  status: string | null;
  running: boolean;
  withUpload: boolean;
  /** 0-100 while the browser is still sending the zip, otherwise null. */
  uploadPercent: number | null;
}

/** Scan monitor: what is running now, step chips that filter the log, and a searchable, grouped log. */
export function ScanConsole({
  events = [],
  status,
  running,
  withUpload,
  uploadPercent,
}: ScanConsoleProps) {
  const [showDebug, setShowDebug] = useState(false);
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [levelFilter, setLevelFilter] = useState<LevelFilter>("all");
  const [query, setQuery] = useState("");
  const [showGraph, setShowGraph] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [follow, setFollow] = useState(true);
  const [seenCount, setSeenCount] = useState(0);
  const [now, setNow] = useState(() => Date.now());
  const logRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [running]);

  const graph = useMemo(
    () => buildScanGraph(events, status, { withUpload, aiEnabled: null, running }),
    [events, status, withUpload, running],
  );
  const nodeById = useMemo(() => new Map(graph.nodes.map((node) => [node.id, node])), [graph.nodes]);
  const nodeOf = useMemo(() => events.map((event) => scanNodeFor(event)), [events]);

  const counts = useMemo(() => {
    let warnings = 0;
    let errors = 0;
    for (const event of events) {
      if (event.level === "warning") warnings += 1;
      if (event.level === "error") errors += 1;
    }
    return { warnings, errors };
  }, [events]);

  const needle = query.trim().toLowerCase();
  const visible = useMemo(
    () =>
      events
        .map((event, index) => ({ event, index, node: nodeOf[index] }))
        .filter(({ event, node }) => {
          if (!showDebug && event.level === "debug") return false;
          if (levelFilter === "problems" && event.level !== "warning" && event.level !== "error") return false;
          if (levelFilter === "errors" && event.level !== "error") return false;
          if (selectedNode && node !== selectedNode) return false;
          if (needle && !event.message.toLowerCase().includes(needle)) return false;
          return true;
        }),
    [events, nodeOf, showDebug, levelFilter, selectedNode, needle],
  );

  // Follow the tail only while the reader is at the bottom; scrolling up pauses it.
  useEffect(() => {
    const el = logRef.current;
    if (el && follow) {
      el.scrollTop = el.scrollHeight;
      setSeenCount(visible.length);
    }
  }, [visible.length, follow, expanded]);

  const onScroll = () => {
    const el = logRef.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
    setFollow(atBottom);
    if (atBottom) setSeenCount(visible.length);
  };
  const unseen = follow ? 0 : Math.max(0, visible.length - seenCount);

  const percent =
    uploadPercent !== null ? Math.round(uploadPercent * 0.08) : estimatePercent(events, status);
  const triageProgress = [...events].reverse().find((event) => event.triaged !== null);
  const findings = [...events].reverse().find((event) => event.findings !== null)?.findings ?? null;
  const { kept, dismissed, pocConfirmed, pocRun } = summarize(events);
  const startMs = parseEventTime(events[0]?.timestamp ?? null);
  const end = running ? now : parseEventTime(events.at(-1)?.timestamp ?? null);
  const elapsed = startMs !== null && end !== null ? formatElapsed(end - startMs) : "0s";
  const failed = status === "failed" || status === "cancelled";
  const completed = status === "completed";

  const current: ProcessNode | undefined =
    graph.nodes.find((node) => node.status === "running") ??
    (failed ? graph.nodes.find((node) => node.status === "failed") : undefined);
  const latest = [...events].reverse().find((event) => event.level !== "debug");
  const lastEventMs = parseEventTime(events.at(-1)?.timestamp ?? null);

  const filtersActive = selectedNode !== null || levelFilter !== "all" || needle !== "";

  const copy = async () => {
    const text = events
      .map((event, i) => {
        const node = nodeById.get(nodeOf[i] ?? "")?.label ?? event.stage;
        return `${clock(event.timestamp)} [${event.level.toUpperCase()}] [${node}] ${event.message}`;
      })
      .join("\n");
    try {
      await navigator.clipboard.writeText(text);
      toast.success("Log copied");
    } catch {
      toast.error("Could not copy the log");
    }
  };

  const stat = (label: string, value: string, tone?: string) => (
    <div className="px-2 py-1.5">
      <div className="text-[9.5px] font-medium uppercase tracking-wider text-muted-foreground">{label}</div>
      <div className={`font-mono text-[12.5px] font-semibold num ${tone ?? "text-foreground"}`}>{value}</div>
    </div>
  );

  return (
    <section className="dashboard-card flex flex-col overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between gap-2 border-b border-border bg-surface-muted px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Radio
            strokeWidth={1.7}
            className={`h-3.5 w-3.5 ${
              running ? "animate-pulse text-[#0052cc]" : completed ? "text-[#079455]" : failed ? "text-[#d92d20]" : "text-muted-foreground"
            }`}
          />
          <h2 className="text-[12.5px] font-semibold text-foreground">Scan progress</h2>
          <span
            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
              running
                ? "border-primary/30 bg-primary/10 text-primary"
                : completed
                  ? "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
                  : failed
                    ? "border-[#d92d20]/30 bg-[#d92d20]/10 text-[#d92d20]"
                    : "border-border bg-surface text-muted-foreground"
            }`}
          >
            {running ? "Live" : status ? status : "Waiting"}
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
            title="Copy the full log"
            aria-label="Copy the full log"
            className="flex items-center gap-1 text-foreground hover:text-primary disabled:opacity-40"
          >
            <ClipboardCopy className="h-3 w-3" />
          </button>
        </div>
      </div>

      {/* Now running + progress + counters */}
      <div className="border-b border-border px-4 py-3">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
              {uploadPercent !== null ? "Uploading" : failed ? "Stopped at" : completed ? "Finished" : running ? "Now running" : "Waiting for source"}
            </div>
            <div className="truncate text-[13px] font-semibold text-foreground">
              {uploadPercent !== null
                ? "Sending the ZIP archive"
                : completed
                  ? `Done in ${elapsed}`
                  : current?.label ?? (running ? "Starting…" : "—")}
            </div>
            {latest && (running || failed) && (
              <p className={`mt-0.5 line-clamp-2 text-[11px] ${LEVEL_STYLE[latest.level].text}`} title={latest.message}>
                {latest.message}
              </p>
            )}
            {running && lastEventMs !== null && now - lastEventMs >= 15_000 && (
              <p className="mt-0.5 flex items-center gap-1 text-[10.5px] text-muted-foreground">
                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-primary" />
                Still working · last log line {formatElapsed(now - lastEventMs)} ago
              </p>
            )}
          </div>
          <span className="shrink-0 font-mono text-[12px] font-semibold text-foreground num">
            {uploadPercent !== null ? `${uploadPercent}%` : completed ? "100%" : running && events.length ? `≈ ${percent}%` : "—"}
          </span>
        </div>
        <div className="mt-2 h-1.5 overflow-hidden rounded-[2px] bg-surface-muted">
          <div
            className={`h-full transition-[width] duration-300 ${failed ? "bg-[#d92d20]" : completed ? "bg-[#079455]" : "bg-primary"}`}
            style={{ width: `${percent}%` }}
          />
        </div>

        <div className="mt-3 grid grid-cols-4 divide-x divide-border rounded border border-border bg-surface-muted/50 text-center">
          {stat("Candidates", findings !== null ? String(findings) : "—")}
          {stat("Triaged", triageProgress?.total ? `${triageProgress.triaged}/${triageProgress.total}` : "—")}
          {stat("Kept · Dropped", kept !== null ? `${kept} · ${dismissed}` : "—")}
          {stat("PoC confirmed", pocRun !== null ? `${pocConfirmed}/${pocRun}` : "—", pocConfirmed ? "text-[#b42318]" : undefined)}
        </div>
      </div>

      {/* Steps: compact chips that filter the log; the full graph is one click away */}
      <div className="border-b border-border px-3 py-2.5">
        <div className="mb-1.5 flex items-center justify-between px-1">
          <span className="text-[10.5px] font-semibold uppercase tracking-wider text-muted-foreground">Steps</span>
          <button
            type="button"
            onClick={() => setShowGraph((v) => !v)}
            className="flex items-center gap-1 text-[10.5px] font-medium text-primary hover:underline"
          >
            <Network className="h-3 w-3" />
            {showGraph ? "Hide graph" : "Show graph"}
          </button>
        </div>
        {showGraph ? (
          <ProcessGraph model={graph} selectedId={selectedNode} onSelect={setSelectedNode} />
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {graph.nodes.map((node, i) => {
              const color = STATUS_COLOR[node.status];
              const active = selectedNode === node.id;
              const muted = node.status === "pending" || node.status === "skipped";
              return (
                <button
                  key={node.id}
                  type="button"
                  onClick={() => setSelectedNode(active ? null : node.id)}
                  title={`${node.label}: ${node.caption}`}
                  className={`flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] transition-colors ${
                    active ? "ring-2 ring-primary/50" : "hover:bg-surface-muted"
                  } ${node.status === "running" ? "process-node-running" : ""}`}
                  style={{
                    borderColor: muted ? "var(--border)" : color,
                    borderStyle: node.status === "skipped" ? "dashed" : "solid",
                    background: muted ? undefined : `color-mix(in srgb, ${color} 8%, var(--surface))`,
                    opacity: node.status === "pending" ? 0.6 : 1,
                  }}
                >
                  <span className="font-mono text-[9.5px] text-muted-foreground">{i + 1}</span>
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${node.status === "running" ? "animate-pulse" : ""}`}
                    style={{ background: color }}
                  />
                  <span className="font-medium text-foreground">{node.label}</span>
                  {node.badge && (
                    <span className="font-mono text-[9.5px] font-semibold" style={{ color: muted ? undefined : color }}>
                      {node.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Log toolbar */}
      <div className="flex flex-wrap items-center gap-2 border-b border-border bg-surface-muted/60 px-3 py-1.5 text-[10.5px]">
        <span className="flex items-center gap-1.5 font-semibold uppercase tracking-wider text-muted-foreground">
          <Terminal className="h-3 w-3" />
          Log
        </span>
        <div className="flex overflow-hidden rounded border border-border">
          {(
            [
              ["all", `All ${events.length}`],
              ["problems", `Warnings ${counts.warnings + counts.errors}`],
              ["errors", `Errors ${counts.errors}`],
            ] as Array<[LevelFilter, string]>
          ).map(([value, label]) => (
            <button
              key={value}
              type="button"
              onClick={() => setLevelFilter(value)}
              className={`px-1.5 py-0.5 font-medium ${
                levelFilter === value ? "bg-primary text-primary-foreground" : "bg-surface text-muted-foreground hover:text-foreground"
              } ${value === "errors" && counts.errors && levelFilter !== value ? "text-[#d92d20]" : ""}`}
            >
              {label}
            </button>
          ))}
        </div>
        <label className="flex min-w-[120px] flex-1 items-center gap-1 rounded border border-border bg-surface px-1.5 py-0.5">
          <Search className="h-3 w-3 shrink-0 text-muted-foreground" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search the log (CWE, file, PoC…)"
            className="w-full bg-transparent text-[11px] text-foreground outline-none placeholder:text-muted-foreground/70"
          />
          {query && (
            <button type="button" onClick={() => setQuery("")} aria-label="Clear search">
              <X className="h-3 w-3 text-muted-foreground" />
            </button>
          )}
        </label>
        <label className="flex cursor-pointer items-center gap-1 text-muted-foreground">
          <input type="checkbox" checked={showDebug} onChange={(e) => setShowDebug(e.target.checked)} className="accent-primary" />
          Debug
        </label>
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          title={expanded ? "Shrink the log" : "Enlarge the log"}
          aria-label={expanded ? "Shrink the log" : "Enlarge the log"}
          className="text-muted-foreground hover:text-foreground"
        >
          {expanded ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
        </button>
      </div>

      {filtersActive && (
        <div className="flex items-center justify-between border-b border-border bg-primary/5 px-3 py-1 text-[10.5px] text-primary">
          <span>
            Showing {visible.length} of {events.length} line(s)
            {selectedNode ? ` · step: ${nodeById.get(selectedNode)?.label ?? selectedNode}` : ""}
            {levelFilter !== "all" ? ` · ${levelFilter === "errors" ? "errors only" : "warnings and errors"}` : ""}
            {needle ? ` · "${query.trim()}"` : ""}
          </span>
          <button
            type="button"
            onClick={() => {
              setSelectedNode(null);
              setLevelFilter("all");
              setQuery("");
            }}
            className="font-medium hover:underline"
          >
            Clear filters
          </button>
        </div>
      )}

      {/* Log body */}
      <div className="relative flex-1 bg-surface">
        <div
          ref={logRef}
          role="log"
          aria-live="polite"
          onScroll={onScroll}
          className={`${expanded ? "h-[640px]" : "h-[380px]"} overflow-y-auto font-mono text-[11.5px] leading-[1.45]`}
        >
          {visible.length ? (
            visible.map(({ event, index, node }, i) => {
              // Steps interleave in the event stream, so the step is a per-row tag
              // (shown when it changes) rather than a group header that would repeat.
              const stepChanged = i === 0 || visible[i - 1].node !== node;
              const meta = node ? nodeById.get(node) : undefined;
              const style = LEVEL_STYLE[event.level];
              return (
                <div
                  key={`${index}-${event.timestamp}`}
                  className={`flex items-start gap-2 border-l-2 px-3 py-[3px] ${style.row} ${
                    stepChanged && i > 0 ? "border-t border-t-border/60" : ""
                  }`}
                  style={{ borderLeftColor: style.bar }}
                >
                  <span
                    className="w-[40px] shrink-0 pt-px text-right text-[10px] text-muted-foreground num"
                    title={clock(event.timestamp)}
                  >
                    {offset(event.timestamp, startMs)}
                  </span>
                  {!selectedNode && (
                    <span
                      className="flex w-[128px] shrink-0 items-center gap-1.5 truncate pt-px font-sans text-[10.5px] font-medium text-muted-foreground"
                      title={meta?.label ?? event.stage}
                    >
                      {stepChanged && (
                        <>
                          <span
                            className="h-1.5 w-1.5 shrink-0 rounded-full"
                            style={{ background: meta ? STATUS_COLOR[meta.status] : "var(--border)" }}
                          />
                          <span className="truncate">{meta?.label ?? event.stage}</span>
                        </>
                      )}
                    </span>
                  )}
                  <LevelIcon level={event.level} />
                  <span className={`min-w-0 flex-1 whitespace-pre-wrap break-words ${style.text}`}>{event.message}</span>
                </div>
              );
            })
          ) : (
            <div className="flex h-full flex-col items-center justify-center text-center text-muted-foreground">
              <p className="text-[11.5px] font-medium">
                {events.length ? "No lines match these filters." : "The log appears here once the scan starts."}
              </p>
            </div>
          )}
        </div>
        {!follow && (
          <button
            type="button"
            onClick={() => {
              setFollow(true);
              const el = logRef.current;
              if (el) el.scrollTop = el.scrollHeight;
            }}
            className="absolute bottom-3 left-1/2 flex -translate-x-1/2 items-center gap-1 rounded-full border border-primary/30 bg-surface px-2.5 py-1 text-[11px] font-medium text-primary shadow-md hover:bg-primary/10"
          >
            <ArrowDown className="h-3 w-3" />
            {unseen ? `${unseen} new line(s)` : "Jump to latest"}
          </button>
        )}
      </div>
    </section>
  );
}
