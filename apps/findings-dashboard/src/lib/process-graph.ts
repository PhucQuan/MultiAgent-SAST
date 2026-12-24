import type { AutonomousAgentStep } from "@/lib/aegis-api";
import { parseEventTime, type ScanEvent } from "@/lib/scan-events";

/** Node state shown by colour in the process graph. */
export type ProcessStatus = "pending" | "running" | "done" | "failed" | "warn" | "skipped";

/** One log line attached to a node (scan event or agent step, normalised). */
export interface ProcessLog {
  key: string;
  timestamp: string | null;
  level: string;
  message: string;
  /** Short tag shown before the message (stage, agent, tool name). */
  tag: string;
  /** Extra detail line, e.g. tool name and duration. */
  detail?: string;
}

export interface ProcessNode {
  id: string;
  label: string;
  /** One-line hint under the label (what the node does, or a result). */
  caption: string;
  status: ProcessStatus;
  /** Small badge on the right (count, verdict...). */
  badge?: string;
  /** Layout position in pixels. */
  x: number;
  y: number;
  /** Narrower nodes are used for branches (investigations, deferred). */
  width: number;
  logs: ProcessLog[];
}

export interface ProcessEdge {
  id: string;
  source: string;
  target: string;
  /** Branch edges leave from the right side instead of the bottom. */
  branch?: boolean;
  /** Dashed edge for an optional or skipped path. */
  dashed?: boolean;
}

export interface ProcessGraphModel {
  nodes: ProcessNode[];
  edges: ProcessEdge[];
  height: number;
}

const MAIN_W = 236;
const BRANCH_W = 196;
const ROW = 74;

function formatDuration(ms: number): string {
  if (ms < 1000) return `${Math.max(0, Math.round(ms))}ms`;
  const seconds = Math.round(ms / 1000);
  return seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s`;
}

// ---------------------------------------------------------------- scan runs

const SCAN_NODES: Array<{ id: string; label: string; caption: string }> = [
  { id: "intake", label: "Source intake", caption: "ZIP, Git clone or snippet" },
  { id: "profile", label: "Repository profile", caption: "Languages, rule packs, strategy" },
  { id: "rules_taint", label: "Semgrep + taint tracing", caption: "Rules and source-to-sink routes" },
  { id: "secrets_iac", label: "Secrets & IaC scan", caption: "Polyglot secret and config checks" },
  { id: "merge", label: "Merge & dedupe", caption: "Combine engines, drop duplicates" },
  { id: "evidence", label: "Evidence packs", caption: "Code context for each candidate" },
  { id: "ai", label: "AI triage (S1)", caption: "Evidence-grounded verdicts" },
  { id: "poc", label: "PoC witness (sandbox)", caption: "Run traced routes in Docker" },
  { id: "report", label: "Save report", caption: "Store results and exports" },
];

/**
 * Which graph node a scan event belongs to. New backends send `node`; older
 * saved scans only have `stage`, so fall back to the stage and message text.
 */
export function scanNodeFor(event: ScanEvent): string | null {
  const message = event.message.trimStart();
  // Saved scans from before the PoC node tagged sandbox runs as "evidence".
  if (event.stage === "verify" && /^(PoC witness|\[PoC |Dismissal )/.test(message)) return "poc";
  if (event.node) return event.node;
  switch (event.stage) {
    case "upload":
    case "queued":
      return "intake";
    case "request":
      return "profile";
    case "detect":
      if (message.startsWith("Running complementary")) return "secrets_iac";
      if (message.startsWith("Detection finished") || /^CWE-\d+:/.test(message)) return "merge";
      return "rules_taint";
    case "evidence":
    case "verify":
      return "evidence";
    case "triage":
      return event.message.includes("exceeded the AI budget") ? "deferred" : "ai";
    case "complete":
    case "report":
      return "report";
    default:
      return null;
  }
}

function scanLog(event: ScanEvent, index: number): ProcessLog {
  return {
    key: `${index}-${event.timestamp}`,
    timestamp: event.timestamp,
    level: event.level,
    message: event.message,
    tag: event.stage,
  };
}

/**
 * Build the scan pipeline graph. The pipeline runs its steps one after the
 * other, so the main path is a vertical chain; the AI budget overflow hangs
 * off the triage node as a side branch.
 */
export function buildScanGraph(
  events: ScanEvent[],
  status: string | null,
  options: { withUpload: boolean; aiEnabled: boolean | null; running: boolean },
): ProcessGraphModel {
  const byNode = new Map<string, Array<{ event: ScanEvent; index: number }>>();
  let lastNode: string | null = null;
  events.forEach((event, index) => {
    const id = scanNodeFor(event);
    if (!id) return;
    if (!byNode.has(id)) byNode.set(id, []);
    byNode.get(id)!.push({ event, index });
    if (id !== "deferred") lastNode = id;
  });

  const aiOff =
    options.aiEnabled === false ||
    events.some((event) => event.message.startsWith("AI Triage off") || event.message.includes("Static Only (S0)"));
  const chain = SCAN_NODES.filter((node) => options.withUpload || node.id !== "intake" || byNode.has("intake"));
  const completed = status === "completed";
  const failed = status === "failed" || status === "cancelled";
  // Steps interleave (triage resumes after the PoC run), so the running node is the one that holds the latest
  // event, and every other node that already logged something is finished.
  const seenIndex = chain.reduce((max, node, i) => (byNode.has(node.id) ? i : max), -1);

  const nodes: ProcessNode[] = chain.map((meta, position) => {
    const items = byNode.get(meta.id) ?? [];
    let state: ProcessStatus = "pending";
    if (completed) state = items.length ? "done" : "skipped";
    else if (meta.id === lastNode)
      state = failed ? "failed" : options.running || status === "running" || status === "queued" ? "running" : "done";
    else if (items.length) state = "done";
    else if (position < seenIndex) state = "skipped";
    if (items.some(({ event }) => event.level === "error")) state = "failed";
    else if (state === "done" && items.some(({ event }) => event.level === "warning")) state = "warn";

    let caption = meta.caption;
    let badge: string | undefined;
    const label = meta.id === "ai" && aiOff ? "Triage (static only)" : meta.label;
    if (meta.id === "ai" && aiOff) caption = "Candidates kept for analyst review";
    const findings = [...items].reverse().find(({ event }) => event.findings !== null)?.event.findings;
    if (findings != null) badge = `${findings} cand.`;
    const progress = [...items].reverse().find(({ event }) => event.total !== null && event.triaged !== null)?.event;
    if (progress) badge = `${progress.triaged}/${progress.total}`;
    const packs = items.map(({ event }) => /^Evidence packs ready: (\d+)/.exec(event.message)).find(Boolean);
    if (packs) badge = `${packs[1]} packs`;
    if (meta.id === "poc") {
      const run = items.map(({ event }) => /^PoC witness finished: (\d+) of (\d+)/.exec(event.message)).find(Boolean);
      const audit = items.map(({ event }) => /^Dismissal audit finished: (\d+) of (\d+)/.exec(event.message)).find(Boolean);
      if (run) badge = `${run[1]}/${run[2]} confirmed`;
      if (audit) caption = `${audit[1]} of ${audit[2]} dismissals overturned`;
      if (items.some(({ event }) => event.message.startsWith("PoC witness skipped"))) {
        state = completed || state === "done" ? "skipped" : state;
        caption = "Skipped, see log for the reason";
      }
    }

    const start = parseEventTime(items[0]?.event.timestamp ?? null);
    const next = chain.slice(position + 1).map((n) => byNode.get(n.id)?.[0]?.event.timestamp ?? null).find(Boolean) ?? null;
    const end = parseEventTime(next ?? items.at(-1)?.event.timestamp ?? null);
    if (start !== null && end !== null && (state === "done" || state === "warn") && end - start >= 1000) {
      caption = `${caption} · ${formatDuration(end - start)}`;
    }

    return {
      id: meta.id,
      label,
      caption,
      status: state,
      badge,
      x: 0,
      y: position * ROW,
      width: MAIN_W,
      logs: items.map(({ event, index }) => scanLog(event, index)),
    };
  });

  const edges: ProcessEdge[] = nodes.slice(1).map((node, i) => ({
    id: `${nodes[i].id}->${node.id}`,
    source: nodes[i].id,
    target: node.id,
    dashed: node.status === "skipped",
  }));

  const deferred = byNode.get("deferred");
  const ai = nodes.find((node) => node.id === "ai");
  if (deferred?.length && ai) {
    const count = /(\d+)/.exec(deferred[0].event.message)?.[1];
    nodes.push({
      id: "deferred",
      label: "Over AI budget",
      caption: "Kept as needs-review, not sent to the LLM",
      status: "warn",
      badge: count ? `${count}` : undefined,
      x: MAIN_W + 44,
      y: ai.y,
      width: BRANCH_W,
      logs: deferred.map(({ event, index }) => scanLog(event, index)),
    });
    edges.push({ id: "ai->deferred", source: "ai", target: "deferred", branch: true, dashed: true });
  }

  return { nodes, edges, height: chain.length * ROW };
}

// --------------------------------------------------------- autonomous runs

const VERDICT_STATUS: Record<string, ProcessStatus> = {
  confirmed: "failed",
  likely: "warn",
  "needs-review": "warn",
  untriaged: "warn",
  dismissed: "done",
};

const INTENT_LABEL: Record<string, string> = {
  recon: "Recon",
  build_graph: "Build knowledge graph",
  static_scan: "Hybrid static scan",
  pattern_hunt: "Pattern hunt",
  sca_scan: "Dependency check",
  explore: "Explorer agent",
  investigate: "Investigator agents",
  remediate: "Remediation",
  finish: "Finish",
};

function stepLog(step: AutonomousAgentStep): ProcessLog {
  const tool = step.data?.tool as { name?: string; duration_ms?: number } | undefined;
  const detail = tool?.name
    ? `${tool.name}${typeof tool.duration_ms === "number" ? ` · ${formatDuration(tool.duration_ms)}` : ""}`
    : undefined;
  return {
    key: `step-${step.seq}`,
    timestamp: step.timestamp,
    level: step.level,
    message: step.message,
    tag: step.agent,
    detail,
  };
}

function worst(logs: ProcessLog[], fallback: ProcessStatus): ProcessStatus {
  if (logs.some((log) => log.level === "error")) return "failed";
  if (fallback === "done" && logs.some((log) => log.level === "warning")) return "warn";
  return fallback;
}

/**
 * Build the agent process graph from the run's step log: one node per
 * objective set, per planner intent and per investigated candidate, then the
 * stop decision and the report. Tool calls are attached to the intent that
 * triggered them, so clicking a node shows exactly what that agent did.
 */
export function buildAgentGraph(steps: AutonomousAgentStep[], runStatus: string | null): ProcessGraphModel {
  const nodes: ProcessNode[] = [];
  const edges: ProcessEdge[] = [];
  const running = runStatus === "running" || runStatus === "queued";
  const cursor: { current: ProcessNode | null } = { current: null };
  let branchRow = 0;

  const addMain = (node: Omit<ProcessNode, "x" | "y" | "width">) => {
    const previous = nodes.filter((n) => n.x === 0).at(-1);
    const y = previous ? Math.max(previous.y + ROW, branchRow) : 0;
    const created: ProcessNode = { ...node, x: 0, y, width: MAIN_W };
    if (previous) edges.push({ id: `${previous.id}->${created.id}`, source: previous.id, target: created.id });
    nodes.push(created);
    cursor.current = created;
    branchRow = 0;
    return created;
  };

  for (const step of [...steps].sort((a, b) => a.seq - b.seq)) {
    const log = stepLog(step);
    if (step.agent === "goals") {
      const goals = Array.isArray(step.data?.goals) ? (step.data?.goals as unknown[]).length : null;
      addMain({
        id: `goals-${step.seq}`,
        label: "Objectives",
        caption: goals ? `${goals} verifiable objective(s)` : "Prompt decomposed",
        status: "done",
        logs: [log],
      });
      continue;
    }
    if (step.agent === "planner" && step.action === "issue_intent") {
      const intent = (step.data?.intent ?? {}) as { id?: string; kind?: string; decided_by?: string };
      const kind = intent.kind ?? "intent";
      const decided = intent.decided_by ?? (/PlannerAgent:(\w+)/.exec(step.message)?.[1] ?? "");
      addMain({
        id: `intent-${intent.id ?? step.seq}`,
        label: INTENT_LABEL[kind] ?? kind.replace(/_/g, " "),
        caption: decided ? `Chosen by planner (${decided === "llm" ? "LLM" : decided})` : "Planner intent",
        status: "done",
        logs: [log],
      });
      continue;
    }
    if (step.agent === "investigator" && step.action === "investigated" && cursor.current) {
      const match = /^(CWE-\d+)\s+(\S+)\s+->\s+([\w-]+)/.exec(step.message);
      const verdict = match?.[3] ?? "reviewed";
      const parent: ProcessNode = cursor.current;
      const siblings = nodes.filter((n) => n.id.startsWith(`${parent.id}/inv-`)).length;
      const y = parent.y + siblings * 58;
      nodes.push({
        id: `${parent.id}/inv-${step.seq}`,
        label: match ? `${match[1]} · ${match[2]}` : "Candidate",
        caption: /\((\d+ tool call.*)\)\s*$/.exec(step.message)?.[1] ?? "",
        status: VERDICT_STATUS[verdict] ?? "done",
        badge: verdict,
        x: MAIN_W + 44,
        y,
        width: BRANCH_W + 64,
        logs: [log],
      });
      edges.push({ id: `${parent.id}->inv-${step.seq}`, source: parent.id, target: `${parent.id}/inv-${step.seq}`, branch: true });
      branchRow = Math.max(branchRow, y + 58 + 16);
      continue;
    }
    if (step.agent === "planner" && step.action === "decide_finish") {
      addMain({ id: `finish-${step.seq}`, label: "Planner: finish", caption: "Nothing valuable left to try", status: "done", logs: [log] });
      continue;
    }
    if (step.agent === "stop") {
      addMain({
        id: `stop-${step.seq}`,
        label: "Stop condition",
        caption: step.action.replace(/_/g, " "),
        status: step.level === "error" ? "failed" : step.level === "warning" ? "warn" : "done",
        logs: [log],
      });
      continue;
    }
    if (step.agent === "reporter") {
      addMain({ id: `report-${step.seq}`, label: "Report", caption: "Findings, coverage and patches", status: "done", logs: [log] });
      continue;
    }
    // Tool calls, graph updates, dispatch: attach to the node in progress.
    const target: ProcessNode =
      cursor.current ?? addMain({ id: "start", label: "Start", caption: "Run started", status: "done", logs: [] });
    target.logs.push(log);
    if (step.action === "graph_updated") target.badge = /rev (\d+)/.exec(step.message)?.[0] ?? target.badge;
  }

  for (const node of nodes) {
    if (node.x === 0) node.status = worst(node.logs, node.status);
  }
  const last = nodes.filter((n) => n.x === 0).at(-1);
  if (last && running) last.status = "running";
  if (last && runStatus === "failed") last.status = "failed";

  const height = nodes.reduce((max, node) => Math.max(max, node.y + ROW), ROW);
  return { nodes, edges, height };
}
