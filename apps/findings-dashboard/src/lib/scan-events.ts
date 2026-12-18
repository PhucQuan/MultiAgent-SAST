export type ScanEventLevel = "debug" | "info" | "success" | "warning" | "error";

export interface ScanEvent {
  stage: string;
  message: string;
  level: ScanEventLevel;
  timestamp: string | null;
  triaged: number | null;
  total: number | null;
  findings: number | null;
  /** Process-graph node id sent by newer backends. */
  node?: string | null;
}

export type StepState = "pending" | "active" | "done" | "failed";

export interface PipelineStep {
  id: string;
  label: string;
  state: StepState;
}

const LEVELS = new Set(["debug", "info", "success", "warning", "error"]);

/** Turn the raw progress array returned by the backend into typed events. */
export function toScanEvents(raw: Array<Record<string, unknown>> | undefined | null): ScanEvent[] {
  const num = (value: unknown) => (typeof value === "number" ? value : null);
  return (raw ?? []).flatMap((item) => {
    if (typeof item.message !== "string" || !item.message.trim()) return [];
    const level = typeof item.level === "string" && LEVELS.has(item.level) ? (item.level as ScanEventLevel) : "info";
    return [{
      stage: typeof item.stage === "string" ? item.stage : "info",
      message: item.message,
      level,
      timestamp: typeof item.timestamp === "string" ? item.timestamp : null,
      triaged: num(item.triaged),
      total: num(item.total),
      findings: num(item.findings),
      node: typeof item.node === "string" ? item.node : null,
    }];
  });
}

const STEPS: Array<{ id: string; label: string; stages: string[] }> = [
  { id: "upload", label: "Upload", stages: ["upload", "queued"] },
  { id: "detect", label: "Detect", stages: ["request", "detect"] },
  { id: "evidence", label: "Evidence", stages: ["evidence"] },
  { id: "triage", label: "Triage", stages: ["triage"] },
  { id: "report", label: "Report", stages: ["complete"] },
];

/** Pipeline stepper state. `withUpload` hides the Upload step for folder scans. */
export function pipelineSteps(events: ScanEvent[], status: string | null, withUpload: boolean): PipelineStep[] {
  const seen = new Set(events.map((event) => event.stage));
  const steps = STEPS.filter((step) => withUpload || step.id !== "upload");
  const reached = steps.map((step) => step.stages.some((stage) => seen.has(stage) && !(stage === "queued" && step.id === "upload" && !withUpload)));
  const lastReached = reached.lastIndexOf(true);
  const failed = status === "failed";
  const done = status === "completed";
  return steps.map((step, index) => {
    let state: StepState = "pending";
    if (done) state = "done";
    else if (index < lastReached) state = "done";
    else if (index === lastReached) state = failed ? "failed" : "active";
    return { id: step.id, label: step.label, state };
  });
}

/** Rough progress estimate from the stage reached (the pipeline has no exact work count except triage). */
export function estimatePercent(events: ScanEvent[], status: string | null): number {
  if (status === "completed") return 100;
  let pct = 0;
  for (const event of events) {
    switch (event.stage) {
      case "upload": pct = Math.max(pct, 8); break;
      case "queued": pct = Math.max(pct, 10); break;
      case "request": pct = Math.max(pct, 14); break;
      case "detect": pct = Math.max(pct, event.message.startsWith("Detection finished") ? 50 : 20); break;
      case "evidence": pct = Math.max(pct, event.message.startsWith("Evidence packs ready") ? 66 : 56); break;
      case "triage":
        if (event.total && event.triaged !== null) pct = Math.max(pct, 66 + Math.round((event.triaged / event.total) * 30));
        else pct = Math.max(pct, 68);
        break;
      case "complete": pct = 100; break;
    }
  }
  return Math.min(status === "failed" ? pct : Math.min(pct, 99), 100);
}

/** Parse the backend's local "YYYY-MM-DD HH:MM:SS" timestamps. */
export function parseEventTime(value: string | null): number | null {
  if (!value) return null;
  const parsed = Date.parse(value.replace(" ", "T"));
  return Number.isNaN(parsed) ? null : parsed;
}
