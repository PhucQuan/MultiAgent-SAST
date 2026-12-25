"use client";

import { useEffect, useRef, useState } from "react";
import {
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardCopy,
  Database,
  FileArchive,
  FileText,
  LoaderCircle,
  MessageSquare,
  Paperclip,
  Send,
  ShieldAlert,
  Square,
  Target,
  Terminal,
  Workflow,
  Wrench,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { Markdown } from "@/components/copilot/markdown";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { KnowledgeGraphView } from "@/components/pages/knowledge-graph-view";
import { AgentProcessView } from "@/components/agent-process-view";
import {
  askCopilot,
  getAutonomousRun,
  getAutonomousStreamUrl,
  sendAutonomousMessage,
  listAutonomousRuns,
  listBackendSkills,
  startAutonomousRun,
  startAutonomousUploadRun,
  stopAutonomousRun,
  type AutonomousAgentStep,
  type AutonomousChatTurn,
  type AutonomousGraphState,
  type AutonomousRunState,
  type AutonomousRunSummary,
  type BackendProject,
  type CopilotCitation,
  type KgNode,
  type SkillPackSummary,
} from "@/lib/aegis-api";

/** Thời gian hiện tại tính bằng mili giây; để ở mức module cho các hàm xử lý sự kiện dùng. */
const stamp = () => Date.now();

/** Short local date for telling sessions apart, e.g. "17 Dec, 21:03". */
function sessionDate(value: string | null | undefined): string {
  const d = value ? new Date(value.replace(" ", "T")) : null;
  return d && Number.isFinite(d.valueOf())
    ? d.toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" })
    : "unknown time";
}

interface AutonomousAgentPageProps {
  projects: BackendProject[];
  defaultTargetPath?: string;
  scanId?: string | null;
  scanLabel?: string | null;
  onOpenFinding?: (findingId: string, runId?: string) => void;
  onRunCompleted?: () => void;
}

interface QuickChatTurn {
  id: string;
  role: "user" | "assistant";
  content: string;
  citations?: CopilotCitation[];
  ts: string;
}

const HUNT_PRESETS = [
  {
    label: "Hunt RCE & SQLi",
    prompt:
      "Find all SQL Injection (CWE-89) and OS Command Injection (CWE-78) vulnerabilities, trace taint paths, and verify with code evidence.",
    autoFix: false,
  },
  {
    label: "Full Audit + Auto-Fix",
    prompt:
      "Perform a full OWASP Top 10 security audit across all files, eliminate false positives, and generate verified remediation patches.",
    autoFix: true,
  },
  {
    label: "Secrets, SSRF & Traversal",
    prompt:
      "Hunt for hardcoded secrets (CWE-798), SSRF (CWE-918), and path traversal (CWE-22) across entrypoints.",
    autoFix: false,
  },
];

const ASK_PRESETS = [
  { label: "Which files are riskiest?", prompt: "which files are riskiest?" },
  { label: "What should I fix first?", prompt: "what should I fix first?" },
  { label: "Summarize this scan", prompt: "summary" },
];

const AGENT_TAG: Record<string, { label: string; tone: string }> = {
  goals: { label: "GOALS", tone: "border-primary/30 bg-primary/10 text-primary" },
  planner: { label: "PLANNER", tone: "border-border bg-surface-muted text-foreground" },
  worker: {
    label: "WORKER",
    tone: "border-[#2e90fa]/30 bg-[#2e90fa]/10 text-[#0052cc] dark:text-[#53b1fd]",
  },
  graph: {
    label: "GRAPH",
    tone: "border-[#d97706]/30 bg-[#d97706]/10 text-[#b45309] dark:text-[#fbbf24]",
  },
  investigator: {
    label: "INVESTIGATOR",
    tone: "border-[#7a5af8]/30 bg-[#7a5af8]/10 text-[#5925dc] dark:text-[#a48afb]",
  },
  stop: { label: "STOP", tone: "border-[#079455]/30 bg-[#079455]/10 text-[#079455]" },
  reporter: { label: "REPORT", tone: "border-[#079455]/30 bg-[#079455]/10 text-[#079455]" },
};

interface ToolCallPayload {
  name: string;
  skill?: string | null;
  args?: Record<string, unknown>;
  output?: string;
  duration_ms?: number | null;
}

function ToolCallRow({ step, tool }: { step: AutonomousAgentStep; tool: ToolCallPayload }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="overflow-hidden rounded border border-border bg-surface">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs transition-colors hover:bg-surface-muted/60"
      >
        <div className="flex min-w-0 items-center gap-2">
          {open ? (
            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
          )}
          <Wrench strokeWidth={1.6} className="h-3.5 w-3.5 shrink-0 text-primary" />
          <span className="truncate font-mono text-[11.5px] font-semibold text-foreground">
            {tool.name}
          </span>
          {tool.skill && (
            <span className="hidden shrink-0 rounded border border-border bg-surface-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground sm:inline">
              skill:{tool.skill}
            </span>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-2 font-mono text-[11.5px] text-muted-foreground num">
          {typeof tool.duration_ms === "number" && tool.duration_ms > 0 && (
            <span>{tool.duration_ms}ms</span>
          )}
          <span className={step.level === "success" ? "text-[#079455]" : ""}>
            {step.timestamp.slice(11, 19)}
          </span>
        </div>
      </button>
      {tool.output && !open && (
        <div className="border-t border-border/60 bg-surface-muted/35 px-3 py-1.5 text-[11.5px] text-muted-foreground">
          {tool.output}
        </div>
      )}
      {open && (
        <div className="space-y-2 border-t border-border bg-surface-muted/50 px-3 py-2.5 font-mono text-[11.5px]">
          {tool.skill && (
            <div>
              <span className="text-muted-foreground">skill: </span>
              <span className="text-foreground">{tool.skill}</span>
            </div>
          )}
          {tool.args && Object.keys(tool.args).length > 0 && (
            <div>
              <div className="text-[11.5px] uppercase tracking-wider text-muted-foreground">
                Input
              </div>
              <pre className="mt-0.5 overflow-x-auto rounded border border-border bg-surface p-2 text-foreground">
                {JSON.stringify(tool.args, null, 2)}
              </pre>
            </div>
          )}
          {tool.output && (
            <div>
              <div className="text-[11.5px] uppercase tracking-wider text-muted-foreground">
                Output
              </div>
              <div className="mt-0.5 whitespace-pre-wrap rounded border border-border bg-surface p-2 text-foreground">
                {tool.output}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function AutonomousAgentPage({
  projects,
  scanId,
  scanLabel,
  onOpenFinding,
  onRunCompleted,
}: AutonomousAgentPageProps) {
  const [prompt, setPrompt] = useState("");
  const [chatMode, setChatMode] = useState<"hunt" | "ask" | "continue">("hunt");
  const modeInitRef = useRef(false);
  const [activeTab, setActiveTab] = useState<"chat" | "process" | "graph" | "findings" | "report">("chat");
  // "graph_updated" follows every step; hidden by default so the stream reads as decisions and results.
  const [showGraphEvents, setShowGraphEvents] = useState(false);
  const [selectedProjectId, setSelectedProjectId] = useState<string>("");
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [enableAi, setEnableAi] = useState(true);
  const [autoFix, setAutoFix] = useState(true);
  const [run, setRun] = useState<AutonomousRunState | null>(null);
  const [runHistory, setRunHistory] = useState<AutonomousRunSummary[]>([]);
  const [chatTurns, setChatTurns] = useState<QuickChatTurn[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [skillPacks, setSkillPacks] = useState<SkillPackSummary[]>([]);
  const [totalSkills, setTotalSkills] = useState<number>(0);
  const [selectedPacks, setSelectedPacks] = useState<string[]>([]);

  const fileRef = useRef<HTMLInputElement | null>(null);
  const feedRef = useRef<HTMLDivElement | null>(null);
  const streamRef = useRef<EventSource | null>(null);

  const running = run?.status === "queued" || run?.status === "running";

  useEffect(() => {
    if (run && !modeInitRef.current) {
      modeInitRef.current = true;
      setChatMode("continue");
    }
  }, [run]);

  useEffect(() => {
    let cancelled = false;
    void listBackendSkills()
      .then((res) => {
        if (!cancelled) {
          setSkillPacks(res.packs);
          setTotalSkills(res.total);
        }
      })
      .catch(() => {
        // ignore when offline
      });

    void listAutonomousRuns()
      .then(async (res) => {
        if (cancelled) return;
        setRunHistory(res.runs);
        if (res.runs.length > 0) {
          const latest = await getAutonomousRun(res.runs[0].run_id);
          if (!cancelled) {
            setRun(latest);
            if (latest.status === "queued" || latest.status === "running") {
              attachStream(latest.run_id);
            }
          }
        }
      })
      .catch(() => {
        // ignore when offline
      });

    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const togglePack = (packId: string) => {
    setSelectedPacks((curr) =>
      curr.includes(packId) ? curr.filter((p) => p !== packId) : [...curr, packId],
    );
  };

  useEffect(() => {
    if (feedRef.current && activeTab === "chat") {
      feedRef.current.scrollTop = feedRef.current.scrollHeight;
    }
  }, [run?.steps.length, run?.chat?.length, chatTurns.length, activeTab]);

  useEffect(() => {
    return () => {
      streamRef.current?.close();
    };
  }, []);

  function attachStream(runId: string) {
    if (typeof EventSource === "undefined") return;
    const es = new EventSource(getAutonomousStreamUrl(runId), { withCredentials: true });
    streamRef.current = es;
    es.addEventListener("update", (ev) => {
      try {
        const next = JSON.parse((ev as MessageEvent<string>).data) as AutonomousRunState;
        setRun(next);
        if (next.status === "completed") {
          es.close();
          onRunCompleted?.();
          void listAutonomousRuns().then((res) => setRunHistory(res.runs)).catch(() => {});
          toast.success("Autonomous audit completed & saved to Reports", {
            description: `${next.report?.summary.actionable ?? 0} actionable finding(s) documented.`,
          });
        } else if (next.status === "failed" || next.status === "stopped") {
          es.close();
        }
      } catch {
        // ignore malformed frame
      }
    });
    es.onerror = () => {
      es.close();
    };
  }

  const askScan = async (overridePrompt?: string) => {
    const text = (overridePrompt ?? prompt).trim();
    if (!text) return;
    const ts = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const userTurn: QuickChatTurn = { id: `u-${stamp()}`, role: "user", content: text, ts };
    setChatTurns((curr) => [...curr, userTurn]);
    setPrompt("");
    setActiveTab("chat");
    setSubmitting(true);
    try {
      const reply = await askCopilot({
        message: text,
        scan_id: scanId ?? null,
        finding_id: null,
        history: chatTurns.slice(-6).map((t) => ({ role: t.role, content: t.content })),
        mode: "auto",
      });
      setChatTurns((curr) => [
        ...curr,
        {
          id: `a-${stamp()}`,
          role: "assistant",
          content: reply.reply,
          citations: reply.citations,
          ts: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        },
      ]);
    } catch (err) {
      toast.error("Unable to query scan assistant", {
        description: err instanceof Error ? err.message : "Backend request failed.",
      });
    } finally {
      setSubmitting(false);
    }
  };

  const continueRun = async () => {
    const text = prompt.trim();
    if (!text || !run) return;
    setSubmitting(true);
    setPrompt("");
    const now = new Date().toISOString().slice(0, 19).replace("T", " ");
    setRun((cur) => (cur ? { ...cur, chat: [...(cur.chat ?? []), { role: "user", content: text, ts: now }] } : cur));
    try {
      const res = await sendAutonomousMessage(run.run_id, text);
      setRun((cur) => (cur ? { ...cur, chat: res.chat, status: res.status } : cur));
      if (res.resumed) {
        streamRef.current?.close();
        attachStream(run.run_id);
      }
    } catch (err) {
      toast.error("Unable to continue this run", {
        description: err instanceof Error ? err.message : "Backend request failed.",
      });
    } finally {
      setSubmitting(false);
    }
  };

  const launch = async (overridePrompt?: string, overrideAutoFix?: boolean) => {
    const text = (overridePrompt ?? prompt).trim();
    if (!text) {
      toast.error("Enter an objective for the Autonomous Agent.");
      return;
    }
    setSubmitting(true);
    setActiveTab("chat");
    streamRef.current?.close();
    try {
      const started = zipFile
        ? await startAutonomousUploadRun({
            file: zipFile,
            prompt: text,
            enable_ai: enableAi,
            auto_fix: overrideAutoFix ?? autoFix,
            skill_packs: selectedPacks.length ? selectedPacks : undefined,
          })
        : await startAutonomousRun({
            prompt: text,
            project_id: selectedProjectId || undefined,
            enable_ai: enableAi,
            auto_fix: overrideAutoFix ?? autoFix,
            skill_packs: selectedPacks.length ? selectedPacks : undefined,
          });
      setRun(started);
      setPrompt("");
      attachStream(started.run_id);
    } catch (err) {
      toast.error("Unable to start Autonomous Agent", {
        description: err instanceof Error ? err.message : "Backend request failed.",
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleStop = async () => {
    if (!run) return;
    try {
      await stopAutonomousRun(run.run_id);
      toast("Stop signal sent");
    } catch {
      toast.error("Unable to stop run");
    }
  };

  const copyMarkdown = async () => {
    if (!run?.report?.markdown) return;
    await navigator.clipboard.writeText(run.report.markdown);
    toast.success("Markdown report copied");
  };

  const graph = run?.graph;
  const findings = run?.report?.findings ?? [];
  const patches = run?.report?.patches ?? [];
  const hasActivity = Boolean(run) || chatTurns.length > 0;

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background p-4 sm:p-6">
      <div className="mx-auto flex w-full max-w-[1440px] flex-col gap-3.5">
        {/* Flat Enterprise Header */}
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3.5">
          <div>
            <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-foreground">
              Autonomous Security Agent
            </h1>
            <p className="mt-0.5 text-[12px] text-muted-foreground">
              Unified workspace to ask questions about scan results or dispatch autonomous multi-agent hunts &amp; auto-fix patches.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            {runHistory.length > 0 && (
              <select
                value={run?.run_id ?? ""}
                onChange={(e) => {
                  const id = e.target.value;
                  if (!id) {
                    setRun(null);
                    return;
                  }
                  void getAutonomousRun(id)
                    .then((loaded) => {
                      setRun(loaded);
                      if (loaded.status === "queued" || loaded.status === "running") {
                        attachStream(loaded.run_id);
                      }
                    })
                    .catch(() => toast.error("Failed to load autonomous run"));
                }}
                aria-label="Autonomous run history"
                className="h-7.5 max-w-[240px] rounded border border-border bg-surface px-2 text-[11px] text-foreground outline-none focus:border-primary"
              >
                <option value="">+ New agent session</option>
                {runHistory.map((item) => (
                  <option key={item.run_id} value={item.run_id} title={item.prompt}>
                    {item.target_name} · {sessionDate(item.started_at)} · {item.findings ?? 0} findings{item.status === "completed" ? "" : ` · ${item.status}`}
                  </option>
                ))}
              </select>
            )}
            {/* One context at a time: the loaded agent session, or (with no session) the scan that Q&A will use. */}
            {!run && scanLabel && (
              <span className="rounded border border-border bg-surface px-2 py-1 text-muted-foreground">
                Scan for Q&amp;A: <strong className="text-foreground">{scanLabel}</strong>
              </span>
            )}
            {run && (
              <>
                <span className="rounded border border-border bg-surface px-2 py-1 text-muted-foreground" title={run.target}>
                  Target: <strong className="text-foreground">{run.target_name}</strong> · started {sessionDate(run.started_at)}
                </span>
                <span className={`rounded border px-2 py-1 font-semibold uppercase ${
                  run.status === "completed" ? "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
                    : run.status === "running" || run.status === "queued" ? "border-primary/30 bg-primary/10 text-primary"
                      : "border-[#d92d20]/30 bg-[#d92d20]/10 text-[#d92d20]"
                }`}>
                  {run.status}
                </span>
              </>
            )}
          </div>
        </header>

        {/* Loaded Security Skill Packs Bar */}
        {skillPacks.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="mr-1 font-mono text-[11.5px] font-semibold uppercase tracking-wider text-muted-foreground">
              Skills ({totalSkills}):
            </span>
            {skillPacks.map((pack) => {
              const active = selectedPacks.length === 0 || selectedPacks.includes(pack.id);
              return (
                <button
                  key={pack.id}
                  type="button"
                  disabled={running}
                  onClick={() => togglePack(pack.id)}
                  className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-medium transition-colors ${
                    active
                      ? "border-border bg-surface text-foreground hover:border-primary"
                      : "border-border/50 bg-surface-muted/40 text-muted-foreground opacity-60 hover:opacity-100"
                  }`}
                >
                  <span>{pack.label}</span>
                  <span className="font-mono text-[11.5px] text-muted-foreground num">
                    {pack.count}
                  </span>
                </button>
              );
            })}
            {selectedPacks.length > 0 && (
              <button
                type="button"
                onClick={() => setSelectedPacks([])}
                className="ml-1 text-[11.5px] font-medium text-primary hover:underline"
              >
                All
              </button>
            )}
          </div>
        )}

        {/* Single Unified Full-Width Workspace Card (No Cramped Split) */}
        <section className="dashboard-card flex flex-col overflow-hidden">
          {/* Unified Top Bar: Underline Tabs + Compact Live Telemetry */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface-muted/60 px-4">
            <div className="flex items-center gap-5 text-xs font-medium">
              {(
                [
                  ["chat", "Chat & Agent Stream", MessageSquare],
                  ["process", "Process", Workflow],
                  [
                    "graph",
                    graph
                      ? `Knowledge Graph (${graph.counts.goals_met}/${graph.counts.goals})`
                      : "Knowledge Graph",
                    Database,
                  ],
                  ["findings", `Findings (${findings.length})`, ShieldAlert],
                  ["report", `Report & Patches (${patches.length})`, FileText],
                ] as const
              ).map(([id, label, Icon]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setActiveTab(id)}
                  className={`flex items-center gap-1.5 border-b-2 py-3 transition-colors ${
                    activeTab === id
                      ? "border-primary font-semibold text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground"
                  }`}
                >
                  <Icon strokeWidth={1.6} className="h-3.5 w-3.5" />
                  {label}
                </button>
              ))}
            </div>

            {graph && (
              <div className="hidden items-center gap-3 font-mono text-[11px] text-muted-foreground md:flex">
                <span>
                  Goals <strong className="text-foreground">{graph.counts.goals_met}/{graph.counts.goals}</strong>
                </span>
                <span>
                  Assets <strong className="text-foreground">{graph.counts.assets}</strong>
                </span>
                <span>
                  Intents <strong className="text-foreground">{graph.counts.intents}</strong>
                </span>
                <span>rev {graph.revision}</span>
                <label className="flex cursor-pointer items-center gap-1.5 font-sans text-[11.5px]">
                  <input type="checkbox" checked={showGraphEvents} onChange={(e) => setShowGraphEvents(e.target.checked)} className="accent-primary" />
                  Show graph updates
                </label>
              </div>
            )}
          </div>

          {/* TAB 1: Unified Full-Width Chat & Live Agent Stream */}
          {activeTab === "chat" && (
            <>
              {/* Compact Controls Row */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface px-4 py-2">
                <input
                  ref={fileRef}
                  type="file"
                  accept=".zip,application/zip"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0] ?? null;
                    if (f && !f.name.toLowerCase().endsWith(".zip")) {
                      toast.error("Please upload a .zip archive.");
                    } else if (f) {
                      setZipFile(f);
                      setSelectedProjectId("");
                      setChatMode("hunt");
                    }
                    e.target.value = "";
                  }}
                />

                <div className="flex flex-wrap items-center gap-2">
                  {/* Mode Switch: Autonomous Hunt vs Ask Scan */}
                  <div className="inline-flex rounded border border-border bg-surface-muted p-0.5 text-[11px] font-medium">
                    {run && (
                      <button
                        type="button"
                        onClick={() => setChatMode("continue")}
                        className={`rounded px-2.5 py-1 transition-colors ${
                          chatMode === "continue"
                            ? "bg-surface font-semibold text-foreground shadow-xs"
                            : "text-muted-foreground hover:text-foreground"
                        }`}
                      >
                        Continue this run
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setChatMode("hunt")}
                      className={`rounded px-2.5 py-1 transition-colors ${
                        chatMode === "hunt"
                          ? "bg-surface font-semibold text-foreground shadow-xs"
                          : "text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      New hunt
                    </button>
                    <button
                      type="button"
                      onClick={() => setChatMode("ask")}
                      className={`rounded px-2.5 py-1 transition-colors ${
                        chatMode === "ask"
                          ? "bg-surface font-semibold text-foreground shadow-xs"
                          : "text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      Ask Scan Q&amp;A
                    </button>
                  </div>

                  {chatMode === "hunt" && (
                    <>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={running}
                        onClick={() => fileRef.current?.click()}
                        className="h-7.5 gap-1.5 rounded border-border bg-surface px-2.5 text-xs font-medium"
                      >
                        <Paperclip className="h-3.5 w-3.5 text-muted-foreground" />
                        Upload .zip
                      </Button>

                      {zipFile ? (
                        <span className="inline-flex items-center gap-1.5 rounded border border-primary/30 bg-primary/10 px-2 py-1 text-xs font-medium text-foreground">
                          <FileArchive className="h-3.5 w-3.5 text-primary" />
                          <span className="max-w-[200px] truncate">{zipFile.name}</span>
                          <button
                            type="button"
                            disabled={running}
                            onClick={() => setZipFile(null)}
                            aria-label="Remove archive"
                            className="text-muted-foreground hover:text-foreground"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        </span>
                      ) : (
                        <select
                          value={selectedProjectId}
                          onChange={(e) => setSelectedProjectId(e.target.value)}
                          disabled={running}
                          aria-label="Select project"
                          className="h-7.5 rounded border border-input bg-surface px-2 text-xs text-foreground outline-none focus:border-primary"
                        >
                          <option value="">Latest project</option>
                          {projects.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name}
                            </option>
                          ))}
                        </select>
                      )}
                    </>
                  )}
                </div>

                {chatMode === "hunt" ? (
                  <div className="flex items-center gap-3 text-[11px] text-muted-foreground">
                    <label className="flex cursor-pointer items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={enableAi}
                        onChange={(e) => setEnableAi(e.target.checked)}
                        disabled={running}
                        className="accent-primary"
                      />
                      AI Triage
                    </label>
                    <label className="flex cursor-pointer items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={autoFix}
                        onChange={(e) => setAutoFix(e.target.checked)}
                        disabled={running}
                        className="accent-primary"
                      />
                      Auto-Fix
                    </label>
                  </div>
                ) : chatMode === "continue" ? (
                  <div className="text-[11px] text-muted-foreground">
                    Same session: graph, findings and coverage are kept. Ask, or tell the agent where to look next.
                  </div>
                ) : (
                  <div className="text-[11px] text-muted-foreground">
                    {scanId
                      ? `Querying scan: ${scanLabel ?? scanId}`
                      : "Select a completed scan in Issues or Overview to query findings"}
                  </div>
                )}
              </div>

              {/* Full-Width Conversation & Tool Execution Stream */}
              <div ref={feedRef} className="h-[calc(100vh-370px)] min-h-[340px] max-h-[520px] space-y-3 overflow-y-auto p-5">
                {!hasActivity ? (
                  <div className="flex h-full flex-col items-center justify-center text-center">
                    <Target strokeWidth={1.5} className="h-7 w-7 text-muted-foreground" />
                    <p className="mt-2.5 text-[13.5px] font-semibold text-foreground">
                      {chatMode === "hunt"
                        ? "Upload a .zip or pick a project, then tell the agents what to hunt"
                        : "Ask anything about your active scan results"}
                    </p>
                    <p className="mt-1 max-w-lg text-[12px] text-muted-foreground">
                      {chatMode === "hunt"
                        ? "Every skill invocation and security tool call (Recon, Polyglot SAST, Semgrep, Call-Graph Taint, Evidence Triage, Patch Gate) streams here in full width."
                        : "Get instant risk rankings, file breakdowns, CWE explanations, and remediation guidance with clickable finding references."}
                    </p>
                    <div className="mt-4 flex flex-wrap justify-center gap-2">
                      {chatMode === "hunt"
                        ? HUNT_PRESETS.map((preset) => (
                            <button
                              key={preset.label}
                              type="button"
                              onClick={() => void launch(preset.prompt, preset.autoFix)}
                              className="rounded border border-border bg-surface-muted px-3 py-1.5 text-xs font-medium text-foreground transition-colors hover:border-primary hover:text-primary"
                            >
                              {preset.label}
                            </button>
                          ))
                        : ASK_PRESETS.map((preset) => (
                            <button
                              key={preset.label}
                              type="button"
                              onClick={() => void askScan(preset.prompt)}
                              className="rounded border border-border bg-surface-muted px-3 py-1.5 text-xs font-medium text-foreground transition-colors hover:border-primary hover:text-primary"
                            >
                              {preset.label}
                            </button>
                          ))}
                    </div>
                  </div>
                ) : (
                  <div className="mx-auto max-w-4xl space-y-3">
                    {/* Quick Scan Q&A Turns */}
                    {chatTurns.map((turn) => (
                      <div
                        key={turn.id}
                        className={`flex gap-3 ${turn.role === "user" ? "justify-end" : "justify-start"}`}
                      >
                        {turn.role === "assistant" && (
                          <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border border-border bg-surface-muted text-primary">
                            <Bot className="h-3.5 w-3.5" />
                          </span>
                        )}
                        <div
                          className={`max-w-[90%] rounded-lg px-4 py-2.5 text-xs ${
                            turn.role === "user"
                              ? "bg-primary text-primary-foreground"
                              : "border border-border bg-surface text-foreground"
                          }`}
                        >
                          {turn.role === "user" ? (
                            <p className="whitespace-pre-wrap text-[12.5px] font-medium">
                              {turn.content}
                            </p>
                          ) : (
                            <Markdown
                              text={turn.content}
                              citations={turn.citations}
                              onCite={(c) => onOpenFinding?.(c.finding_id)}
                            />
                          )}
                        </div>
                      </div>
                    ))}

                    {/* Autonomous Multi-Agent Stream */}
                    {run && (
                      <div className="space-y-2.5">
                        <div className="rounded border border-border bg-surface-muted px-4 py-2.5">
                          <div className="flex items-center justify-between text-[11.5px] font-semibold uppercase tracking-wider text-muted-foreground">
                            <span>Autonomous Objective · {run.target_name}</span>
                            <span className="font-mono">{run.status}</span>
                          </div>
                          <p className="mt-1 text-xs font-medium text-foreground">{run.prompt}</p>
                        </div>

                        {timeline(run).filter((entry) => showGraphEvents || entry.kind !== "step" || entry.step.action !== "graph_updated").map((entry) => {
                          if (entry.kind === "chat") {
                            return <RunChatBubble key={`c-${entry.turn.ts}-${entry.idx}`} turn={entry.turn} onCite={(id) => onOpenFinding?.(id, run?.run_id)} />;
                          }
                          const step = entry.step;
                          const tool = step.data?.tool as ToolCallPayload | undefined;
                          if (step.action === "tool_call" && tool) {
                            return <ToolCallRow key={step.seq} step={step} tool={tool} />;
                          }
                          const tag = AGENT_TAG[step.agent] ?? {
                            label: step.agent.toUpperCase(),
                            tone: "border-border bg-surface-muted text-foreground",
                          };
                          return (
                            <div
                              key={step.seq}
                              className="flex items-start gap-2.5 rounded border border-border/70 bg-surface px-3.5 py-2 text-xs"
                            >
                              <span
                                className={`mt-0.5 shrink-0 rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${tag.tone}`}
                              >
                                {tag.label}
                              </span>
                              <div className="min-w-0 flex-1">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-mono text-[11.5px] text-muted-foreground">
                                    {step.action}
                                  </span>
                                  <span className="font-mono text-[11.5px] text-muted-foreground num">
                                    {step.timestamp.slice(11, 19)}
                                  </span>
                                </div>
                                <p className="mt-0.5 whitespace-pre-wrap text-[12px] text-foreground">
                                  {step.message}
                                </p>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}

                    {(running || submitting) && (
                      <div className="flex items-center gap-2 px-1 py-1 text-xs text-muted-foreground">
                        <LoaderCircle className="h-3.5 w-3.5 animate-spin text-primary" />
                        <span>
                          {running
                            ? "Agents are executing tools and updating the Knowledge Graph..."
                            : "Analyzing scan evidence..."}
                        </span>
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Unified Command Composer */}
              <div className="border-t border-border bg-surface-muted/50 p-3">
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (chatMode === "ask") {
                      void askScan();
                    } else if (chatMode === "continue" && run) {
                      void continueRun();
                    } else {
                      void launch();
                    }
                  }}
                  className="mx-auto flex max-w-4xl gap-2"
                >
                  <Input
                    value={prompt}
                    onChange={(e) => setPrompt(e.target.value)}
                    disabled={(running && chatMode !== "continue") || submitting}
                    placeholder={
                      chatMode === "continue"
                        ? "Guide the agent (e.g. 'search deeper for SSRF in api/', 'why is F3 critical?', 'investigate the unresolved ones')..."
                        : chatMode === "ask"
                        ? "Ask about findings (e.g. 'which files are riskiest?', 'explain F1', 'summary')..."
                        : "Dispatch an autonomous hunt (e.g. 'Find all RCE, SQLi, and Secrets and generate verified patches')..."
                    }
                    className="h-9 flex-1 rounded border-input bg-surface text-xs text-foreground"
                  />
                  {running && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => void handleStop()}
                      className="h-9 gap-1.5 rounded border-[#d92d20]/40 px-3 text-xs text-[#d92d20]"
                    >
                      <Square className="h-3 w-3 fill-current" /> Stop
                    </Button>
                  )}
                  {running && chatMode !== "continue" ? null : (
                    <Button
                      type="submit"
                      size="sm"
                      disabled={submitting || !prompt.trim()}
                      className="h-9 gap-1.5 rounded bg-primary px-4 text-xs font-medium text-primary-foreground"
                    >
                      {submitting ? (
                        <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Send className="h-3.5 w-3.5" />
                      )}
                      {chatMode === "ask" ? "Ask" : chatMode === "continue" ? "Send" : "Run Agent"}
                    </Button>
                  )}
                </form>
              </div>
            </>
          )}

          {/* TAB 2: Knowledge Graph */}
          {activeTab === "process" && (
            <AgentProcessView steps={run?.steps ?? []} status={run?.status ?? null} />
          )}

          {activeTab === "graph" && (
            <div className="min-h-[540px] p-5">
              {graph ? (
                <div className="mx-auto max-w-4xl space-y-4">
                  <div className="grid grid-cols-3 divide-x divide-border rounded border border-border bg-surface-muted/50 text-center sm:grid-cols-6">
                    <Stat label="Goals" value={`${graph.counts.goals_met}/${graph.counts.goals}`} />
                    <Stat label="Graph nodes" value={graph.counts.nodes ?? 0} />
                    <Stat label="Graph edges" value={graph.counts.edges ?? 0} />
                    <Stat label="Intents" value={graph.counts.intents} />
                    <Stat label="Findings" value={graph.counts.findings} />
                    <Stat label="Coverage rows" value={graph.coverage?.counts.total ?? 0} />
                  </div>

                  <div>
                    <h3 className="mb-1.5 text-[11.5px] font-semibold uppercase tracking-wider text-muted-foreground">
                      Knowledge Graph
                    </h3>
                    <KnowledgeGraphView
                      nodes={graph.graph?.nodes ?? []}
                      edges={graph.graph?.edges ?? []}
                      truncated={graph.graph?.truncated}
                    />
                  </div>

                  {graph.lineage && graph.lineage.nodes.length > 0 && <LineageSection lineage={graph.lineage} todo={graph.todo ?? []} />}

                  {graph.coverage && graph.coverage.rows.length > 0 && (
                    <div>
                      <h3 className="mb-1.5 text-[11.5px] font-semibold uppercase tracking-wider text-muted-foreground">
                        Coverage Ledger
                      </h3>
                      <div className="mb-2 flex flex-wrap gap-1.5 text-[11.5px]">
                        {Object.entries(graph.coverage.counts)
                          .filter(([k, v]) => k !== "total" && v > 0)
                          .map(([k, v]) => (
                            <span key={k} className="rounded border border-border bg-surface-muted px-1.5 py-0.5 font-mono text-muted-foreground">
                              {k.replaceAll("_", " ")}: {v}
                            </span>
                          ))}
                      </div>
                      <div className="max-h-72 divide-y divide-border overflow-y-auto rounded border border-border">
                        {graph.coverage.rows.slice(0, 60).map((row) => (
                          <div key={`${row.surface}-${row.risk_area}`} className="px-3.5 py-2 text-xs">
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate font-mono text-[11px] font-semibold text-foreground">
                                {row.surface} <span className="text-muted-foreground">· {row.risk_area}</span>
                              </span>
                              <span
                                className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                                  row.outcome === "needs_follow_up"
                                    ? "border-[#d97706]/30 bg-[#d97706]/10 text-[#b45309]"
                                    : row.outcome === "reported"
                                      ? "border-[#d92d20]/30 bg-[#d92d20]/10 text-[#d92d20]"
                                      : "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
                                }`}
                              >
                                {row.outcome.replaceAll("_", " ")}
                              </span>
                            </div>
                            <p className="mt-0.5 text-[11.5px] text-muted-foreground">
                              {row.evidence} <span className="font-mono text-[11.5px]">({row.source})</span>
                            </p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div>
                    <h3 className="mb-1.5 text-[11.5px] font-semibold uppercase tracking-wider text-muted-foreground">
                      Verifiable Objectives
                    </h3>
                    <div className="divide-y divide-border rounded border border-border">
                      {graph.goals.map((g) => (
                        <div key={g.id} className="flex items-start justify-between gap-2 px-3.5 py-2.5 text-xs">
                          <div className="min-w-0">
                            <span className="mr-1.5 font-mono font-semibold text-primary">{g.id}</span>
                            <span className="text-foreground">{g.title}</span>
                            {g.evidence && (
                              <div className="mt-0.5 font-mono text-[11.5px] text-muted-foreground">
                                {g.evidence}
                              </div>
                            )}
                          </div>
                          <span
                            className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                              g.status === "met"
                                ? "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
                                : "border-border bg-surface-muted text-muted-foreground"
                            }`}
                          >
                            {g.status}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div>
                    <h3 className="mb-1.5 text-[11.5px] font-semibold uppercase tracking-wider text-muted-foreground">
                      Planner Intents &amp; Workers
                    </h3>
                    <div className="divide-y divide-border rounded border border-border">
                      {graph.intents.map((i) => (
                        <div key={i.id} className="px-3.5 py-2.5 text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-[11px] font-semibold text-foreground">
                              {i.kind} {i.worker ? `· ${i.worker}` : ""}
                              {i.decided_by && (
                                <span className="ml-1.5 rounded border border-border bg-surface-muted px-1 py-0.5 text-[10.5px] font-normal uppercase text-muted-foreground">
                                  {i.decided_by === "llm" ? "chosen by LLM" : "rule order"}
                                </span>
                              )}
                            </span>
                            <span className="font-mono text-[11.5px] uppercase text-muted-foreground">
                              {i.status}
                            </span>
                          </div>
                          <p className="mt-0.5 text-[11.5px] text-muted-foreground">
                            {i.result_summary || i.description}
                          </p>
                          {i.rationale && (
                            <p className="mt-0.5 text-[11px] italic text-muted-foreground">Why: {i.rationale}</p>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>

                  {graph.facts.length > 0 && (
                    <div>
                      <h3 className="mb-1.5 text-[11.5px] font-semibold uppercase tracking-wider text-muted-foreground">
                        Discovered Facts
                      </h3>
                      <ul className="space-y-1.5 text-[12px] text-foreground">
                        {graph.facts.map((fact, idx) => (
                          <li key={idx} className="flex items-start gap-2">
                            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#079455]" />
                            <span>{fact.summary}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              ) : (
                <EmptyPane text="Knowledge Graph state populates live once an Autonomous Hunt is dispatched." />
              )}
            </div>
          )}

          {/* TAB 3: Findings */}
          {activeTab === "findings" && (
            <div className="min-h-[540px] p-5">
              {findings.length > 0 ? (
                <div className="mx-auto max-w-5xl divide-y divide-border rounded border border-border">
                  {findings.map((f) => (
                    <AutonomousFindingRow
                      key={`${f.id}-${f.file}-${f.line}`}
                      f={f}
                      onOpen={onOpenFinding ? () => onOpenFinding(f.id, run?.run_id) : undefined}
                    />
                  ))}
                </div>
              ) : (
                <EmptyPane
                  text={running ? "Workers are still hunting..." : "No findings recorded yet."}
                />
              )}
            </div>
          )}

          {/* TAB 4: Report & Patches */}
          {activeTab === "report" && (
            <div className="min-h-[540px] p-5">
              {run?.report ? (
                <div className="mx-auto max-w-5xl space-y-5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-foreground">
                      Executive Security Report
                    </span>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => void copyMarkdown()}
                      className="h-7.5 gap-1 rounded text-[11px]"
                    >
                      <ClipboardCopy className="h-3 w-3" /> Copy Markdown
                    </Button>
                  </div>
                  <div className="rounded border border-border bg-surface p-4">
                    <Markdown
                      text={run.report.markdown}
                      onCite={(c) => onOpenFinding?.(c.finding_id)}
                    />
                  </div>
                  {patches.length > 0 && (
                    <div className="space-y-2.5">
                      <h3 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                        Verified Auto-Fix Patches ({patches.length})
                      </h3>
                      {patches.map((p, idx) => (
                        <div key={idx} className="overflow-hidden rounded border border-border">
                          <div className="flex items-center justify-between border-b border-border bg-surface-muted px-3 py-1.5 font-mono text-[11px]">
                            <span>
                              {p.file_path} ({p.cwe || p.finding_id})
                            </span>
                            <span
                              className={
                                p.verification.passed ? "text-[#079455]" : "text-[#d92d20]"
                              }
                            >
                              {p.verification.passed ? "VERIFIED" : "DRAFT"}
                            </span>
                          </div>
                          <pre className="overflow-x-auto bg-[#0d1117] p-3 font-mono text-[11px] text-[#e6edf3]">
                            {p.unified_diff}
                          </pre>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                <EmptyPane text="Reporter Agent output and verified patches appear here once finished." />
              )}
            </div>
          )}
        </section>
      </div>
    </main>
  );
}

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="py-2.5">
      <div className="text-[11.5px] font-medium uppercase tracking-wider text-muted-foreground">
        {label}
      </div>
      <div className="font-mono text-sm font-semibold text-foreground num">{value}</div>
    </div>
  );
}

function EmptyPane({ text }: { text: string }) {
  return (
    <div className="flex h-[460px] flex-col items-center justify-center text-center text-muted-foreground">
      <Terminal strokeWidth={1.5} className="h-6 w-6 opacity-60" />
      <p className="mt-2 max-w-sm text-xs">{text}</p>
    </div>
  );
}

/** Chuỗi tiến trình của đợt chạy: mục tiêu sinh ra intent, intent sinh ra sự kiện và cảnh báo; kèm todolist nhiều vòng của planner. */
function LineageSection({
  lineage,
  todo,
}: {
  lineage: NonNullable<AutonomousGraphState["lineage"]>;
  todo: NonNullable<AutonomousGraphState["todo"]>;
}) {
  const byId = new Map(lineage.nodes.map((n) => [n.id, n]));
  const out = (src: string, kind: string) =>
    lineage.edges.filter((e) => e.src === src && e.kind === kind).map((e) => byId.get(e.dst)).filter((n): n is KgNode => !!n);
  const goals = lineage.nodes.filter((n) => n.kind === "goal");
  return (
    <div>
      <h3 className="mb-1.5 text-[11.5px] font-semibold uppercase tracking-wider text-muted-foreground">Exploration lineage</h3>
      {todo.length > 0 && (
        <ul className="mb-2 space-y-0.5 rounded border border-border bg-surface-muted/50 px-3 py-2 text-[11.5px]">
          <li className="text-[11.5px] font-semibold uppercase tracking-wider text-muted-foreground">Planner todolist (kept across wake-ups)</li>
          {todo.map((t, i) => (
            <li key={i} className={t.status === "done" ? "text-muted-foreground line-through" : "text-foreground"}>
              {t.status === "done" ? "✓" : "○"} {t.text}
            </li>
          ))}
        </ul>
      )}
      <div className="divide-y divide-border rounded border border-border text-xs">
        {goals.map((g) => {
          const intents = out(g.id, "spawns");
          return (
            <div key={g.id} className="px-3.5 py-2">
              <p className="font-semibold text-foreground">{g.label}</p>
              {intents.length === 0 ? (
                <p className="text-[11px] text-muted-foreground">No intent issued for this goal.</p>
              ) : (
                intents.map((it) => {
                  const yielded = out(it.id, "yields");
                  const facts = yielded.filter((n) => n.kind === "fact").length;
                  const finds = yielded.filter((n) => n.kind === "finding").length;
                  return (
                    <p key={it.id} className="ml-3 mt-0.5 font-mono text-[11px] text-muted-foreground">
                      └ {it.label} → {facts} fact(s), {finds} finding(s)
                    </p>
                  );
                })
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

type TimelineEntry =
  | { kind: "step"; ts: string; step: AutonomousAgentStep }
  | { kind: "chat"; ts: string; turn: AutonomousChatTurn; idx: number };

/** Trộn bước chạy của agent và hội thoại theo thời gian; cùng giây thì tin nhắn đứng trước các bước nó khởi động. */
function timeline(run: AutonomousRunState): TimelineEntry[] {
  const items: TimelineEntry[] = [
    ...run.steps.map((step) => ({ kind: "step" as const, ts: step.timestamp, step })),
    ...(run.chat ?? []).map((turn, idx) => ({ kind: "chat" as const, ts: turn.ts, turn, idx })),
  ];
  return items
    .map((it, i) => ({ it, i }))
    .sort((a, b) => (a.it.ts < b.it.ts ? -1 : a.it.ts > b.it.ts ? 1 : a.it.kind === b.it.kind ? a.i - b.i : a.it.kind === "chat" ? -1 : 1))
    .map(({ it }) => it);
}

type AutonomousFinding = NonNullable<AutonomousRunState["report"]>["findings"][number];

const SEVERITY_TONE: Record<string, string> = {
  CRITICAL: "border-[#d92d20]/30 bg-[#d92d20]/10 text-[#d92d20]",
  HIGH: "border-[#f79009]/30 bg-[#f79009]/10 text-[#f79009]",
  MEDIUM: "border-[#eab308]/30 bg-[#eab308]/10 text-[#eab308]",
  LOW: "border-border bg-surface-muted text-muted-foreground",
};

/** Một dòng cảnh báo: bấm để mở rộng xem giải thích, khuyến nghị, độ tin cậy; có nút mở trang chi tiết nếu cảnh báo có trong lượt quét đang mở. */
function AutonomousFindingRow({ f, onOpen }: { f: AutonomousFinding; onOpen?: () => void }) {
  const [open, setOpen] = useState(false);
  const tone = SEVERITY_TONE[String(f.severity).toUpperCase()] ?? SEVERITY_TONE.LOW;
  return (
    <div className="text-xs">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="w-full cursor-pointer p-3.5 text-left transition-colors hover:bg-surface-muted/50"
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {open ? (
              <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
            )}
            <span className={`rounded border px-1.5 py-0.5 font-mono text-[11.5px] font-semibold uppercase ${tone}`}>{f.severity}</span>
            <span className="font-semibold text-foreground">{f.cwe || f.type}</span>
            <span className="rounded bg-surface-muted px-1.5 py-0.5 text-[11.5px] text-muted-foreground">{f.triage_status}</span>
          </div>
          <span className="font-mono text-[11px] text-muted-foreground">
            {f.file}:{f.line}
          </span>
        </div>
        <p className="mt-1.5 text-[12px] text-foreground">{f.message}</p>
      </button>
      {open && (
        <div className="space-y-2 border-t border-border bg-surface-muted/30 px-3.5 pb-3.5 pt-2.5">
          <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1 text-[11px]">
            <dt className="text-muted-foreground">ID</dt>
            <dd className="font-mono text-foreground">{f.id}</dd>
            <dt className="text-muted-foreground">Engine</dt>
            <dd className="text-foreground">{f.engine || "-"}</dd>
            <dt className="text-muted-foreground">Confidence</dt>
            <dd className="text-foreground">{typeof f.confidence === "number" ? f.confidence.toFixed(2) : "not rated"}</dd>
          </dl>
          {f.explanation && (
            <div>
              <div className="mb-1 text-[11px] font-semibold text-foreground">Evidence and reasoning</div>
              <pre className="overflow-x-auto whitespace-pre-wrap rounded bg-surface-muted p-2.5 font-mono text-[11px] text-muted-foreground">{f.explanation}</pre>
            </div>
          )}
          {f.recommendation && (
            <div>
              <div className="mb-1 text-[11px] font-semibold text-foreground">Recommendation</div>
              <p className="text-[12px] text-muted-foreground">{f.recommendation}</p>
            </div>
          )}
          {onOpen && (
            <Button type="button" size="sm" variant="outline" onClick={onOpen}>
              Open full detail
            </Button>
          )}
        </div>
      )}
    </div>
  );
}

function RunChatBubble({ turn, onCite }: { turn: AutonomousChatTurn; onCite?: (id: string) => void }) {
  const user = turn.role === "user";
  return (
    <div className={`flex gap-3 ${user ? "justify-end" : "justify-start"}`}>
      {!user && (
        <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border border-border bg-surface-muted text-primary">
          <Bot className="h-3.5 w-3.5" />
        </span>
      )}
      <div
        className={`max-w-[90%] rounded-lg px-4 py-2.5 text-xs ${
          user ? "bg-primary text-primary-foreground" : "border border-border bg-surface text-foreground"
        }`}
      >
        {user ? (
          <p className="whitespace-pre-wrap text-[12.5px] font-medium">{turn.content}</p>
        ) : (
          <>
            <Markdown text={turn.content} citations={[]} onCite={(c) => onCite?.(c.finding_id)} />
            {turn.resumed && turn.directive && (
              <p className="mt-2 border-t border-border pt-1.5 font-mono text-[11.5px] text-muted-foreground">
                Continuing this run → {turn.directive}
              </p>
            )}
          </>
        )}
      </div>
    </div>
  );
}
