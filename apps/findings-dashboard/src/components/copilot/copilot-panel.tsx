"use client";

import { useEffect, useImperativeHandle, useRef, useState, type RefObject } from "react";
import {
  Bot,
  Check,
  ChevronDown,
  Copy,
  FileSearch,
  History,
  ListOrdered,
  Maximize2,
  Minimize2,
  SendHorizontal,
  RefreshCw,
  Sparkles,
  SquarePen,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { Markdown, SEVERITY_DOT } from "@/components/copilot/markdown";
import { askCopilot, type CopilotCitation } from "@/lib/aegis-api";
import { useBackendStatus } from "@/lib/backend-status";
import {
  loadConversations,
  newId,
  now,
  saveConversations,
  titleFrom,
  type CopilotConversation,
  type CopilotMessage,
} from "@/lib/copilot-store";

export interface CopilotHandle {
  ask: (text: string) => void;
}

interface CopilotPanelProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  scanId: string | null;
  scanLabel: string | null;
  finding: { id: string; title: string } | null;
  onOpenFinding: (findingId: string) => void;
  controlRef?: RefObject<CopilotHandle | null>;
}

const SLASH = [
  { cmd: "/summary", text: "summary", hint: "Overview of this scan" },
  { cmd: "/critical", text: "what should I fix first?", hint: "Highest-severity findings" },
  { cmd: "/files", text: "which files are riskiest?", hint: "Files with the most findings" },
  { cmd: "/explain", text: "explain F1", hint: "Explain a finding (/explain F3)" },
  { cmd: "/fix", text: "how do I fix F1", hint: "How to fix a finding (/fix F3)" },
  { cmd: "/help", text: "help", hint: "What the Copilot can do" },
];

function clock(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export function CopilotPanel({ open, onOpenChange, scanId, scanLabel, finding, onOpenFinding, controlRef }: CopilotPanelProps) {
  const backend = useBackendStatus();
  const [conversations, setConversations] = useState<CopilotConversation[]>(loadConversations);
  const [activeId, setActiveId] = useState<string | null>(() => loadConversations().sort((a, b) => b.updatedAt - a.updatedAt)[0]?.id ?? null);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [slashIndex, setSlashIndex] = useState(0);
  const [busySince, setBusySince] = useState(0);
  const [tick, setTick] = useState(0);
  const inputRef = useRef<HTMLTextAreaElement | null>(null);
  const endRef = useRef<HTMLDivElement | null>(null);

  const active = conversations.find((item) => item.id === activeId) ?? null;
  const messages = active?.messages ?? [];
  const aiOn = backend.state === "online" && backend.ai?.configured === true;
  const slashOpen = draft.startsWith("/") && !draft.includes(" ");
  const slashItems = SLASH.filter((item) => item.cmd.startsWith(draft.toLowerCase()));

  useEffect(() => {
    endRef.current?.scrollIntoView({ block: "end" });
  }, [messages.length, busy, open]);

  useEffect(() => {
    if (open) window.setTimeout(() => inputRef.current?.focus(), 60);
  }, [open]);

  useEffect(() => {
    if (!busy) return;
    const id = window.setInterval(() => setTick(now()), 1000);
    return () => window.clearInterval(id);
  }, [busy]);

  const commit = (next: CopilotConversation[]) => {
    setConversations(next);
    saveConversations(next);
  };

  const send = async (raw: string, mode: "auto" | "ai" = "auto", repeat = false) => {
    let text = raw.trim();
    if (!text || busy) return;
    const slash = SLASH.find((item) => text.toLowerCase().startsWith(`${item.cmd} `) || text.toLowerCase() === item.cmd);
    if (slash) {
      const arg = text.slice(slash.cmd.length).trim();
      text = arg ? `${slash.text.replace(/ ?F1$/, "")} ${arg}`.trim() : finding && (slash.cmd === "/explain" || slash.cmd === "/fix") ? slash.text.replace(/F1$/, "this") : slash.text;
    }
    const userMsg: CopilotMessage = { id: newId("u"), role: "user", content: text, ts: now() };
    setBusySince(now());
    setTick(now());
    const id = active?.id ?? newId("c");
    const base = active ?? { id, title: titleFrom(text), updatedAt: now(), messages: [] };
    const withUser: CopilotConversation = { ...base, updatedAt: now(), messages: repeat ? base.messages : [...base.messages, userMsg] };
    const others = conversations.filter((item) => item.id !== id);
    setActiveId(id);
    commit([withUser, ...others]);
    setDraft("");
    setBusy(true);
    try {
      const reply = await askCopilot({
        message: text,
        scan_id: scanId,
        finding_id: finding?.id ?? null,
        history: base.messages.slice(-6).map((m) => ({ role: m.role, content: m.content })),
        mode,
      });
      const assistant: CopilotMessage = {
        id: newId("a"),
        role: "assistant",
        content: reply.reply,
        ts: now(),
        mode: reply.mode,
        citations: reply.citations,
        suggestions: reply.suggestions,
        note: reply.note,
      };
      commit([{ ...withUser, updatedAt: now(), messages: [...withUser.messages, assistant] }, ...others]);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Request failed.";
      const failed: CopilotMessage = {
        id: newId("a"),
        role: "assistant",
        content: `I could not reach the scan service.\n\n${message}\n\nStart it with \`python -m aegis serve\` and try again.`,
        ts: now(),
        error: true,
      };
      commit([{ ...withUser, updatedAt: now(), messages: [...withUser.messages, failed] }, ...others]);
    } finally {
      setBusy(false);
    }
  };

  useImperativeHandle(controlRef, () => ({
    ask: (text: string) => {
      onOpenChange(true);
      void send(text);
    },
  }));

  const startNew = () => {
    setActiveId(null);
    setDraft("");
    setHistoryOpen(false);
    inputRef.current?.focus();
  };

  const removeConversation = (id: string) => {
    commit(conversations.filter((item) => item.id !== id));
    if (activeId === id) setActiveId(null);
  };

  const cite = (citation: CopilotCitation) => onOpenFinding(citation.finding_id);

  const copyText = (text: string) => {
    void navigator.clipboard.writeText(text).then(() => toast.success("Copied"));
  };

  const quick = finding
    ? [
        { icon: FileSearch, title: "Explain this finding", text: "explain this finding" },
        { icon: Wrench, title: "How do I fix it?", text: "how do I fix this" },
        { icon: ListOrdered, title: "What should I fix first?", text: "what should I fix first?" },
        { icon: Sparkles, title: "Summarize the scan", text: "summary" },
      ]
    : [
        { icon: Sparkles, title: "Summarize this scan", text: "summary" },
        { icon: ListOrdered, title: "What should I fix first?", text: "what should I fix first?" },
        { icon: FileSearch, title: "Which files are riskiest?", text: "which files are riskiest?" },
        { icon: Wrench, title: "Explain the top finding", text: "explain F1" },
      ];

  if (!open) return null;

  return (
    <aside
      role="dialog"
      aria-label="Veritrace Copilot"
      className={`fixed bottom-4 right-4 top-[72px] z-40 flex max-w-[calc(100vw-2rem)] flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-[0_24px_60px_-12px_rgba(15,23,42,0.35)] transition-[width] duration-200 ${expanded ? "w-[760px]" : "w-[440px]"}`}
      onKeyDown={(event) => {
        if (event.key === "Escape") onOpenChange(false);
      }}
    >
      <header className="flex items-center justify-between gap-3 border-b border-slate-100 bg-gradient-to-r from-[#3659c9] to-[#4f74e3] px-4 py-3 text-white">
        <div className="flex min-w-0 items-center gap-2.5">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-white/15"><Sparkles className="h-4 w-4" /></span>
          <div className="min-w-0">
            <div className="text-[13.5px] font-semibold leading-tight">Veritrace Copilot</div>
            <div className="flex items-center gap-1.5 text-[10.5px] text-blue-100">
              <i className={`h-1.5 w-1.5 rounded-full ${backend.state === "online" ? "bg-emerald-300" : "bg-rose-300"}`} />
              {backend.state === "offline" ? "Scan service offline" : aiOn ? `AI · ${backend.state === "online" ? backend.ai?.model : ""}` : "Local answers from scan data"}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-0.5">
          <HeaderButton label="New chat" onClick={startNew}><SquarePen className="h-4 w-4" /></HeaderButton>
          <HeaderButton label="Chat history" onClick={() => setHistoryOpen((v) => !v)}><History className="h-4 w-4" /></HeaderButton>
          <HeaderButton label={expanded ? "Narrow panel" : "Widen panel"} onClick={() => setExpanded((v) => !v)}>
            {expanded ? <Minimize2 className="h-4 w-4" /> : <Maximize2 className="h-4 w-4" />}
          </HeaderButton>
          <HeaderButton label="Close (Esc)" onClick={() => onOpenChange(false)}><X className="h-4 w-4" /></HeaderButton>
        </div>
      </header>

      <div className="flex items-center gap-2 border-b border-slate-100 bg-slate-50 px-4 py-2 text-[11px] text-slate-500">
        <span className="font-medium text-slate-600">Context</span>
        {scanId ? (
          <>
            <span className="max-w-[170px] truncate rounded-md border border-slate-200 bg-white px-2 py-0.5 font-medium text-slate-700" title={scanLabel ?? scanId}>{scanLabel ?? scanId}</span>
            {finding && <span className="max-w-[160px] truncate rounded-md border border-blue-200 bg-blue-50 px-2 py-0.5 font-medium text-blue-700" title={finding.title}>{finding.title}</span>}
          </>
        ) : (
          <span className="text-amber-700">No scan selected. Open one in Findings first.</span>
        )}
      </div>

      {historyOpen && (
        <div className="absolute inset-x-0 top-[100px] z-10 max-h-[60%] overflow-y-auto border-b border-slate-200 bg-white p-2 shadow-lg">
          {conversations.length === 0 && <p className="px-3 py-4 text-center text-xs text-slate-500">No saved chats yet.</p>}
          {[...conversations].sort((a, b) => b.updatedAt - a.updatedAt).map((item) => (
            <div key={item.id} className={`group flex items-center justify-between rounded-lg px-3 py-2 text-[12px] hover:bg-slate-50 ${item.id === activeId ? "bg-blue-50" : ""}`}>
              <button type="button" className="min-w-0 flex-1 text-left" onClick={() => { setActiveId(item.id); setHistoryOpen(false); }}>
                <div className="truncate font-medium text-slate-800">{item.title}</div>
                <div className="text-[10.5px] text-slate-400">{item.messages.length} messages · {new Date(item.updatedAt).toLocaleDateString()}</div>
              </button>
              <button type="button" aria-label="Delete chat" onClick={() => removeConversation(item.id)} className="rounded p-1 text-slate-400 opacity-0 hover:bg-rose-50 hover:text-rose-600 group-hover:opacity-100">
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-4">
        {messages.length === 0 ? (
          <div className="flex h-full flex-col justify-center">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-[#eef2ff] text-[#3659c9]"><Bot className="h-6 w-6" /></div>
            <h2 className="mt-3 text-center text-[15px] font-semibold text-slate-900">Ask about your scan</h2>
            <p className="mx-auto mt-1 max-w-[320px] text-center text-[12px] leading-5 text-slate-500">
              Answers come from the real findings of the selected scan, with references you can click. Type <kbd className="rounded border border-slate-300 bg-slate-50 px-1 font-mono text-[10px]">/</kbd> for commands.
            </p>
            <div className="mt-5 grid grid-cols-2 gap-2.5">
              {quick.map(({ icon: Icon, title, text }) => (
                <button
                  key={title}
                  type="button"
                  disabled={!scanId}
                  onClick={() => void send(text)}
                  className="group rounded-xl border border-slate-200 bg-white p-3 text-left transition hover:border-[#9db0e8] hover:bg-[#f6f8ff] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Icon className="h-4 w-4 text-[#3659c9]" />
                  <div className="mt-2 text-[12px] font-semibold text-slate-800">{title}</div>
                </button>
              ))}
            </div>
          </div>
        ) : (
          <ul className="space-y-4">
            {messages.map((m, index) => (
              <li key={m.id} className={m.role === "user" ? "flex justify-end" : "flex gap-2.5"}>
                {m.role === "assistant" && (
                  <span className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ${m.error ? "bg-rose-50 text-rose-600" : "bg-[#eef2ff] text-[#3659c9]"}`}><Sparkles className="h-3.5 w-3.5" /></span>
                )}
                <div className={m.role === "user" ? "max-w-[82%] rounded-2xl rounded-br-md bg-[#3659c9] px-3.5 py-2 text-[12.5px] leading-6 text-white" : "min-w-0 flex-1"}>
                  {m.role === "user" ? (
                    <span className="whitespace-pre-wrap">{m.content}</span>
                  ) : (
                    <>
                      <Markdown text={m.content} citations={m.citations} onCite={cite} />
                      {m.citations && m.citations.length > 0 && !m.citations.every((c) => m.content.includes(`**${c.ref}**`) || m.content.includes(`[${c.ref}]`)) && (
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {m.citations.map((c) => (
                            <button
                              key={c.finding_id}
                              type="button"
                              onClick={() => cite(c)}
                              title={`${c.title} · ${c.file}:${c.line ?? "?"}`}
                              className="flex max-w-full items-center gap-1.5 rounded-full border border-slate-200 bg-white px-2 py-1 text-[10.5px] text-slate-600 hover:border-[#9db0e8] hover:bg-[#f6f8ff]"
                            >
                              <i className={`h-1.5 w-1.5 shrink-0 rounded-full ${SEVERITY_DOT[c.severity] ?? "bg-slate-400"}`} />
                              <span className="font-mono font-semibold text-slate-800">{c.ref}</span>
                              <span className="truncate">{c.file.split("/").pop()}:{c.line ?? "?"}</span>
                            </button>
                          ))}
                        </div>
                      )}
                      {m.note && <p className="mt-2 text-[10.5px] italic text-slate-400">{m.note}</p>}
                      <div className="mt-1.5 flex items-center gap-2 text-[10px] text-slate-400">
                        <span>{clock(m.ts)}</span>
                        {m.mode && <span className={`rounded px-1.5 py-px font-semibold ${m.mode === "ai" ? "bg-violet-50 text-violet-600" : "bg-slate-100 text-slate-500"}`}>{m.mode === "ai" ? "AI" : "Local"}</span>}
                        <button type="button" onClick={() => copyText(m.content)} className="flex items-center gap-1 hover:text-slate-600" aria-label="Copy answer"><Copy className="h-3 w-3" /> Copy</button>
                      </div>
                      {index === messages.length - 1 && !busy && aiOn && m.mode === "local" && !m.error && messages[index - 1]?.role === "user" && (
                        <button
                          type="button"
                          onClick={() => void send(messages[index - 1].content, "ai", true)}
                          className="mt-2 flex items-center gap-1.5 rounded-full border border-violet-200 bg-violet-50 px-2.5 py-1 text-[11px] font-semibold text-violet-700 hover:bg-violet-100"
                        >
                          <RefreshCw className="h-3 w-3" /> Refine with AI
                        </button>
                      )}
                      {index === messages.length - 1 && m.suggestions && m.suggestions.length > 0 && !busy && (
                        <div className="mt-2.5 flex flex-wrap gap-1.5">
                          {m.suggestions.map((s) => (
                            <button key={s} type="button" onClick={() => void send(s)} className="rounded-full border border-[#cfd8f5] bg-[#f6f8ff] px-2.5 py-1 text-[11px] font-medium text-[#3659c9] hover:bg-[#e8edff]">
                              {s}
                            </button>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              </li>
            ))}
            {busy && (
              <li className="flex gap-2.5" aria-label="Copilot is typing">
                <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-[#eef2ff] text-[#3659c9]"><Sparkles className="h-3.5 w-3.5" /></span>
                <span className="mt-2 flex flex-col gap-1">
                  <span className="flex items-center gap-1">
                    {[0, 150, 300].map((delay) => <i key={delay} className="h-1.5 w-1.5 animate-bounce rounded-full bg-slate-400" style={{ animationDelay: `${delay}ms` }} />)}
                  </span>
                  {tick - busySince > 5000 && (
                    <span className="text-[11px] text-slate-500">Thinking with the AI model ({Math.round((tick - busySince) / 1000)}s). Reasoning models can take up to a minute.</span>
                  )}
                </span>
              </li>
            )}
            <div ref={endRef} />
          </ul>
        )}
      </div>

      <div className="relative border-t border-slate-100 bg-white p-3">
        {slashOpen && slashItems.length > 0 && (
          <ul role="listbox" className="absolute inset-x-3 bottom-full mb-1 overflow-hidden rounded-xl border border-slate-200 bg-white shadow-lg">
            {slashItems.map((item, index) => (
              <li key={item.cmd} role="option" aria-selected={index === slashIndex % slashItems.length}>
                <button
                  type="button"
                  onMouseEnter={() => setSlashIndex(index)}
                  onClick={() => { setDraft(`${item.cmd} `); inputRef.current?.focus(); }}
                  className={`flex w-full items-center justify-between px-3 py-2 text-left text-[12px] ${index === slashIndex % slashItems.length ? "bg-[#eef2ff]" : ""}`}
                >
                  <span className="font-mono font-semibold text-[#3659c9]">{item.cmd}</span>
                  <span className="text-slate-500">{item.hint}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
        <form
          onSubmit={(event) => { event.preventDefault(); void send(draft); }}
          className="flex items-end gap-2 rounded-xl border border-slate-300 bg-white px-3 py-2 focus-within:border-[#3659c9] focus-within:ring-2 focus-within:ring-[#3659c9]/15"
        >
          <textarea
            ref={inputRef}
            value={draft}
            rows={1}
            disabled={busy}
            aria-label="Message the Copilot"
            placeholder={scanId ? "Ask about this scan, or type / for commands" : "Open a scan first, then ask"}
            onChange={(event) => { setDraft(event.target.value); setSlashIndex(0); event.target.style.height = "auto"; event.target.style.height = `${Math.min(event.target.scrollHeight, 120)}px`; }}
            onKeyDown={(event) => {
              if (slashOpen && slashItems.length) {
                if (event.key === "ArrowDown") { event.preventDefault(); setSlashIndex((i) => (i + 1) % slashItems.length); return; }
                if (event.key === "ArrowUp") { event.preventDefault(); setSlashIndex((i) => (i - 1 + slashItems.length) % slashItems.length); return; }
                if (event.key === "Tab" || (event.key === "Enter" && draft !== slashItems[slashIndex % slashItems.length].cmd)) {
                  event.preventDefault();
                  setDraft(`${slashItems[slashIndex % slashItems.length].cmd} `);
                  return;
                }
              }
              if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); void send(draft); }
            }}
            className="max-h-[120px] min-h-[24px] flex-1 resize-none bg-transparent text-[13px] leading-6 text-slate-900 outline-none placeholder:text-slate-400"
          />
          <button
            type="submit"
            disabled={busy || !draft.trim()}
            aria-label="Send"
            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[#3659c9] text-white transition hover:bg-[#2f4fb5] disabled:bg-slate-200 disabled:text-slate-400"
          >
            {busy ? <Check className="h-4 w-4 animate-pulse" /> : <SendHorizontal className="h-4 w-4" />}
          </button>
        </form>
        <div className="mt-1.5 flex items-center justify-between px-1 text-[10px] text-slate-400">
          <span>Enter to send · Shift+Enter for a new line</span>
          <span className="flex items-center gap-1"><ChevronDown className="h-3 w-3" />{aiOn ? "AI answers can be wrong; check the cited code" : "Answers are computed from scan data"}</span>
        </div>
      </div>
    </aside>
  );
}

function HeaderButton({ label, onClick, children }: { label: string; onClick: () => void; children: React.ReactNode }) {
  return (
    <button type="button" aria-label={label} title={label} onClick={onClick} className="rounded-lg p-1.5 text-blue-50 transition hover:bg-white/15">
      {children}
    </button>
  );
}
