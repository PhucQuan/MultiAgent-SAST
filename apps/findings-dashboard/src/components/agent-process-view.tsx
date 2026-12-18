"use client";

import { useMemo, useState } from "react";
import { Terminal, Wrench } from "lucide-react";
import type { AutonomousAgentStep } from "@/lib/aegis-api";
import { buildAgentGraph, type ProcessStatus } from "@/lib/process-graph";
import { ProcessGraph, STATUS_COLOR, STATUS_LABEL } from "@/components/process-graph";

const LEVEL_TEXT: Record<string, string> = {
  success: "text-[#079455]",
  warning: "text-[#d97706]",
  error: "text-[#d92d20]",
  debug: "text-muted-foreground",
};

const LEGEND: ProcessStatus[] = ["done", "running", "warn", "failed", "pending"];

/** Agent run as a process graph, with the selected node's steps on the right. */
export function AgentProcessView({ steps, status }: { steps: AutonomousAgentStep[]; status: string | null }) {
  const model = useMemo(() => buildAgentGraph(steps, status), [steps, status]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selected = model.nodes.find((node) => node.id === selectedId) ?? null;
  const logs = selected
    ? selected.logs
    : model.nodes.flatMap((node) => node.logs).sort((a, b) => a.key.localeCompare(b.key, undefined, { numeric: true }));

  if (!steps.length) {
    return (
      <div className="flex h-[320px] items-center justify-center text-[12px] text-muted-foreground">
        Start a run to see the agent process graph.
      </div>
    );
  }

  return (
    <div className="grid min-h-[520px] grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(320px,0.8fr)]">
      <div className="border-b border-border p-3 lg:border-r lg:border-b-0">
        <div className="mb-2 flex flex-wrap items-center gap-3 px-1 text-[10.5px] text-muted-foreground">
          {LEGEND.map((key) => (
            <span key={key} className="flex items-center gap-1">
              <span className="h-2 w-2 rounded-full" style={{ background: STATUS_COLOR[key] }} />
              {key === "failed" ? "Failed / confirmed" : STATUS_LABEL[key]}
            </span>
          ))}
          <span className="ml-auto">Click a node to see what it did</span>
        </div>
        <ProcessGraph
          model={model}
          selectedId={selectedId}
          onSelect={setSelectedId}
          height={Math.min(Math.max(model.height + 24, 420), 640)}
        />
      </div>

      <div className="flex min-h-0 flex-col bg-surface-muted/40">
        <div className="flex items-center justify-between border-b border-border px-4 py-2 text-[10.5px] text-muted-foreground">
          <span className="flex items-center gap-1.5 font-semibold uppercase tracking-wider">
            <Terminal className="h-3 w-3" />
            {selected ? selected.label : "All steps"}
          </span>
          {selected ? (
            <button type="button" onClick={() => setSelectedId(null)} className="font-medium text-primary hover:underline">
              Show all
            </button>
          ) : (
            <span className="num">{logs.length} step(s)</span>
          )}
        </div>
        {selected && (
          <div className="border-b border-border px-4 py-2 text-[11px]">
            <span className="font-semibold" style={{ color: STATUS_COLOR[selected.status] }}>
              {selected.id.includes("/inv-") && selected.badge ? `Verdict: ${selected.badge}` : STATUS_LABEL[selected.status]}
            </span>
            <span className="text-muted-foreground"> · {selected.caption}</span>
          </div>
        )}
        <div className="max-h-[640px] flex-1 overflow-y-auto px-3 py-2 font-mono">
          <div className="divide-y divide-border/50">
            {logs.map((log) => (
              <div key={log.key} className="py-2">
                <div className="flex items-center gap-2 text-[10px] text-muted-foreground">
                  <span className="num">{log.timestamp ? log.timestamp.slice(11, 19) : "--:--:--"}</span>
                  <span className="rounded border border-border bg-surface px-1 font-semibold uppercase">{log.tag}</span>
                  {log.detail && (
                    <span className="flex min-w-0 items-center gap-1 truncate">
                      <Wrench className="h-2.5 w-2.5 shrink-0" />
                      {log.detail}
                    </span>
                  )}
                </div>
                <p className={`mt-0.5 whitespace-pre-wrap break-words font-sans text-[12px] leading-[1.45] ${LEVEL_TEXT[log.level] ?? "text-foreground"}`}>
                  {log.message}
                </p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
