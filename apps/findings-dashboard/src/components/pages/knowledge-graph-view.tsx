"use client";

import { useMemo, useState } from "react";
import type { KgEdge, KgNode } from "@/lib/aegis-api";

interface Props {
  nodes: KgNode[];
  edges: KgEdge[];
  truncated?: boolean;
}

const COLS = [
  { key: "entry", title: "Entry points" },
  { key: "function", title: "Functions" },
  { key: "sink", title: "Dangerous calls" },
  { key: "finding", title: "Findings" },
] as const;

const ROW_H = 26;
const COL_W = 200;
const PAD_TOP = 34;
const MAX_PER_COL = 14;

function column(n: KgNode): number {
  if (n.kind === "finding") return 3;
  if (n.kind === "sink") return 2;
  if (n.kind === "function" && n.entry) return 0;
  return 1;
}

function tone(n: KgNode): string {
  if (n.kind === "finding") {
    if (n.status === "suppressed") return "#079455";
    if (n.severity === "critical" || n.severity === "high") return "#d92d20";
    return "#d97706";
  }
  if (n.kind === "sink") return "#d97706";
  if (n.entry) return "#2e90fa";
  return "#667085";
}

function short(label: string, max = 26): string {
  const tail = label.includes("::") ? label.split("::").slice(-1)[0] : label;
  return tail.length > max ? `${tail.slice(0, max - 1)}…` : tail;
}

/** Hiển thị đồ thị tri thức theo bốn cột: điểm vào, hàm trung gian, điểm nguy hiểm, cảnh báo. Chỉ vẽ phần đáng xem do backend chọn. */
export function KnowledgeGraphView({ nodes, edges, truncated }: Props) {
  const [hover, setHover] = useState<string | null>(null);
  const layout = useMemo(() => {
    const cols: KgNode[][] = [[], [], [], []];
    for (const n of nodes) {
      if (n.kind === "file") continue;
      cols[column(n)].push(n);
    }
    const pos = new Map<string, { x: number; y: number }>();
    const shown = new Set<string>();
    cols.forEach((list, ci) =>
      list.slice(0, MAX_PER_COL).forEach((n, ri) => {
        pos.set(n.id, { x: 20 + ci * COL_W, y: PAD_TOP + ri * ROW_H });
        shown.add(n.id);
      }),
    );
    const hidden = cols.reduce((sum, l) => sum + Math.max(0, l.length - MAX_PER_COL), 0);
    const rows = Math.max(1, ...cols.map((l) => Math.min(l.length, MAX_PER_COL)));
    const drawn = edges.filter((e) => e.kind !== "contains" && shown.has(e.src) && shown.has(e.dst));
    return { cols, pos, drawn, hidden, height: PAD_TOP + rows * ROW_H + 12, shown };
  }, [nodes, edges]);

  const linked = useMemo(() => {
    const set = new Set<string>();
    if (hover) {
      set.add(hover);
      for (const e of layout.drawn) {
        if (e.src === hover) set.add(e.dst);
        if (e.dst === hover) set.add(e.src);
      }
    }
    return set;
  }, [hover, layout.drawn]);

  if (layout.shown.size === 0) {
    return <p className="text-xs text-muted-foreground">No call graph yet. It is built from Python sources after the planner picks the graph step.</p>;
  }

  const width = 20 + COL_W * 3 + 170;
  return (
    <div className="overflow-x-auto rounded border border-border bg-surface">
      <svg
        role="img"
        aria-label="Knowledge graph: entry points, functions, dangerous calls and findings"
        width="100%"
        viewBox={`0 0 ${width} ${layout.height}`}
        style={{ minWidth: 640 }}
      >
        {COLS.map((c, i) => (
          <text key={c.key} x={20 + i * COL_W} y={16} fontSize={10.5} fontWeight={600} fill="currentColor" className="text-muted-foreground" style={{ textTransform: "uppercase", letterSpacing: 0.6 }}>
            {c.title}
          </text>
        ))}
        {layout.drawn.map((e, i) => {
          const a = layout.pos.get(e.src)!;
          const b = layout.pos.get(e.dst)!;
          const x1 = a.x + 160;
          const y1 = a.y;
          const x2 = b.x - 4;
          const y2 = b.y;
          const mid = (x1 + x2) / 2;
          const active = hover ? linked.has(e.src) && linked.has(e.dst) : true;
          const danger = e.kind === "reaches" && e.tainted;
          return (
            <path
              key={`${e.src}-${e.dst}-${e.kind}-${i}`}
              d={`M${x1} ${y1} C${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`}
              fill="none"
              stroke={danger ? "#d92d20" : e.kind === "flags" ? "#d97706" : "#98a2b3"}
              strokeWidth={danger ? 1.4 : 0.9}
              strokeDasharray={e.kind === "reaches" ? "4 3" : undefined}
              opacity={active ? 0.75 : 0.12}
            />
          );
        })}
        {layout.cols.flatMap((list) =>
          list.slice(0, MAX_PER_COL).map((n) => {
            const p = layout.pos.get(n.id)!;
            const dim = hover ? !linked.has(n.id) : false;
            return (
              <g
                key={n.id}
                transform={`translate(${p.x}, ${p.y})`}
                opacity={dim ? 0.3 : 1}
                onMouseEnter={() => setHover(n.id)}
                onMouseLeave={() => setHover(null)}
                style={{ cursor: "default" }}
              >
                <title>{n.label}</title>
                <circle cx={4} cy={0} r={4.5} fill={tone(n)} />
                <text x={14} y={3.5} fontSize={11} fill="currentColor" className="text-foreground">
                  {short(n.label)}
                </text>
              </g>
            );
          }),
        )}
      </svg>
      <p className="border-t border-border px-3 py-1.5 text-[10.5px] text-muted-foreground">
        Dashed red = taint route from an entry point to a dangerous call. Hover a node to isolate its links.
        {layout.hidden > 0 && ` ${layout.hidden} more node(s) not drawn.`}
        {truncated && " Graph truncated for display."}
      </p>
    </div>
  );
}
