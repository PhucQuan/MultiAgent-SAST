"use client";

import { memo, useMemo } from "react";
import {
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { AlertCircle, AlertTriangle, CheckCircle2, Circle, CircleDashed, LoaderCircle } from "lucide-react";
import type { ProcessGraphModel, ProcessNode, ProcessStatus } from "@/lib/process-graph";

export const STATUS_COLOR: Record<ProcessStatus, string> = {
  pending: "var(--muted-foreground)",
  running: "var(--primary)",
  done: "#079455",
  failed: "#d92d20",
  warn: "#d97706",
  skipped: "var(--muted-foreground)",
};

export const STATUS_LABEL: Record<ProcessStatus, string> = {
  pending: "Waiting",
  running: "Running",
  done: "Done",
  failed: "Failed",
  warn: "Warning",
  skipped: "Skipped",
};

function StatusIcon({ status }: { status: ProcessStatus }) {
  const style = { color: STATUS_COLOR[status] };
  const cls = "h-3.5 w-3.5 shrink-0";
  switch (status) {
    case "done":
      return <CheckCircle2 className={cls} style={style} />;
    case "running":
      return <LoaderCircle className={`${cls} animate-spin`} style={style} />;
    case "failed":
      return <AlertCircle className={cls} style={style} />;
    case "warn":
      return <AlertTriangle className={cls} style={style} />;
    case "skipped":
      return <CircleDashed className={cls} style={{ color: "var(--muted-foreground)", opacity: 0.6 }} />;
    default:
      return <Circle className={cls} style={{ color: "var(--muted-foreground)", opacity: 0.45 }} />;
  }
}

type StepNodeData = { node: ProcessNode; selected: boolean };

const StepNode = memo(function StepNode({ data }: NodeProps<Node<StepNodeData>>) {
  const { node, selected } = data;
  const color = STATUS_COLOR[node.status];
  const muted = node.status === "pending" || node.status === "skipped";
  return (
    <div
      className={`process-node rounded-md border bg-surface px-2.5 py-1.5 text-left shadow-sm transition-shadow ${
        node.status === "running" ? "process-node-running" : ""
      } ${selected ? "ring-2 ring-primary/60" : ""}`}
      style={{
        width: node.width,
        borderColor: muted ? "var(--border)" : color,
        borderStyle: node.status === "skipped" ? "dashed" : "solid",
        borderLeftWidth: 4,
        background: muted
          ? "var(--surface)"
          : `color-mix(in srgb, ${color} 7%, var(--surface))`,
        opacity: muted ? 0.75 : 1,
      }}
      title={`${node.label} — ${node.id.includes("/inv-") && node.badge ? node.badge : STATUS_LABEL[node.status]}`}
    >
      <Handle type="target" position={Position.Top} id="top" className="!opacity-0" />
      <Handle type="target" position={Position.Left} id="left" className="!opacity-0" />
      <div className="flex items-center gap-1.5">
        <StatusIcon status={node.status} />
        <span className="min-w-0 flex-1 truncate text-[12px] font-semibold text-foreground">{node.label}</span>
        {node.badge && (
          <span
            className="shrink-0 rounded px-1 font-mono text-[9.5px] font-semibold"
            style={{
              color: muted ? "var(--muted-foreground)" : color,
              background: muted ? "var(--surface-2)" : `color-mix(in srgb, ${color} 12%, transparent)`,
            }}
          >
            {node.badge}
          </span>
        )}
      </div>
      <p className="mt-0.5 truncate pl-5 text-[10.5px] text-muted-foreground">{node.caption}</p>
      <Handle type="source" position={Position.Bottom} id="bottom" className="!opacity-0" />
      <Handle type="source" position={Position.Right} id="right" className="!opacity-0" />
    </div>
  );
});

const nodeTypes = { step: StepNode };

interface ProcessGraphProps {
  model: ProcessGraphModel;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  /** Fixed canvas height in pixels; defaults to the model height. */
  height?: number;
  className?: string;
}

/**
 * Read-only process graph: each node is a pipeline step or agent action,
 * coloured by state. Clicking a node selects it (click again to clear) so the
 * caller can filter its log to that node.
 */
export function ProcessGraph({ model, selectedId, onSelect, height, className }: ProcessGraphProps) {
  const nodes = useMemo<Node<StepNodeData>[]>(
    () =>
      model.nodes.map((node) => ({
        id: node.id,
        type: "step",
        position: { x: node.x, y: node.y },
        data: { node, selected: node.id === selectedId },
        draggable: false,
        connectable: false,
        selectable: false,
      })),
    [model.nodes, selectedId],
  );

  const edges = useMemo<Edge[]>(() => {
    const status = new Map(model.nodes.map((node) => [node.id, node.status]));
    return model.edges.map((edge) => {
      const target = status.get(edge.target) ?? "pending";
      const reached = target !== "pending" && target !== "skipped";
      const color = reached ? STATUS_COLOR[target === "running" ? "running" : target] : "var(--border)";
      return {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        sourceHandle: edge.branch ? "right" : "bottom",
        targetHandle: edge.branch ? "left" : "top",
        type: "smoothstep",
        animated: target === "running",
        style: {
          stroke: color,
          strokeWidth: reached ? 1.8 : 1.3,
          strokeDasharray: edge.dashed ? "5 4" : undefined,
        },
        markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
      };
    });
  }, [model.edges, model.nodes]);

  const canvasHeight = height ?? model.height + 24;

  return (
    <div className={`process-graph w-full ${className ?? ""}`} style={{ height: canvasHeight }}>
      <ReactFlow
        // Re-fit when nodes are added (live runs) or a layout changes size.
        key={`${model.nodes.length}:${model.height}`}
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.08, maxZoom: 1 }}
        minZoom={0.4}
        maxZoom={1.2}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        zoomOnScroll={false}
        zoomOnDoubleClick={false}
        panOnScroll={false}
        preventScrolling={false}
        proOptions={{ hideAttribution: true }}
        onNodeClick={(_, node) => onSelect(node.id === selectedId ? null : node.id)}
        onPaneClick={() => onSelect(null)}
      />
    </div>
  );
}
