"use client";

import type { ReactNode } from "react";
import type { GateResult } from "@/lib/aegis-api";

/** Standard flat enterprise page header (title + subtitle + right actions). */
export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
      <div className="min-w-0">
        <h1 className="text-[22px] font-semibold tracking-[-0.02em] text-foreground">
          {title}
        </h1>
        {subtitle && (
          <p className="mt-1 truncate text-[13px] text-muted-foreground">{subtitle}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

/** Standard bordered enterprise panel with optional title bar. */
export function Panel({
  title,
  meta,
  action,
  children,
  className = "",
  noPadding = false,
}: {
  title?: string;
  meta?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  noPadding?: boolean;
}) {
  return (
    <section className={`dashboard-card overflow-hidden ${className}`}>
      {(title || action) && (
        <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
          <div className="flex min-w-0 items-center gap-2">
            {title && (
              <h2 className="truncate text-[13.5px] font-semibold text-foreground">
                {title}
              </h2>
            )}
            {meta && (
              <span className="font-mono text-[11.5px] text-muted-foreground">{meta}</span>
            )}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </div>
      )}
      <div className={noPadding ? "" : "p-4"}>{children}</div>
    </section>
  );
}

/** ZeroPath-style stat tile: title on top, large tabular metric left, concise context right. */
export function StatTile({
  label,
  value,
  detail,
}: {
  label: string;
  value: string | number;
  detail: string;
}) {
  return (
    <section className="dashboard-card p-4">
      <div className="text-[12.5px] font-medium text-muted-foreground">{label}</div>
      <div className="mt-2.5 flex items-center gap-4">
        <span className="shrink-0 font-mono text-[32px] font-semibold leading-none tracking-tight text-foreground num">
          {value}
        </span>
        <p className="text-[12px] leading-4.5 text-muted-foreground">{detail}</p>
      </div>
    </section>
  );
}

const SEV_STYLE: Record<string, string> = {
  critical: "border-[#e11d48]/35 bg-[#e11d48]/10 text-[#e11d48]",
  high: "border-[#ea580c]/35 bg-[#ea580c]/10 text-[#ea580c]",
  medium: "border-[#d97706]/35 bg-[#d97706]/10 text-[#d97706]",
  low: "border-[#2563eb]/35 bg-[#2563eb]/10 text-[#2563eb]",
  info: "border-border bg-surface-muted text-muted-foreground",
};

/** Crisp rectangular severity tag (never rounded-full pastel). */
export function SeverityTag({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  const label =
    key === "critical"
      ? "CRIT"
      : key === "high"
        ? "HIGH"
        : key === "medium"
          ? "MED"
          : key === "low"
            ? "LOW"
            : "INFO";
  return (
    <span
      className={`inline-flex items-center justify-center rounded border px-1.5 py-0.5 font-mono text-[10.5px] font-semibold tracking-wide ${
        SEV_STYLE[key] ?? SEV_STYLE.info
      }`}
    >
      {label}
    </span>
  );
}

/** Crisp rectangular triage status tag. */
export function StatusTag({ status }: { status: string }) {
  const s = status.toLowerCase();
  const cls =
    s === "confirmed" || s === "likely"
      ? "border-[#e11d48]/30 bg-[#e11d48]/10 text-[#e11d48]"
      : s === "suppressed" || s === "false-positive"
        ? "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
        : s === "untriaged"
          ? "border-slate-300 bg-slate-100 text-slate-600 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-300"
          : "border-[#d97706]/30 bg-[#d97706]/10 text-[#d97706]";
  const text: Record<string, string> = {
    "needs-review": "Needs Review",
    untriaged: "Not triaged",
    confirmed: "Confirmed",
    likely: "Likely",
    suppressed: "Dismissed",
    "false-positive": "Dismissed",
  };
  return (
    <span className={`inline-flex whitespace-nowrap rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${cls}`}>
      {text[s] ?? status}
    </span>
  );
}

export function EmptyState({ title, description }: { title: string; description?: string }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
      <p className="text-[13.5px] font-semibold text-foreground">{title}</p>
      {description && (
        <p className="mt-1 max-w-md text-[12.5px] text-muted-foreground">{description}</p>
      )}
    </div>
  );
}

const GATE_STYLE: Record<GateResult["status"], { text: string; cls: string }> = {
  passed: { text: "Passed", cls: "border-[#079455]/35 bg-[#079455]/10 text-[#067647] dark:text-[#47cd89]" },
  failed: { text: "Failed", cls: "border-[#d92d20]/35 bg-[#d92d20]/10 text-[#b42318] dark:text-[#f97066]" },
  review: { text: "Needs decision", cls: "border-[#d97706]/35 bg-[#d97706]/10 text-[#b54708] dark:text-[#fdb022]" },
  incomplete: { text: "Incomplete", cls: "border-[#d97706]/35 bg-[#d97706]/10 text-[#b54708] dark:text-[#fdb022]" },
  off: { text: "Off", cls: "border-border bg-surface-muted text-muted-foreground" },
};

/** Quality gate result. "Needs decision" and "Incomplete" are deliberately not shown as a pass. */
export function GateTag({ gate }: { gate: Pick<GateResult, "status" | "reasons"> | null | undefined }) {
  if (!gate) return <span className="text-muted-foreground">—</span>;
  const style = GATE_STYLE[gate.status];
  return (
    <span title={gate.reasons.join(" ")} className={`inline-flex whitespace-nowrap rounded border px-2 py-0.5 text-[11.5px] font-semibold ${style.cls}`}>
      {style.text}
    </span>
  );
}
