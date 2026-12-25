"use client";

import { GateTag } from "@/components/ds";
import { formatDateTime } from "@/lib/dashboard-ui";
import type { GateResult, ScanComparison } from "@/lib/aegis-api";

/** What a reader needs first: does this scan pass the gate, and what changed since the previous one. */
export function ScanVerdict({
  gate,
  comparison,
  onShowNew,
  onShowBlocking,
}: {
  gate?: GateResult | null;
  comparison?: ScanComparison | null;
  onShowNew: () => void;
  onShowBlocking: () => void;
}) {
  if (!gate) return null;
  const hasBaseline = Boolean(comparison?.baseline_scan_id);
  return (
    <section aria-label="Scan result" className="dashboard-card grid gap-x-6 gap-y-3 px-4 py-3 md:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)] md:items-center">
      <div className="flex min-w-0 items-start gap-3">
        <div className="pt-0.5"><GateTag gate={gate} /></div>
        <div className="min-w-0 text-[12.5px]">
          <p className="font-semibold text-foreground">Quality gate</p>
          <p className="mt-0.5 leading-5 text-muted-foreground">
            {gate.reasons.join(" ") || "The gate is turned off for this repository."}{" "}
            {gate.blocking + gate.undecided > 0 && gate.status !== "off" && (
              <button type="button" onClick={onShowBlocking} className="font-medium text-primary hover:underline">Show them</button>
            )}
          </p>
        </div>
      </div>
      <div className="min-w-0 text-[12.5px] md:border-l md:border-border md:pl-6">
        {hasBaseline && comparison ? (
          <>
            <p className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-foreground">
              <button type="button" onClick={onShowNew} className="font-semibold text-primary hover:underline">
                {comparison.new + comparison.reopened} new or reopened
              </button>
              <span>{comparison.recurring} still open</span>
              <span>{comparison.gone} {comparison.comparable ? "fixed" : "no longer reported"}</span>
              {comparison.dismissed_since > 0 && <span>{comparison.dismissed_since} dismissed since</span>}
            </p>
            <p className="mt-0.5 leading-5 text-muted-foreground">
              Compared with {formatDateTime(comparison.baseline_at)}, hotspots included.
              {!comparison.comparable && " The scanner version or settings differ, so part of the change comes from the tool, not from the code."}
            </p>
          </>
        ) : (
          <p className="text-muted-foreground">First completed scan of this repository, so every open finding counts towards the gate.</p>
        )}
      </div>
    </section>
  );
}
