"use client";

import { useEffect, useState } from "react";
import { useSession } from "@/components/auth-gate";
import { REASON_LABELS } from "@/components/decision-dialog";
import { Button } from "@/components/ui/button";
import { getReviewHistory, type ReviewEvent } from "@/lib/aegis-api";
import type { NormalizedFinding, ReviewerDisposition } from "@/lib/report-types";

const EVENT_LABEL: Record<string, string> = {
  confirmed: "Confirmed as a vulnerability",
  needs_review: "Sent back for review",
  false_positive: "Marked as false positive",
  accepted_risk: "Accepted the risk",
  suppressed: "Accepted the risk",
  reopen: "Reopened, decision removed",
};

const POLICY_LABEL: Array<[RegExp, string]> = [
  [/^consensus:false_positive$/, "Two independent AI reviewers dismissed it with cited code"],
  [/^second_opinion:false_positive$/, "A second AI reviewer dismissed it with cited code"],
  [/^second_opinion:true_positive$/, "A second AI reviewer judged it a vulnerability"],
  [/^second_opinion:undecided$/, "A second AI reviewer could not decide"],
  [/^tiebreak:(false|true)_positive$/, "Reviewers disagreed; a third agent with code tools decided"],
  [/^(tiebreak:undecided|disagreement:kept)$/, "AI reviewers disagreed, so it stays open"],
  [/^protected_severity/, "High and Critical findings are not dismissed on one AI answer"],
  [/^ungrounded_fp/, "An AI dismissal was refused because it cited no real code"],
];

/** Reviewer decision for one finding: actions, how the machine reached its verdict, and who decided what before. */
export function ReviewPanel({
  finding,
  onDecide,
}: {
  finding: NormalizedFinding;
  onDecide?: (disposition: ReviewerDisposition | "reopen") => void;
}) {
  const { can } = useSession();
  const [history, setHistory] = useState<ReviewEvent[]>([]);
  const fingerprint = finding.fingerprint;
  useEffect(() => {
    if (!fingerprint) return;
    let cancelled = false;
    getReviewHistory(fingerprint)
      .then((events) => !cancelled && setHistory(events))
      .catch(() => {
        // Imported reports have no backend history.
      });
    return () => {
      cancelled = true;
    };
  }, [fingerprint]);

  const allowed = Boolean(onDecide && fingerprint) && can("analyst");
  const closed = finding.resolution !== "open";
  const trail = POLICY_LABEL.filter(([pattern]) => finding.reasonCodes.some((code) => pattern.test(code.replace(/^policy:/, "")))).map(([, label]) => label);
  const heading = "text-[11px] font-bold uppercase tracking-[0.12em] text-[#737984] dark:text-[#8b98a8]";
  const action = "h-8 rounded px-2.5 text-[12px]";

  return (
    <div className="mt-auto space-y-3 border-t border-border pt-3">
      {trail.length > 0 && (
        <section>
          <h2 className={heading}>How the verdict was reached</h2>
          <ul className="mt-1.5 list-disc space-y-0.5 pl-4 text-[12.5px] leading-5 text-foreground">
            {trail.map((label) => <li key={label}>{label}</li>)}
          </ul>
        </section>
      )}
      <section>
        <h2 className={heading}>Your decision</h2>
        <div className="mt-2 flex flex-wrap gap-2">
          {finding.reviewerDisposition !== "confirmed" && (
            <Button size="sm" disabled={!allowed} onClick={() => onDecide?.("confirmed")} className={`${action} bg-primary text-primary-foreground`}>
              {closed ? "Reopen as vulnerability" : "Confirm vulnerability"}
            </Button>
          )}
          {finding.resolution !== "false_positive" && (
            <Button size="sm" variant="outline" disabled={!allowed} onClick={() => onDecide?.("false-positive")} className={action}>False positive</Button>
          )}
          {finding.resolution !== "accepted_risk" && (
            <Button size="sm" variant="outline" disabled={!allowed} onClick={() => onDecide?.("accepted-risk")} className={action}>Accept risk</Button>
          )}
          {finding.review && (
            <Button size="sm" variant="ghost" disabled={!allowed} onClick={() => onDecide?.("reopen")} className={action}>Remove decision</Button>
          )}
        </div>
        {!allowed && (
          <p className="mt-2 text-[12px] text-muted-foreground">
            {can("analyst") ? "Open this finding from a saved scan to record a decision." : "Recording a decision needs the Security Analyst role."}
          </p>
        )}
      </section>
      {history.length > 0 && (
        <section>
          <h2 className={heading}>Decision history</h2>
          <ol className="mt-1.5 space-y-2">
            {history.map((event, index) => (
              <li key={`${event.at}:${index}`} className="border-l-2 border-border pl-2.5 text-[12.5px] leading-5">
                <p className="font-medium text-foreground">{EVENT_LABEL[event.disposition] ?? event.disposition}</p>
                <p className="text-muted-foreground">
                  {event.reviewer} · {event.at}
                  {event.expires_at ? ` · until ${event.expires_at}` : ""}
                </p>
                {(event.reason || event.note) && (
                  <p className="text-foreground">{[event.reason && (REASON_LABELS[event.reason] ?? event.reason), event.note].filter(Boolean).join(". ")}</p>
                )}
              </li>
            ))}
          </ol>
        </section>
      )}
    </div>
  );
}
