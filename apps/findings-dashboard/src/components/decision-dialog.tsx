"use client";

import { useState, type FormEvent } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { LoaderCircle } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { saveReviewDecision, type ReviewDecision } from "@/lib/aegis-api";
import type { NormalizedFinding, ReviewerDisposition } from "@/lib/report-types";

type Kind = ReviewerDisposition | "reopen";

export const REASON_LABELS: Record<string, string> = {
  sanitized: "Input is validated or sanitized",
  not_reachable: "Code is not reachable by an attacker",
  trusted_input: "Input comes from a trusted operator",
  test_code: "Test, sample or build code",
  wrong_rule: "The rule does not fit this code",
  other: "Other (explain in the note)",
};

const DONE: Record<Kind, string> = {
  confirmed: "confirmed as a vulnerability",
  "needs-review": "sent back for review",
  "false-positive": "marked as false positive",
  "accepted-risk": "accepted as a risk",
  suppressed: "accepted as a risk",
  reopen: "reopened",
};

function inDays(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

/**
 * One path for every reviewer decision in the app. Closing a finding asks for the reason first; confirming or reopening
 * is saved at once. After saving, the caller reloads the scan so counts, gate and exports come from the backend.
 */
export function useReviewDecision(onSaved: () => void | Promise<void>) {
  const [request, setRequest] = useState<{ findings: NormalizedFinding[]; kind: Kind } | null>(null);

  const save = async (findings: NormalizedFinding[], decision: ReviewDecision): Promise<boolean> => {
    const keys = [...new Set(findings.map((item) => item.fingerprint).filter((fp): fp is string => Boolean(fp)))];
    if (!keys.length) {
      toast.error("This report has no finding identity, so a decision cannot be saved.", {
        description: "Open the scan from the project history instead of an imported file.",
      });
      return false;
    }
    try {
      for (let start = 0; start < keys.length; start += 500) {
        await saveReviewDecision(keys.slice(start, start + 500), decision);
      }
      await onSaved();
      toast.success(`${keys.length} finding${keys.length === 1 ? "" : "s"} ${DONE[decision.disposition]}`);
      return true;
    } catch (error) {
      toast.error("Decision was not saved", { description: error instanceof Error ? error.message : "Request failed." });
      return false;
    }
  };

  const decide = (findings: NormalizedFinding[], kind: Kind) => {
    if (!findings.length) return;
    if (kind === "false-positive" || kind === "accepted-risk" || kind === "suppressed") {
      setRequest({ findings, kind: kind === "suppressed" ? "accepted-risk" : kind });
    } else {
      void save(findings, { disposition: kind });
    }
  };

  const dialog = request && (
    <DecisionDialog
      count={request.findings.length}
      kind={request.kind as "false-positive" | "accepted-risk"}
      onClose={() => setRequest(null)}
      onSubmit={(decision) => save(request.findings, decision)}
    />
  );
  return { decide, dialog };
}

function DecisionDialog({
  count,
  kind,
  onClose,
  onSubmit,
}: {
  count: number;
  kind: "false-positive" | "accepted-risk";
  onClose: () => void;
  onSubmit: (decision: ReviewDecision) => Promise<boolean>;
}) {
  const risk = kind === "accepted-risk";
  const [reason, setReason] = useState("");
  const [note, setNote] = useState("");
  const [expiresAt, setExpiresAt] = useState(() => inDays(90));
  const [limits] = useState(() => ({ min: inDays(1), max: inDays(365) }));
  const [busy, setBusy] = useState(false);
  const ready = risk ? Boolean(note.trim() && expiresAt) : Boolean(reason && (reason !== "other" || note.trim()));

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    const saved = await onSubmit({ disposition: kind, note, ...(risk ? { expiresAt } : { reason }) });
    setBusy(false);
    if (saved) onClose();
  };
  const field = "mt-1.5 w-full rounded border border-input bg-surface px-2.5 text-[13px] font-normal text-foreground outline-none focus:border-primary";

  return (
    <Dialog.Root open onOpenChange={(open) => !open && !busy && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/45" />
        <Dialog.Content className="fixed left-1/2 top-1/2 z-50 w-[calc(100vw-32px)] max-w-[460px] -translate-x-1/2 -translate-y-1/2 rounded-lg border border-border bg-surface p-5 shadow-xl">
          <Dialog.Title className="text-[16px] font-semibold text-foreground">
            {risk ? "Accept the risk" : "Mark as false positive"}
            {count > 1 ? ` · ${count} findings` : ""}
          </Dialog.Title>
          <Dialog.Description className="mt-1 text-[12.5px] leading-5 text-muted-foreground">
            {risk
              ? "The weakness is real but will not be fixed now. It reopens by itself on the expiry date."
              : "The weakness is not real. It stays dismissed in later scans while the code on that line is unchanged."}
          </Dialog.Description>
          <form onSubmit={(event) => void submit(event)} className="mt-4 space-y-3.5">
            {!risk && (
              <label className="block text-[12.5px] font-medium text-foreground">
                Reason
                <select value={reason} onChange={(event) => setReason(event.target.value)} className={`${field} h-9`}>
                  <option value="" disabled>Select a reason</option>
                  {Object.entries(REASON_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                </select>
              </label>
            )}
            <label className="block text-[12.5px] font-medium text-foreground">
              Note {risk || reason === "other" ? "" : <span className="font-normal text-muted-foreground">(optional)</span>}
              <textarea
                value={note}
                onChange={(event) => setNote(event.target.value)}
                rows={3}
                maxLength={4000}
                placeholder={risk ? "Why is this acceptable, and who agreed?" : "What did you check?"}
                className={`${field} py-2`}
              />
            </label>
            {risk && (
              <label className="block text-[12.5px] font-medium text-foreground">
                Accepted until
                <input type="date" value={expiresAt} min={limits.min} max={limits.max} onChange={(event) => setExpiresAt(event.target.value)} className={`${field} h-9`} />
              </label>
            )}
            <div className="flex justify-end gap-2 pt-1">
              <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={busy} className="h-9 rounded">Cancel</Button>
              <Button type="submit" size="sm" disabled={!ready || busy} className="h-9 gap-1.5 rounded bg-primary text-primary-foreground">
                {busy && <LoaderCircle className="h-3.5 w-3.5 animate-spin" />}
                {risk ? "Accept risk" : "Mark as false positive"}
              </Button>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
