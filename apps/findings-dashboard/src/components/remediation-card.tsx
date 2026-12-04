"use client";

import { useState } from "react";
import {
  CheckCircle2,
  Copy,
  GitBranch,
  GitPullRequest,
  LoaderCircle,
  ShieldCheck,
  Wrench,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  applyPatchToGit,
  generateFindingFix,
  type RemediationPatchRecord,
} from "@/lib/aegis-api";

interface RemediationCardProps {
  scanId: string | null;
  findingId: string;
}

export function RemediationCard({ scanId, findingId }: RemediationCardProps) {
  const [patch, setPatch] = useState<RemediationPatchRecord | null>(null);
  const [generating, setGenerating] = useState(false);
  const [applying, setApplying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!scanId) return null;

  const handleGenerate = async () => {
    setGenerating(true);
    setError(null);
    try {
      const next = await generateFindingFix(scanId, findingId);
      setPatch(next);
      toast.success(
        next.verification_status === "passed"
          ? "Verified patch generated"
          : "Draft patch generated (review verification checks)",
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unable to generate patch.";
      setError(message);
      toast.error("Patch generation failed", { description: message });
    } finally {
      setGenerating(false);
    }
  };

  const handleApply = async (pushAndPr: boolean) => {
    if (!patch) return;
    setApplying(true);
    setError(null);
    try {
      const updated = await applyPatchToGit(patch.id, {
        push: pushAndPr,
        open_pr: pushAndPr,
      });
      setPatch(updated);
      toast.success(
        updated.pr_url
          ? "Pull Request opened"
          : `Committed to ${updated.git_branch}`,
        {
          description: updated.pr_url || `Commit ${updated.commit_sha?.slice(0, 8)}`,
        },
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unable to commit patch.";
      setError(message);
      toast.error("Git commit failed", { description: message });
    } finally {
      setApplying(false);
    }
  };

  const handleCopy = async () => {
    if (!patch?.unified_diff) return;
    await navigator.clipboard.writeText(patch.unified_diff);
    toast.success("Unified diff copied");
  };

  const diffLines = patch?.unified_diff ? patch.unified_diff.split("\n") : [];

  return (
    <section className="dashboard-card overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface-muted px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Wrench strokeWidth={1.6} className="h-3.5 w-3.5 text-muted-foreground" />
          <h2 className="text-xs font-semibold text-foreground">
            Automated Remediation & Patch Verification
          </h2>
        </div>
        <Button
          size="sm"
          disabled={generating}
          onClick={() => void handleGenerate()}
          className="h-7.5 gap-1.5 rounded bg-primary px-3 text-xs font-medium text-primary-foreground hover:opacity-95"
        >
          {generating && <LoaderCircle className="h-3.5 w-3.5 animate-spin" />}
          {generating ? "Generating..." : patch ? "Regenerate Patch" : "Generate Patch"}
        </Button>
      </div>

      {error && (
        <div
          role="alert"
          className="m-4 rounded border border-[#d92d20]/30 bg-[#d92d20]/8 px-3 py-2 text-xs text-[#d92d20]"
        >
          {error}
        </div>
      )}

      {patch && (
        <div className="space-y-3 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span
                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono font-semibold uppercase ${
                  patch.verification_status === "passed"
                    ? "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
                    : "border-[#d92d20]/30 bg-[#d92d20]/10 text-[#d92d20]"
                }`}
              >
                {patch.verification_status === "passed" ? (
                  <ShieldCheck className="h-3.5 w-3.5" />
                ) : (
                  <XCircle className="h-3.5 w-3.5" />
                )}
                Gate: {patch.verification_status}
              </span>
              <span className="inline-flex items-center gap-1 rounded border border-border bg-surface-muted px-2 py-0.5 text-muted-foreground">
                <CheckCircle2 className="h-3 w-3 text-[#079455]" />
                Syntax: {patch.verification_log.syntax_ok ? "OK" : "Fail"}
              </span>
              <span className="inline-flex items-center gap-1 rounded border border-border bg-surface-muted px-2 py-0.5 text-muted-foreground">
                <CheckCircle2 className="h-3 w-3 text-[#079455]" />
                Pattern Removed: {patch.verification_log.security_check_ok ? "OK" : "Check"}
              </span>
              <span className="rounded border border-border bg-surface-muted px-2 py-0.5 font-mono text-[10px] uppercase text-muted-foreground">
                {patch.generator}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <Button size="sm" variant="outline" onClick={() => void handleCopy()} className="h-7 gap-1 rounded text-[11px]">
                <Copy className="h-3 w-3" /> Copy Diff
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={applying || patch.verification_status !== "passed"}
                onClick={() => void handleApply(false)}
                className="h-7 gap-1 rounded text-[11px]"
              >
                <GitBranch className="h-3 w-3" />
                {applying ? "Committing..." : "Commit Branch"}
              </Button>
              <Button
                size="sm"
                disabled={applying || patch.verification_status !== "passed"}
                onClick={() => void handleApply(true)}
                className="h-7 gap-1 rounded bg-[#079455] text-[11px] text-white hover:opacity-95"
              >
                <GitPullRequest className="h-3 w-3" />
                Push & Open PR
              </Button>
            </div>
          </div>

          <p className="text-xs leading-relaxed text-foreground">{patch.explanation}</p>

          {patch.git_branch && (
            <div className="flex flex-wrap items-center gap-3 rounded border border-[#079455]/30 bg-[#079455]/10 px-3 py-2 font-mono text-xs text-[#079455]">
              <span>Branch: {patch.git_branch}</span>
              {patch.commit_sha && <span>Commit: {patch.commit_sha.slice(0, 8)}</span>}
              {patch.pr_url && (
                <a href={patch.pr_url} target="_blank" rel="noreferrer" className="underline">
                  View PR
                </a>
              )}
            </div>
          )}

          <div className="overflow-x-auto rounded border border-border bg-[#0d1117] p-3 font-mono text-[11.5px] leading-5">
            {diffLines.map((line, i) => {
              const cls =
                line.startsWith("+++") || line.startsWith("---")
                  ? "text-[#8b949e] font-semibold"
                  : line.startsWith("@@")
                    ? "bg-[#1f6feb]/20 text-[#79c0ff] px-1"
                    : line.startsWith("+")
                      ? "bg-[#2ea043]/20 text-[#7ee787]"
                      : line.startsWith("-")
                        ? "bg-[#f85149]/20 text-[#ffa198]"
                        : "text-[#c9d1d9]";
              return (
                <div key={i} className={`whitespace-pre px-1.5 ${cls}`}>
                  {line || " "}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );
}
