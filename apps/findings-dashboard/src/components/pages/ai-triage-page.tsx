"use client";

import { useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Filter,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  UserCheck,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { formatLabel, shortenPath } from "@/lib/dashboard-ui";
import type {
  NormalizedFinding,
  ReviewerDisposition,
  ReviewerFeedbackStore,
} from "@/lib/report-types";

interface AiTriagePageProps {
  findings: NormalizedFinding[];
  onOpenFindingDeepDive?: (finding: NormalizedFinding) => void;
  onSetDisposition?: (key: string, disposition: ReviewerDisposition) => void;
  reviewStore: ReviewerFeedbackStore;
}

export function AiTriagePage({
  findings,
  onOpenFindingDeepDive,
  onSetDisposition,
  reviewStore,
}: AiTriagePageProps) {
  const [filterStatus, setFilterStatus] = useState<string>("all");

  const getReviewerDisposition = (finding: NormalizedFinding) =>
    finding.reviewerDisposition ?? reviewStore[finding.key]?.disposition ?? null;
  const getDisplayStatus = (finding: NormalizedFinding) =>
    finding.fingerprint ? finding.status : getReviewerDisposition(finding) ?? finding.status;

  const filtered = findings.filter((f) => {
    if (filterStatus !== "all" && getDisplayStatus(f) !== filterStatus) return false;
    return true;
  });

  const confirmedCount = findings.filter((f) => ["confirmed", "likely"].includes(getDisplayStatus(f))).length;
  const suppressedCount = findings.filter((f) => ["suppressed", "false-positive"].includes(getDisplayStatus(f))).length;
  const needsReviewCount = findings.filter((f) => ["needs-review", "unknown"].includes(getDisplayStatus(f))).length;

  return (
    <div className="flex flex-1 flex-col overflow-y-auto bg-slate-50/50 p-6 dark:bg-[#0b0f19]">
      <div className="mx-auto w-full max-w-[1380px] space-y-6">
        {/* Header */}
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              AI Triage
            </h1>
            <p className="mt-0.5 text-[12.5px] text-slate-500">
              Multi-agent verification dispositions and false-positive suppression.
            </p>
          </div>
        </div>

        {/* 3 Overview Stat Cards */}
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <div className="rounded-lg border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <span className="text-[12px] font-medium text-slate-600 dark:text-slate-400">
                Confirmed actionable
              </span>
              <ShieldAlert className="h-4.5 w-4.5 text-rose-600" />
            </div>
            <div className="mt-2 text-2xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {confirmedCount}
            </div>
            <p className="mt-1 text-[11.5px] text-slate-500">
              Verified attack path
            </p>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <span className="text-[12px] font-medium text-slate-600 dark:text-slate-400">
                Suppressed
              </span>
              <CheckCircle2 className="h-4.5 w-4.5 text-emerald-600" />
            </div>
            <div className="mt-2 text-2xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {suppressedCount}
            </div>
            <p className="mt-1 text-[11.5px] text-slate-500">
              Filtered by guard or sanitizer
            </p>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <span className="text-[12px] font-medium text-slate-600 dark:text-slate-400">
                Needs review
              </span>
              <UserCheck className="h-4.5 w-4.5 text-amber-600" />
            </div>
            <div className="mt-2 text-2xl font-bold font-mono text-slate-900 dark:text-slate-100">
              {needsReviewCount}
            </div>
            <p className="mt-1 text-[11.5px] text-slate-500">
              Pending analyst decision
            </p>
          </div>
        </div>

        {/* Triage Queue Table */}
        <div className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900 space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-2">
              <h3 className="font-semibold text-[14px] text-slate-900 dark:text-slate-100">
                Review queue
              </h3>
              <span className="rounded-full bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                {filtered.length}
              </span>
            </div>

            {/* Filter pills */}
            <div className="flex items-center gap-1.5">
              {["all", "confirmed", "likely", "suppressed", "needs-review", "untriaged"].map((status) => (
                <button
                  key={status}
                  type="button"
                  onClick={() => setFilterStatus(status)}
                  className={`rounded-md px-2.5 py-1 text-[11.5px] font-medium transition-colors capitalize ${
                    filterStatus === status
                      ? "bg-blue-600 text-white shadow-xs"
                      : "bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300"
                  }`}
                >
                  {status === "needs-review" ? "Needs Review" : status === "untriaged" ? "Not triaged" : status}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12.5px]">
              <thead>
                <tr className="border-b border-border bg-slate-50/60 font-semibold text-slate-500 dark:bg-slate-800/40 dark:text-slate-400">
                  <th className="py-2.5 pl-3 pr-2">CWE / Rule</th>
                  <th className="px-2 py-2.5">Severity</th>
                  <th className="px-2 py-2.5">Location</th>
                  <th className="px-2 py-2.5">Confidence</th>
                  <th className="px-2 py-2.5">Status</th>
                  <th className="px-2 py-2.5">Disposition</th>
                  <th className="py-2.5 pl-2 pr-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {filtered.map((finding) => (
                  <tr
                    key={finding.key}
                    className="hover:bg-slate-50/80 transition-colors dark:hover:bg-slate-800/40 cursor-pointer"
                    onClick={() => onOpenFindingDeepDive?.(finding)}
                  >
                    <td className="py-2.5 pl-3 pr-2 font-medium text-slate-900 dark:text-slate-100">
                      <div>{finding.cweId || "CWE"}</div>
                      <div className="text-[11px] text-slate-400">{formatLabel(finding.family)}</div>
                    </td>
                    <td className="px-2 py-2.5">
                      <span className="rounded bg-rose-600 px-1.5 py-0.5 text-[10px] font-bold text-white uppercase">
                        {finding.severity}
                      </span>
                    </td>
                    <td className="px-2 py-2.5 font-mono text-[11.5px] text-blue-600 dark:text-blue-400">
                      {shortenPath(finding.filePath, 2)}:{finding.line ?? "-"}
                    </td>
                    <td className="px-2 py-2.5 font-mono text-[12px] font-semibold text-slate-700 dark:text-slate-300">
                      {finding.confidence == null ? "n/a" : `${(finding.confidence * 100).toFixed(0)}%`}
                    </td>
                    <td className="px-2 py-2.5">
                      {finding.status === "suppressed" ? (
                        <span className="rounded-md bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-300">
                          Suppressed
                        </span>
                      ) : (
                        <span className="rounded-md bg-rose-50 px-2 py-0.5 text-[11px] font-semibold text-rose-700 dark:bg-rose-950/50 dark:text-rose-300">
                          {finding.status}
                        </span>
                      )}
                    </td>
                    <td className="px-2 py-2.5">
                      <span className="rounded-md border border-border bg-surface-muted px-2 py-0.5 text-[11px] font-semibold text-foreground">
                        {getReviewerDisposition(finding) ?? "Unreviewed"}
                      </span>
                    </td>
                    <td
                      className="py-2.5 pl-2 pr-3 text-right"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="flex items-center justify-end gap-1.5">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            onSetDisposition?.(finding.key, "confirmed");
                            toast.success("Marked as Confirmed Exploit");
                          }}
                          className="h-7 text-[11px] text-rose-600 hover:bg-rose-50 dark:text-rose-400 dark:hover:bg-rose-950/40"
                        >
                          Confirm
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            onSetDisposition?.(finding.key, "false-positive");
                            toast.success("Suppressed as False Positive");
                          }}
                          className="h-7 text-[11px] text-emerald-600 hover:bg-emerald-50 dark:text-emerald-400 dark:hover:bg-emerald-950/40"
                        >
                          Mute FP
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
