"use client";

import { useEffect, useState } from "react";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { LoaderCircle } from "lucide-react";
import { toast } from "sonner";
import { ScanRouteShell } from "@/components/scan-route-shell";
import { VulnerabilityDetailsPage } from "@/components/vulnerability-details-page";
import { Button } from "@/components/ui/button";
import { getBackendScanResults, syncReviewerDisposition } from "@/lib/aegis-api";
import { normalizeBackendScanResult } from "@/lib/report-adapter";
import type { NormalizedFinding, NormalizedReport } from "@/lib/report-types";

function routeValue(value: string | string[] | undefined): string {
  return Array.isArray(value) ? value[0] ?? "" : value ?? "";
}

export default function VulnerabilityInvestigationRoute() {
  const params = useParams<{ scanId: string; findingId: string }>();
  const router = useRouter();
  const searchParams = useSearchParams();
  const scanId = routeValue(params.scanId);
  const findingId = decodeURIComponent(routeValue(params.findingId));
  const requestedReturn = searchParams.get("return");
  const returnHref =
    requestedReturn?.startsWith("/") && !requestedReturn.startsWith("//")
      ? requestedReturn
      : `/scans/${encodeURIComponent(scanId)}/findings`;
  const [report, setReport] = useState<NormalizedReport | null>(null);
  const [finding, setFinding] = useState<NormalizedFinding | null>(null);
  const [error, setError] = useState<string | null>(null);
  const routeError = !scanId || !findingId ? "The scan or finding identifier is missing." : null;

  useEffect(() => {
    let cancelled = false;
    if (routeError) return () => { cancelled = true; };

    void Promise.resolve()
      .then(() => getBackendScanResults(scanId))
      .then((result) => {
        if (cancelled) return;
        const normalized = normalizeBackendScanResult(result);
        const selected = normalized.findings.find(
          (item) => item.key === findingId || item.id === findingId,
        ) ?? null;
        setReport(normalized);
        if (!selected) {
          setError(`Finding "${findingId}" was not found in scan ${scanId}.`);
          return;
        }
        setFinding(selected);
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(cause instanceof Error ? cause.message : "Unable to load finding evidence.");
      });

    return () => { cancelled = true; };
  }, [findingId, routeError, scanId]);

  function navigate(tab: string) {
    if (tab === "scan-results") {
      router.push(returnHref);
      return;
    }
    if (tab === "new-scan") {
      router.push(`/?view=new-scan&target=${encodeURIComponent(report?.target ?? "")}`);
      return;
    }
    router.push(tab === "dashboard" ? "/" : `/?view=${encodeURIComponent(tab)}`);
  }

  function selectFinding(next: NormalizedFinding) {
    router.push(
      `/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(next.id)}?return=${encodeURIComponent(returnHref)}`,
    );
  }

  function markFalsePositive() {
    if (!finding?.fingerprint) return;
    const id = finding.id;
    void syncReviewerDisposition(finding.fingerprint, "false-positive")
      .then(() => {
        setFinding((current) => current?.id === id ? { ...current, reviewerDisposition: "false-positive" } : current);
        toast.success("Finding marked as false positive");
      })
      .catch((cause: unknown) => {
        toast.error("Unable to update finding", {
          description: cause instanceof Error ? cause.message : "Reviewer disposition sync failed.",
        });
      });
  }

  return (
    <ScanRouteShell
      activeTab="scan-results"
      projectName={report?.shortName}
      scanId={scanId}
      variant="details"
      onNavigate={navigate}
      findings={report?.findings}
      finding={finding ? { id: finding.id, title: `${finding.family.replace(/_/g, " ").toLowerCase()} · ${finding.fileName}:${finding.line ?? "?"}` } : null}
    >
      {routeError || error ? (
        <section className="m-auto max-w-xl rounded-lg border border-rose-200 bg-white p-6 text-center dark:border-rose-900/70 dark:bg-[#151a20]">
          <h1 className="text-sm font-semibold text-[#343a45] dark:text-[#f1f4f8]">Unable to load vulnerability evidence</h1>
          <p role="alert" className="mt-2 text-xs leading-5 text-rose-700 dark:text-rose-300">{routeError || error}</p>
          <Button className="mt-4" onClick={() => router.push(returnHref)}>Return to results</Button>
        </section>
      ) : finding ? (
        <VulnerabilityDetailsPage
          finding={finding}
          projectName={report?.shortName}
          scanId={scanId}
          allFindings={report?.findings}
          onBack={() => router.push(returnHref)}
          onSelectFinding={selectFinding}
          onFalsePositive={finding.fingerprint ? markFalsePositive : undefined}
        />
      ) : (
        <div className="m-auto flex items-center gap-2 text-xs text-[#737984] dark:text-[#9aa6b5]">
          <LoaderCircle className="h-4 w-4 animate-spin" />
          Loading scan evidence...
        </div>
      )}
    </ScanRouteShell>
  );
}
