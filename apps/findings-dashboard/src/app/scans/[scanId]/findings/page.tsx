"use client";

import { useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import { LoaderCircle } from "lucide-react";
import { ScanRouteShell } from "@/components/scan-route-shell";
import { ScanResultsPage } from "@/components/pages/scan-results-page";
import { useReviewDecision } from "@/components/decision-dialog";
import { Button } from "@/components/ui/button";
import {
  getBackendScanResults,
  getExportSarifUrl,
  listBackendProjects,
  type BackendProject,
} from "@/lib/aegis-api";
import { normalizeBackendScanResult, summarizeReport } from "@/lib/report-adapter";
import type { NormalizedFinding, NormalizedReport, ReportSummaryCard } from "@/lib/report-types";

export default function ScanFindingsPage() {
  const params = useParams<{ scanId: string }>();
  const router = useRouter();
  const scanId = Array.isArray(params.scanId) ? params.scanId[0] : params.scanId;
  const [scanState, setScanState] = useState<{
    scanId: string;
    report?: NormalizedReport;
    summary?: ReportSummaryCard;
    error?: string;
  } | null>(null);
  const [projects, setProjects] = useState<BackendProject[]>([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const currentState = scanState?.scanId === scanId ? scanState : null;
  const report = currentState?.report ?? null;
  const summary = currentState?.summary ?? null;
  const error = currentState?.error ?? null;
  const loading = currentState === null;

  useEffect(() => {
    let cancelled = false;
    void Promise.resolve()
      .then(() => getBackendScanResults(scanId))
      .then((result) => {
        if (cancelled) return;
        const normalized = normalizeBackendScanResult(result);
        setScanState({
          scanId,
          report: normalized,
          summary: summarizeReport(normalized),
        });
      })
      .catch((cause: unknown) => {
        if (!cancelled) {
          setScanState({
            scanId,
            error: cause instanceof Error ? cause.message : "Unable to load scan results.",
          });
        }
      });
    return () => { cancelled = true; };
  }, [scanId]);

  useEffect(() => {
    let cancelled = false;
    void listBackendProjects()
      .then((items) => {
        if (!cancelled) setProjects(items);
      })
      .catch((cause: unknown) => {
        if (!cancelled) {
          setHistoryError(cause instanceof Error ? cause.message : "Unable to load scan history.");
        }
      })
      .finally(() => {
        if (!cancelled) setHistoryLoading(false);
      });
    return () => { cancelled = true; };
  }, []);

  const { decide, dialog } = useReviewDecision(async () => {
    const normalized = normalizeBackendScanResult(await getBackendScanResults(scanId));
    setScanState({ scanId, report: normalized, summary: summarizeReport(normalized) });
    setProjects(await listBackendProjects());
  });

  function navigate(tab: string) {
    if (tab === "scan-results") return;
    if (tab === "new-scan") {
      router.push(`/?view=new-scan&target=${encodeURIComponent(report?.target ?? "")}`);
      return;
    }
    router.push(tab === "dashboard" ? "/" : `/?view=${encodeURIComponent(tab)}`);
  }

  function openFinding(finding: NormalizedFinding) {
    const returnHref = `/scans/${encodeURIComponent(scanId)}/findings`;
    router.push(
      `/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(finding.id)}?return=${encodeURIComponent(returnHref)}`,
    );
  }

  function selectProject(projectId: string) {
    const project = projects.find((item) => item.id === projectId);
    const scan = project?.scans.find((item) => item.status === "completed");
    if (!scan) {
      setHistoryError("This project has no completed scan to display yet.");
      return;
    }
    router.push(`/scans/${encodeURIComponent(scan.scan_id)}/findings`);
  }

  return (
    <ScanRouteShell
      activeTab="scan-results"
      projectName={summary?.shortName}
      scanId={scanId}
      onNavigate={navigate}
      findings={report?.findings}
    >
      {error ? (
        <section className="m-auto max-w-lg rounded-xl border border-rose-200 bg-white p-6 text-center">
          <h1 className="text-sm font-semibold text-[#343a45]">Unable to load scan results</h1>
          <p role="alert" className="mt-2 text-xs leading-5 text-rose-700">{error}</p>
          <Button className="mt-4" onClick={() => router.push("/")}>Back to dashboard</Button>
        </section>
      ) : (
        <ScanResultsPage
          report={report}
          summary={summary}
          loading={loading}
          error={null}
          projects={projects}
          selectedProjectId={summary?.projectId ?? projects.find((project) =>
            project.scans.some((scan) => scan.scan_id === scanId),
          )?.id ?? null}
          selectedScanId={scanId}
          historyLoading={historyLoading}
          historyError={historyError}
          onSelectProject={selectProject}
          onSelectScan={(selectedScanId) =>
            router.push(`/scans/${encodeURIComponent(selectedScanId)}/findings`)
          }
          onOpenFinding={openFinding}
          onDecide={decide}
          onExportSarif={() => window.location.assign(getExportSarifUrl(scanId))}
          onRescan={() => navigate("new-scan")}
        />
      )}
      {loading && !error && !report && (
        <div className="fixed inset-0 z-10 flex items-center justify-center bg-[#f5f6f8]/70" aria-label="Loading scan results">
          <LoaderCircle className="h-5 w-5 animate-spin text-[#3659c9]" />
        </div>
      )}
      {dialog}
    </ScanRouteShell>
  );
}
