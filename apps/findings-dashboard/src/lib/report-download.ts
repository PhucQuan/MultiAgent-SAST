import { getBackendScanResults, getBackendSarif, getWorkspaceReport } from "./aegis-api";
import { reportScanId } from "./report-identity";
import type { NormalizedReport, ReportSummaryCard } from "./report-types";

export async function reportJson(report: ReportSummaryCard, loaded?: NormalizedReport): Promise<unknown> {
  const scanId = reportScanId(report);
  if (scanId) return getBackendScanResults(scanId);
  if (report.sourceKind === "imported" || report.sourcePath.startsWith("imported/")) {
    if (!loaded || loaded.id !== report.id) throw new Error("Imported report is no longer loaded.");
    return { report: loaded };
  }
  return getWorkspaceReport(report.sourcePath);
}

export async function reportSarif(report: NormalizedReport): Promise<unknown> {
  const scanId = reportScanId(report);
  if (scanId) return getBackendSarif(scanId);
  // Legacy filesystem/imported reports have no backend scan identity.
  // Export only recorded locations and evidence; do not invent a line or UUID.
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Aegis-SAST", version: "1.0.0" } },
      invocations: [{ executionSuccessful: report.errors.length === 0,
        toolExecutionNotifications: report.errors.map(text => ({level: "error", message: {text}})) }],
      results: report.findings.map(finding => ({
        ruleId: finding.ruleId,
        message: { text: finding.message || finding.title },
        level: ["critical", "high"].includes(finding.severity) ? "error" : finding.severity === "medium" ? "warning" : "note",
        locations: finding.filePath ? [{ physicalLocation: {
          artifactLocation: { uri: finding.filePath.replaceAll("\\", "/") },
          ...(finding.line && finding.line > 0 ? {region: { startLine: finding.line }} : {}),
        } }] : [],
        ...(finding.fingerprint ? {partialFingerprints: {"aegis/v1": finding.fingerprint}} : {}),
        properties: { cwe: finding.cweId, evidenceGraph: finding.evidenceGraph,
          trace: finding.taintFlowSteps, triageStatus: finding.status },
      })),
    }],
  };
}

export async function reportSummarySarif(report: ReportSummaryCard, loaded?: NormalizedReport): Promise<unknown> {
  const scanId = reportScanId(report);
  if (scanId) return getBackendSarif(scanId);
  if (loaded?.id === report.id) return reportSarif(loaded);
  const data = await reportJson(report) as {report?: NormalizedReport};
  if (!data.report) throw new Error("Report data unavailable for SARIF export.");
  return reportSarif(data.report);
}

export function saveJsonDownload(data: unknown, filename: string): void {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], {type: "application/json"}));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  try {
    anchor.click();
  } finally {
    anchor.remove();
    // Allow the browser to consume the Blob before releasing it.
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}
