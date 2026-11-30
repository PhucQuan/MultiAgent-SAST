import type { ReportSummaryCard } from "./report-types";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BACKEND_SCAN_ID = /^[\p{L}\p{N}_]*_[0-9]+_[0-9a-f]{6}$/u;

export function requireScanId(value: string): string {
  if (!UUID.test(value) && !BACKEND_SCAN_ID.test(value)) {
    throw new Error("A valid scan ID is required; report paths are not scan IDs.");
  }
  return value;
}

export function reportScanId(report: Pick<ReportSummaryCard, "scanId" | "sourceKind" | "sourcePath">): string | null {
  if (report.sourceKind === "imported" || report.sourcePath.startsWith("imported/")) return null;
  if (report.scanId) return requireScanId(report.scanId);
  if (report.sourcePath.startsWith("api:")) return requireScanId(report.sourcePath.slice(4));
  return null;
}
