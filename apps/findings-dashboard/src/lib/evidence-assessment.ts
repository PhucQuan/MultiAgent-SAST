import type { NormalizedFinding } from "./report-types";

/** Static observations and reviews never constitute runtime exploit validation.
 * This application currently receives no authenticated runtime reproduction record,
 * so it deliberately never labels an exploit Confirmed based on triage/confidence.
 */
export function evidenceAssessment(finding: NormalizedFinding): string {
  const hasRecordedLocation = finding.taintFlowSteps.some(step =>
    Boolean(step.file && step.line && step.line > 0 && step.codeSnippet.trim()),
  ) || Boolean(finding.evidenceGraph?.nodes.some(node => node.file && node.line > 0 && node.snippet.trim()));
  if (hasRecordedLocation) return "Observed static evidence · exploit not validated";
  if (finding.agentReviews.length) return "Inferred hypothesis · insufficient evidence";
  return "Evidence unavailable · insufficient evidence";
}
