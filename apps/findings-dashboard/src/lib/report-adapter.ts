import type { GateResult, ScanComparison } from "@/lib/aegis-api";
import type {
  AgentReview,
  DecisionSource,
  EvidenceContext,
  GraphSlice,
  NormalizedFinding,
  NormalizedReport,
  ReportKind,
  ReportSummaryCard,
  Severity,
  SeveritySummary,
  TriageStatus,
  TriageSummary,
  WorkflowRoute,
  TaintFlowStep,
  RemediationPatch,
  SanitizerEvidence,
  MultiAgentLedger,
  ReportMetrics,
} from "@/lib/report-types";

type JsonRecord = Record<string, unknown>;

const EMPTY_SEVERITY_SUMMARY: SeveritySummary = {
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  info: 0,
  unknown: 0,
};

const EMPTY_TRIAGE_SUMMARY: TriageSummary = {
  confirmed: 0,
  likely: 0,
  "needs-review": 0,
  untriaged: 0,
  suppressed: 0,
  unknown: 0,
};

const EMPTY_REPORT_METRICS: ReportMetrics = {
  precision: null,
  owaspScore: null,
  filesScanned: null,
  durationSeconds: null,
  aiEnabled: null,
};

const AGENT_REVIEW_LABELS: Record<string, string> = {
  auditor_review: "Auditor Review",
  skeptic_review: "Skeptic Review",
  judge_review: "Judge Review",
};

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown): JsonRecord | null {
  return isRecord(value) ? value : null;
}

function asString(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }

  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}

function asBoolean(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

function firstBoolean(candidates: unknown[]): boolean | null {
  for (const candidate of candidates) {
    const value = asBoolean(candidate);
    if (value !== null) {
      return value;
    }
  }

  return null;
}

function asNumber(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }

  if (typeof value === "string" && value.trim()) {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }

  return null;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function asStringArray(value: unknown): string[] {
  return asArray(value)
    .map((entry) => asString(entry))
    .filter((entry): entry is string => Boolean(entry));
}

function asCodeLines(value: unknown): string[] {
  return asArray(value).filter((line): line is string => typeof line === "string");
}

function uniqueStrings(values: Array<string | null | undefined>): string[] {
  const seen = new Set<string>();
  const deduped: string[] = [];

  for (const value of values) {
    const normalized = value?.trim();
    if (!normalized || seen.has(normalized)) {
      continue;
    }

    seen.add(normalized);
    deduped.push(normalized);
  }

  return deduped;
}

function getPath(source: unknown, path: string[]): unknown {
  let current: unknown = source;

  for (const segment of path) {
    if (!isRecord(current) || !(segment in current)) {
      return undefined;
    }

    current = current[segment];
  }

  return current;
}

function firstString(candidates: unknown[]): string | null {
  for (const candidate of candidates) {
    const value = asString(candidate);
    if (value) {
      return value;
    }
  }

  return null;
}

function firstNumber(candidates: unknown[]): number | null {
  for (const candidate of candidates) {
    const value = asNumber(candidate);
    if (value !== null) {
      return value;
    }
  }

  return null;
}

function firstRecord(candidates: unknown[]): JsonRecord | null {
  for (const candidate of candidates) {
    const value = asRecord(candidate);
    if (value) {
      return value;
    }
  }

  return null;
}

function firstStringArray(candidates: unknown[]): string[] {
  for (const candidate of candidates) {
    const values = asStringArray(candidate);
    if (values.length) {
      return values;
    }
  }

  return [];
}

function firstCount(candidates: unknown[]): number | null {
  for (const candidate of candidates) {
    if (Array.isArray(candidate)) {
      return candidate.length;
    }

    const value = asNumber(candidate);
    if (value !== null) {
      return value;
    }
  }

  return null;
}

function fileNameFromPath(filePath: string): string {
  const normalized = filePath.replace(/\\/g, "/");
  const segments = normalized.split("/").filter(Boolean);
  return segments.at(-1) ?? filePath;
}

function stripExtension(fileName: string): string {
  return fileName.replace(/\.[^/.]+$/, "");
}

function clampConfidence(value: number | null): number | null {
  if (value === null) {
    return null;
  }

  if (value > 1 && value <= 100) {
    return Math.max(0, Math.min(1, value / 100));
  }

  return Math.max(0, Math.min(1, value));
}

function normalizeSeverity(value: string | null): Severity {
  if (!value) {
    return "unknown";
  }

  const normalized = value.toLowerCase().replace(/[\s_]+/g, "-");

  switch (normalized) {
    case "critical":
      return "critical";
    case "high":
      return "high";
    case "medium":
      return "medium";
    case "low":
      return "low";
    case "info":
    case "informational":
      return "info";
    default:
      return "unknown";
  }
}

function normalizeTriageStatus(value: string | null): TriageStatus {
  if (!value) {
    return "unknown";
  }

  const normalized = value.toLowerCase().replace(/[\s_]+/g, "-");

  switch (normalized) {
    case "confirmed":
      return "confirmed";
    case "likely":
      return "likely";
    case "needs-review":
    case "manual-review":
    case "review":
      return "needs-review";
    case "untriaged":
    case "not-triaged":
      return "untriaged";
    case "suppressed":
    case "muted":
    case "false-positive":
      return "suppressed";
    default:
      return "unknown";
  }
}

const NOT_TRIAGED_CODES = new Set(["strategy:S0_none", "strategy:budget_defer"]);
const EXECUTION_CODES = new Set(["dismissal_overturned_by_execution", "poc:confirmed"]);

function decisionSourceOf(rawFinding: JsonRecord): DecisionSource {
  const declared = firstString([rawFinding.decision_source, getPath(rawFinding, ["triage_decision", "source"])]);
  if (declared === "rule" || declared === "ai" || declared === "execution" || declared === "not_triaged") return declared;
  const codes = [
    ...asStringArray(getPath(rawFinding, ["triage_decision", "reason_codes"])),
    ...asStringArray(getPath(rawFinding, ["metadata", "triage", "reason_codes"])),
  ];
  if (codes.some((c) => NOT_TRIAGED_CODES.has(c))) return "not_triaged";
  if (codes.some((c) => EXECUTION_CODES.has(c) || c.startsWith("shannon_confirmed:"))) return "execution";
  if (codes.some((c) => c.startsWith("strategy:S0_constant_args") || c.startsWith("strategy:rule_"))) return "rule";
  return "ai";
}

/**
 * Reports saved before the "untriaged" status showed findings past the AI budget as "needs-review" at 50%, and
 * called a confident model verdict "confirmed". Read every report with the current rules: nothing the model never
 * saw carries a confidence, and only execution confirms.
 */
function readResolution(rawFinding: JsonRecord): NormalizedFinding["resolution"] | null {
  const value = rawFinding.resolution;
  return value === "open" || value === "dismissed" || value === "false_positive" || value === "accepted_risk" ? value : null;
}

function honestStatus(rawFinding: JsonRecord, status: TriageStatus, confidence: number | null) {
  const decisionSource = decisionSourceOf(rawFinding);
  if (decisionSource === "not_triaged" && status !== "suppressed") {
    return { status: "untriaged" as TriageStatus, confidence: null, decisionSource };
  }
  if (status === "confirmed" && decisionSource !== "execution") {
    return { status: "likely" as TriageStatus, confidence, decisionSource };
  }
  return { status, confidence, decisionSource };
}

function deriveLegacyStatus(rawFinding: JsonRecord): TriageStatus {
  const aiVerification = asRecord(rawFinding.ai_verification);
  const isVulnerable = asBoolean(aiVerification?.is_vulnerable);
  const explanation =
    firstString([
      aiVerification?.explanation,
      rawFinding.explanation,
      rawFinding.message,
    ])?.toLowerCase() ?? "";
  const confidence = clampConfidence(asNumber(aiVerification?.confidence)) ?? 0;

  if (isVulnerable === false) {
    return "suppressed";
  }

  if (explanation.includes("manual review")) {
    return "needs-review";
  }

  if (isVulnerable && confidence >= 0.75) {
    return "likely";
  }

  if (isVulnerable) {
    return "needs-review";
  }

  return "unknown";
}

function deriveLanguage(filePath: string, explicitLanguage: string | null): string {
  if (explicitLanguage) {
    return explicitLanguage.toLowerCase();
  }

  const extension = fileNameFromPath(filePath).split(".").at(-1)?.toLowerCase();

  switch (extension) {
    case "py":
      return "python";
    case "js":
    case "jsx":
      return "javascript";
    case "ts":
    case "tsx":
      return "typescript";
    case "php":
      return "php";
    case "java":
      return "java";
    case "go":
      return "go";
    default:
      return "unknown";
  }
}

function normalizeContext(rawContext: JsonRecord | null): EvidenceContext | null {
  if (!rawContext) {
    return null;
  }

  const filePath =
    firstString([rawContext.file_path, rawContext.file, rawContext.path]) ?? "";
  const focusLine = firstNumber([rawContext.focus_line, rawContext.line]);
  const startLine = firstNumber([rawContext.start_line, rawContext.line]);
  const endLine = firstNumber([rawContext.end_line, rawContext.line]);
  const lines = asCodeLines(rawContext.lines);
  const snippet = asString(rawContext.snippet);

  if (!filePath && !lines.length && !snippet) {
    return null;
  }

  return {
    filePath,
    focusLine,
    startLine,
    endLine,
    lines: lines.length ? lines : snippet ? [snippet] : [],
    ...(snippet ? { snippet } : {}),
  };
}

function normalizeSnippetContext(rawContext: JsonRecord | null): EvidenceContext | null {
  if (!rawContext) {
    return null;
  }

  const rawWindow = asRecord(rawContext.context);
  if (rawWindow) {
    const context = normalizeContext({
      ...rawWindow,
      file: firstString([rawWindow.file, rawContext.file, rawContext.file_path]) ?? "",
      focus_line: firstNumber([rawWindow.focus_line, rawContext.line]),
    });
    if (context) {
      return context;
    }
  }

  const filePath = firstString([rawContext.file, rawContext.file_path]) ?? "";
  const line = firstNumber([rawContext.line]);
  const snippet = asString(rawContext.snippet);

  if (!filePath && !snippet) {
    return null;
  }

  return {
    filePath,
    focusLine: line,
    startLine: line,
    endLine: line,
    lines: snippet ? [snippet] : [],
    ...(snippet ? { snippet } : {}),
  };
}

function normalizeGraphSlice(rawGraph: JsonRecord | null): GraphSlice | null {
  if (!rawGraph) {
    return null;
  }

  const graph: GraphSlice = {
    nodeCount: firstNumber([rawGraph.node_count]),
    cfgEdgeCount: firstNumber([rawGraph.cfg_edge_count]),
    dfgEdgeCount: firstNumber([rawGraph.dfg_edge_count]),
    pathNodeCount: firstNumber([rawGraph.path_node_count]),
    pathEdgeCount: firstNumber([rawGraph.path_edge_count]),
  };

  return Object.values(graph).some((value) => value !== null) ? graph : null;
}

function normalizeWorkflowRoute(rawRoute: JsonRecord | null): WorkflowRoute | null {
  if (!rawRoute) {
    return null;
  }

  const routeId = firstString([rawRoute.route_id, rawRoute.route]) ?? "";
  const reason = firstString([rawRoute.reason]) ?? "";
  const steps = asStringArray(rawRoute.steps);
  const metadata = asRecord(rawRoute.metadata) ?? {};

  if (!routeId && !reason && !steps.length) {
    return null;
  }

  return {
    routeId: routeId || "workflow-route",
    reason,
    steps,
    metadata,
  };
}

function normalizeAgentReview(key: string, rawReview: JsonRecord | null): AgentReview | null {
  if (!rawReview) {
    return null;
  }

  const summary =
    firstString([rawReview.summary, rawReview.explanation, rawReview.reason]) ?? "";
  const notes = uniqueStrings([
    ...asStringArray(rawReview.notes),
    ...asStringArray(rawReview.objections),
    ...asStringArray(rawReview.mitigation_signals),
    ...asStringArray(getPath(rawReview, ["metadata", "risk_signals"])),
  ]);

  if (!summary && !notes.length) {
    return null;
  }

  return {
    key,
    title: AGENT_REVIEW_LABELS[key] ?? key,
    summary,
    notes,
    metadata: asRecord(rawReview.metadata) ?? {},
  };
}

function collectAgentReviews(rawFinding: JsonRecord): AgentReview[] {
  const reviewKeys = ["auditor_review", "skeptic_review", "judge_review"];
  const reviews: AgentReview[] = [];

  for (const reviewKey of reviewKeys) {
    const rawReview = firstRecord([
      getPath(rawFinding, ["agent_reviews", reviewKey]),
      getPath(rawFinding, ["metadata", "triage", "agent_reviews", reviewKey]),
      getPath(rawFinding, ["triage_decision", "metadata", reviewKey]),
      getPath(rawFinding, ["metadata", reviewKey]),
    ]);

    const review = normalizeAgentReview(reviewKey, rawReview);
    if (review) {
      reviews.push(review);
    }
  }

  return reviews;
}

function collectKnowledgeCards(rawFinding: JsonRecord): string[] {
  return uniqueStrings([
    ...firstStringArray([
      getPath(rawFinding, ["triage_decision", "metadata", "knowledge_card_ids"]),
      getPath(rawFinding, ["metadata", "triage", "knowledge_card_ids"]),
      getPath(rawFinding, ["metadata", "knowledge_card_ids"]),
    ]),
    ...firstStringArray([
      getPath(rawFinding, ["agent_reviews", "auditor_review", "matched_card_ids"]),
      getPath(rawFinding, ["metadata", "auditor_review", "matched_card_ids"]),
      getPath(rawFinding, ["metadata", "triage", "agent_reviews", "auditor_review", "matched_card_ids"]),
    ]),
  ]);
}

function collectReasonCodes(rawFinding: JsonRecord): string[] {
  const evidenceNotes = asStringArray(getPath(rawFinding, ["triage_decision", "evidence_notes"]));
  const noteCodes = evidenceNotes.flatMap((note) => {
    if (note.startsWith("risk_signal=")) {
      return [note.slice("risk_signal=".length)];
    }

    if (note.startsWith("framework_hint=")) {
      return [note.slice("framework_hint=".length)];
    }

    return [];
  });

  return uniqueStrings([
    ...firstStringArray([
      getPath(rawFinding, ["triage_decision", "reason_codes"]),
      getPath(rawFinding, ["metadata", "reason_codes"]),
      getPath(rawFinding, ["metadata", "triage", "reason_codes"]),
      getPath(rawFinding, ["agent_reviews", "judge_review", "metadata", "risk_signals"]),
      getPath(rawFinding, ["metadata", "judge_review", "metadata", "risk_signals"]),
    ]),
    ...noteCodes,
  ]);
}

function collectReasoningNotes(rawFinding: JsonRecord, agentReviews: AgentReview[]): string[] {
  return uniqueStrings([
    ...asStringArray(getPath(rawFinding, ["triage_decision", "evidence_notes"])),
    ...agentReviews.flatMap((review) => review.notes),
  ]);
}

function normalizeSeveritySummary(
  rawSummary: JsonRecord | null,
  findings: NormalizedFinding[],
): SeveritySummary {
  const summary: SeveritySummary = { ...EMPTY_SEVERITY_SUMMARY };

  if (rawSummary) {
    summary.critical = firstNumber([rawSummary.critical]) ?? 0;
    summary.high = firstNumber([rawSummary.high]) ?? 0;
    summary.medium = firstNumber([rawSummary.medium]) ?? 0;
    summary.low = firstNumber([rawSummary.low]) ?? 0;
    summary.info = firstNumber([rawSummary.info, rawSummary.informational]) ?? 0;
    summary.unknown = firstNumber([rawSummary.unknown]) ?? 0;
  }

  const hasCounts = Object.values(summary).some((count) => count > 0);
  if (hasCounts) {
    return summary;
  }

  for (const finding of findings) {
    summary[finding.severity] += 1;
  }

  return summary;
}

function normalizeTriageSummary(
  rawSummary: JsonRecord | null,
  findings: NormalizedFinding[],
): TriageSummary {
  const summary: TriageSummary = { ...EMPTY_TRIAGE_SUMMARY };

  if (rawSummary) {
    summary.confirmed = firstNumber([rawSummary.confirmed]) ?? 0;
    summary.likely = firstNumber([rawSummary.likely]) ?? 0;
    summary["needs-review"] = firstNumber([
      rawSummary["needs-review"],
      rawSummary.needs_review,
      rawSummary.review,
    ]) ?? 0;
    summary.suppressed = firstNumber([
      rawSummary.suppressed,
      rawSummary["false-positive"],
      rawSummary.false_positive,
      rawSummary.muted,
    ]) ?? 0;
    summary.untriaged = firstNumber([rawSummary.untriaged, rawSummary.not_triaged]) ?? 0;
    summary.unknown = firstNumber([rawSummary.unknown]) ?? 0;
  }

  // Older reports counted findings past the AI budget as "needs-review"; recount from the
  // normalised findings whenever any of them turned out to be untriaged.
  const recount = findings.some((f) => f.status === "untriaged") && summary.untriaged === 0;
  const hasCounts = Object.values(summary).some((count) => count > 0);
  if (hasCounts && !recount) {
    return summary;
  }

  for (const key of Object.keys(summary) as TriageStatus[]) summary[key] = 0;
  for (const finding of findings) {
    summary[finding.status] += 1;
  }

  return summary;
}

function buildTaintFlowSteps(
  rawFinding: JsonRecord,
  filePath: string,
  line: number | null,
  family: string,
  sinkFn: string | null
): TaintFlowStep[] {
  const evidence = asRecord(rawFinding.evidence);
  const steps: TaintFlowStep[] = [];

  const rawSource = asRecord(evidence?.source);
  const rawSink = asRecord(evidence?.sink);
  const rawIntermediates = asArray(evidence?.intermediate_steps);

  // If structured multi-step taint evidence is present, format it accurately
  if (rawSource || rawSink || rawIntermediates.length > 0) {
    if (rawSource) {
      steps.push({
        stepNumber: 1,
        role: "source",
        label: "Source",
        subLabel: firstString([rawSource.type, rawSource.name, rawSource.variable]) || "Reported source location",
        file: firstString([rawSource.file]) ?? "",
        line: firstNumber([rawSource.line]),
        column: firstNumber([rawSource.column]),
        codeSnippet: asString(rawSource.snippet) || asString(rawSource.code) || "",
        codeContext: normalizeSnippetContext(rawSource),
        description: asString(rawSource.description) || "Source location reported by the scanner.",
      });
    }

    rawIntermediates.forEach((inter, idx) => {
      const rec = asRecord(inter);
      if (rec) {
        steps.push({
          stepNumber: steps.length + 1,
          role: "propagation",
          label: `Propagation (Step ${idx + 1})`,
          subLabel: asString(rec.operation) || "Dataflow propagation",
          file: firstString([rec.file]) ?? "",
          line: firstNumber([rec.line]),
          codeSnippet: asString(rec.snippet) || asString(rec.code) || "",
          codeContext: normalizeSnippetContext(rec),
          description: asString(rec.description) || "Tainted data propagated through dataflow path.",
        });
      }
    });

    if (rawSink) {
      const sinkOnly = !rawSource && rawIntermediates.length === 0;
      steps.push({
        stepNumber: steps.length + 1,
        role: "sink",
        label: sinkOnly ? "Detection Site" : "Sink",
        subLabel: sinkOnly
          ? "Matched by a rule; no source was traced"
          : sinkFn ? `Sink: ${sinkFn}` : "Reported sink location",
        file: firstString([rawSink.file]) ?? "",
        line: firstNumber([rawSink.line]),
        column: firstNumber([rawSink.column]),
        codeSnippet: asString(rawSink.snippet) || asString(rawSink.code) || "",
        codeContext: normalizeSnippetContext(rawSink),
        description: asString(rawSink.description) || "Sink location reported by the scanner.",
      });
    }

    return steps;
  }

  // If no multi-step trace, check for concrete code snippet at line
  const concreteSnippet = firstString([
    rawFinding.code,
    rawFinding.snippet,
    getPath(rawFinding, ["evidence", "snippet"]),
    getPath(rawFinding, ["evidence", "code"]),
  ]);

  if (concreteSnippet) {
    steps.push({
      stepNumber: 1,
      role: "sink",
      label: "Detection Site",
      subLabel: sinkFn ? `Sink: ${sinkFn}` : "Matched code pattern",
      file: filePath,
      line: line ?? 1,
      codeSnippet: concreteSnippet,
      description: asString(rawFinding.message) || "AST detector flagged this code location.",
    });
  }

  return steps;
}

function normalizeSanitizerEvidence(rawEvidence: unknown): SanitizerEvidence[] {
  return asArray(rawEvidence).flatMap((item) => {
    const record = asRecord(item);
    if (!record) return [];
    const location = asRecord(record.location) ?? record;
    const type = firstString([record.type, record.kind, record.name]);
    const functionName = firstString([record.function, record.function_name]);
    const file = firstString([location.file, location.path]);
    const line = firstNumber([location.line]);
    const snippet = firstString([location.snippet, location.code]);

    if (!type && !functionName && !file && line === null && !snippet) return [];

    return [{
      type,
      function: functionName,
      file,
      line,
      snippet,
      mitigates: asStringArray(record.mitigates),
    }];
  });
}

function buildMultiAgentLedger(
  rawFinding: JsonRecord,
  status: TriageStatus,
  confidence: number | null,
  reviews: AgentReview[]
): MultiAgentLedger {
  const auditorReview = reviews.find((r) => r.key === "auditor_review");
  const skepticReview = reviews.find((r) => r.key === "skeptic_review");

  // Clean raw tags (e.g. triage_input_schema=..., rule_coverage=...)
  const filterCleanNotes = (notes?: string[]) =>
    (notes ?? []).filter(
      (n) =>
        typeof n === "string" &&
        !n.includes("=") &&
        !n.startsWith("{") &&
        n.length > 5
    );

  const cleanAuditor = filterCleanNotes(auditorReview?.notes);
  const cleanSkeptic = filterCleanNotes(skepticReview?.notes);
  const judgeReview = reviews.find((r) => r.key === "judge_review");
  const verdictSummary =
    firstString([
      judgeReview?.summary,
      rawFinding.explanation,
      rawFinding.message,
    ]) ?? "No final verdict summary was reported.";
  const recommendation = firstString([
    getPath(rawFinding, ["triage_decision", "recommendation"]),
    rawFinding.recommendation,
    getPath(rawFinding, ["ai_verification", "recommendation"]),
  ]);

  return {
    auditorTitle: auditorReview?.title || "Auditor Review",
    auditorChecks: cleanAuditor,
    skepticTitle: skepticReview?.title || "Skeptic Review",
    skepticChecks: cleanSkeptic,
    finalVerdictTitle: "Triage status",
    finalVerdictStatus: status === "unknown" ? "NOT REPORTED" : status.toUpperCase(),
    confidence,
    confidenceText: confidence === null ? "Not reported" : `${Math.round(confidence * 100)}%`,
    summary: verdictSummary,
    recommendations: recommendation ? [recommendation] : [],
  };
}

function detectReportKind(rawReport: JsonRecord, findings: NormalizedFinding[]): ReportKind {
  if (asRecord(rawReport.workflow_summary)) {
    return "workflow";
  }

  if (
    findings.some(
      (finding) =>
        finding.agentReviews.length > 0 ||
        finding.workflowRoute !== null ||
        finding.reasoningNotes.length > 0,
    )
  ) {
    return "rich";
  }

  if (asRecord(rawReport.triage_summary)) {
    return "triage";
  }

  if (asArray(rawReport.findings).some((finding) => isRecord(finding) && asRecord(finding.ai_verification))) {
    return "legacy";
  }

  return "standard";
}

function normalizeFinding(rawFinding: JsonRecord, reportId: string, reportTarget: string): NormalizedFinding {
  const filePath =
    firstString([
      rawFinding.file,
      getPath(rawFinding, ["evidence", "sink", "file"]),
      getPath(rawFinding, ["evidence", "source", "file"]),
      reportTarget,
    ]) ?? "unknown";
  const line = firstNumber([
    rawFinding.line,
    getPath(rawFinding, ["evidence", "sink", "line"]),
    getPath(rawFinding, ["evidence", "source", "line"]),
  ]);
  const fileName = fileNameFromPath(filePath);
  const id =
    firstString([rawFinding.id]) ??
    `${reportId}:${fileName}:${line ?? "?"}:${firstString([rawFinding.type, rawFinding.rule_id]) ?? "finding"}`;
  const fingerprint = firstString([
    rawFinding.fingerprint,
    rawFinding.fingerprint_hash,
  ]);
  const reviewedAs = asString(getPath(rawFinding, ["reviewer_feedback", "disposition"]))?.replaceAll("_", "-");
  const reviewerDisposition = reviewedAs === "confirmed" || reviewedAs === "needs-review" ||
    reviewedAs === "false-positive" || reviewedAs === "suppressed" || reviewedAs === "accepted-risk" ? reviewedAs : null;
  const family =
    firstString([rawFinding.type, rawFinding.vulnerability_type, rawFinding.rule_id]) ??
    "UNKNOWN";
  const rawRuleId =
    firstString([
      rawFinding.rule_id,
      rawFinding.ruleId,
      getPath(rawFinding, ["rule", "id"]),
    ]) ?? family;
  const ruleId = rawRuleId
    .replace(/^aegis[-._](python[-._])?/i, "")
    .replace(/^python[-._]lang[-._]security[-._]/i, "")
    .replace(/^aegis[-._]/i, "")
    .trim();

  const rawTitle =
    firstString([
      rawFinding.rule_title,
      rawFinding.title,
      getPath(rawFinding, ["rule", "title"]),
      rawFinding.message,
    ]) ?? family;
  const title = rawTitle
    .replace(/Â·/g, "·")
    .replace(/[\u00C2\u00A0]/g, " ")
    .replace(/^aegis[-._](python[-._])?/i, "")
    .replace(/^python[-._]lang[-._]security[-._]/i, "")
    .replace(/^aegis[-._]/i, "")
    .trim();
  const severity = normalizeSeverity(firstString([rawFinding.severity]));
  const status = normalizeTriageStatus(
    firstString([
      getPath(rawFinding, ["triage_decision", "status"]),
      rawFinding.triage_status,
      getPath(rawFinding, ["metadata", "triage", "final_status"]),
      getPath(rawFinding, ["metadata", "judge_review", "final_status"]),
    ]),
  );
  const derivedStatus = status === "unknown" ? deriveLegacyStatus(rawFinding) : status;
  const rawConfidence = clampConfidence(
    firstNumber([
      getPath(rawFinding, ["triage_decision", "confidence"]),
      rawFinding.confidence,
      getPath(rawFinding, ["metadata", "triage", "final_confidence"]),
      getPath(rawFinding, ["ai_verification", "confidence"]),
    ]),
  );
  const honest = honestStatus(rawFinding, derivedStatus, rawConfidence);
  const { confidence, decisionSource } = honest;
  // The backend already combined the machine verdict with the reviewer decision; every page counts by this status.
  const resolution = readResolution(rawFinding);
  const finalStatus: TriageStatus = resolution === null
    ? honest.status
    : resolution !== "open"
      ? "suppressed"
      : reviewerDisposition === "confirmed"
        ? "confirmed"
        : honest.status === "suppressed" || (reviewerDisposition === "needs-review" && honest.status !== "untriaged")
          ? "needs-review"
          : honest.status;
  const lifecycle = firstString([rawFinding.lifecycle]);
  const feedback = getPath(rawFinding, ["reviewer_feedback"]);
  const also = getPath(rawFinding, ["metadata", "also_reported_by"]);
  const language = deriveLanguage(
    filePath,
    firstString([rawFinding.language, getPath(rawFinding, ["metadata", "language"])]),
  );
  const sourceType = firstString([
    rawFinding.source_type,
    getPath(rawFinding, ["metadata", "source_type"]),
    getPath(rawFinding, ["evidence", "metadata", "detection", "source_type"]),
    getPath(rawFinding, ["metadata", "detection", "source_type"]),
  ]);
  const sinkFunction = firstString([
    rawFinding.sink_function,
    getPath(rawFinding, ["metadata", "sink_function"]),
    getPath(rawFinding, ["evidence", "metadata", "detection", "sink_function"]),
    getPath(rawFinding, ["metadata", "detection", "sink_function"]),
  ]);
  const tier: "vulnerability" | "hotspot" =
    firstString([rawFinding.tier, getPath(rawFinding, ["metadata", "tier"])]) === "hotspot" ? "hotspot" : "vulnerability";
  const analysisEngine = firstString([
    getPath(rawFinding, ["evidence", "metadata", "analysis_engine"]),
    getPath(rawFinding, ["metadata", "dataflow_metadata", "analysis_engine"]),
    getPath(rawFinding, ["metadata", "detection", "analysis_engine"]),
  ]);
  const pathLength = firstCount([
    getPath(rawFinding, ["evidence", "summary", "path_length"]),
    getPath(rawFinding, ["metadata", "evidence_summary", "path_length"]),
    getPath(rawFinding, ["metadata", "detection", "evidence_summary", "path_length"]),
    getPath(rawFinding, ["evidence", "metadata", "path_summary"]),
    rawFinding.dataflow,
  ]);
  const intermediateStepCount = firstCount([
    getPath(rawFinding, ["evidence", "summary", "intermediate_step_count"]),
    getPath(rawFinding, ["metadata", "evidence_summary", "intermediate_step_count"]),
    getPath(rawFinding, ["metadata", "detection", "evidence_summary", "intermediate_step_count"]),
    getPath(rawFinding, ["evidence", "intermediate_steps"]),
  ]);
  const sanitizerCount = firstCount([
    getPath(rawFinding, ["evidence", "summary", "sanitizer_count"]),
    getPath(rawFinding, ["metadata", "evidence_summary", "sanitizer_count"]),
    getPath(rawFinding, ["metadata", "detection", "evidence_summary", "sanitizer_count"]),
    getPath(rawFinding, ["evidence", "sanitizers"]),
  ]);
  const message =
    firstString([rawFinding.message]) ??
    `${family} at ${fileName}${line ? `:${line}` : ""}`;
  const explanation =
    firstString([
      getPath(rawFinding, ["triage_decision", "explanation"]),
      rawFinding.explanation,
      getPath(rawFinding, ["ai_verification", "explanation"]),
    ]) ?? "";
  const recommendation =
    firstString([
      getPath(rawFinding, ["triage_decision", "recommendation"]),
      rawFinding.recommendation,
      getPath(rawFinding, ["ai_verification", "recommendation"]),
    ]) ?? "";
  const evidencePath = firstStringArray([
    getPath(rawFinding, ["evidence", "summary", "path_summary"]),
    getPath(rawFinding, ["evidence", "metadata", "path_summary"]),
    getPath(rawFinding, ["metadata", "evidence_summary", "path_summary"]),
    rawFinding.dataflow,
  ]);
  const sourceContext =
    normalizeContext(
      firstRecord([
        getPath(rawFinding, ["agent_reviews", "auditor_review", "context", "source_window"]),
        getPath(rawFinding, ["metadata", "triage", "agent_reviews", "auditor_review", "context", "source_window"]),
        getPath(rawFinding, ["triage_decision", "metadata", "auditor_review", "context", "source_window"]),
        getPath(rawFinding, ["metadata", "auditor_review", "context", "source_window"]),
      ]),
    ) ?? normalizeSnippetContext(asRecord(getPath(rawFinding, ["evidence", "source"])));
  const sinkContext =
    normalizeContext(
      firstRecord([
        getPath(rawFinding, ["agent_reviews", "auditor_review", "context", "sink_window"]),
        getPath(rawFinding, ["metadata", "triage", "agent_reviews", "auditor_review", "context", "sink_window"]),
        getPath(rawFinding, ["triage_decision", "metadata", "auditor_review", "context", "sink_window"]),
        getPath(rawFinding, ["metadata", "auditor_review", "context", "sink_window"]),
      ]),
    ) ?? normalizeSnippetContext(asRecord(getPath(rawFinding, ["evidence", "sink"])));
  const graphSlice = normalizeGraphSlice(
    firstRecord([
      getPath(rawFinding, ["evidence", "summary", "graph_slice"]),
      getPath(rawFinding, ["metadata", "evidence_summary", "graph_slice"]),
      getPath(rawFinding, ["metadata", "detection", "evidence_summary", "graph_slice"]),
    ]),
  );
  const workflowRoute = normalizeWorkflowRoute(
    firstRecord([
      getPath(rawFinding, ["triage_decision", "metadata", "workflow_route"]),
      getPath(rawFinding, ["metadata", "triage", "workflow_route"]),
      getPath(rawFinding, ["metadata", "workflow_route"]),
    ]),
  );
  const agentReviews = collectAgentReviews(rawFinding);
  const knowledgeCards = collectKnowledgeCards(rawFinding);
  const reasonCodes = collectReasonCodes(rawFinding);
  const reasoningNotes = collectReasoningNotes(rawFinding, agentReviews);
  const exploitabilityEvidence = uniqueStrings([
    ...asStringArray(rawFinding.exploitability_evidence),
    ...asStringArray(getPath(rawFinding, ["evidence", "exploitability_evidence"])),
    ...asStringArray(getPath(rawFinding, ["triage_decision", "exploitability_evidence"])),
  ]);
  const pocStatus = firstString([rawFinding.poc_status, getPath(rawFinding, ["triage_decision", "poc_status"])]);
  const originalSeverity = firstString([rawFinding.original_severity, getPath(rawFinding, ["metadata", "original_severity"])]);
  const manualReviewRequired =
    firstBoolean([
      getPath(rawFinding, ["triage_decision", "manual_review_required"]),
      getPath(rawFinding, ["metadata", "manual_review_required"]),
      getPath(rawFinding, ["metadata", "triage", "manual_review_required"]),
    ]) ??
    (
      finalStatus === "needs-review" ||
      explanation.toLowerCase().includes("manual review") ||
      recommendation.toLowerCase().includes("manual review")
    );

  const cweId =
    firstString([
      rawFinding.cwe,
      rawFinding.cwe_id,
      getPath(rawFinding, ["metadata", "cwe"]),
      getPath(rawFinding, ["metadata", "cwe_id"]),
    ]) ??
    firstStringArray([
      rawFinding.cwe,
      getPath(rawFinding, ["metadata", "cwe"]),
    ])[0] ??
    null;
  const cvssScore = firstNumber([
    rawFinding.cvss_score,
    rawFinding.cvssScore,
    rawFinding.cvss,
  ]);
  const owaspCategory =
    firstString([
      rawFinding.owasp_category,
      rawFinding.owaspCategory,
      rawFinding.owasp,
    ]) ??
    firstStringArray([
      getPath(rawFinding, ["metadata", "owasp"]),
    ])[0] ??
    null;
  const taintFlowSteps = buildTaintFlowSteps(rawFinding, filePath, line, family, sinkFunction);
  const sanitizerEvidence = normalizeSanitizerEvidence(
    getPath(rawFinding, ["evidence", "sanitizers"]),
  );
  const rawPatch = (
    rawFinding.remediation_patch ||
    getPath(rawFinding, ["metadata", "remediation_patch"]) ||
    getPath(rawFinding, ["metadata", "triage", "remediation_patch"]) ||
    getPath(rawFinding, ["agent_reviews", "judge_review", "remediation_patch"]) ||
    getPath(rawFinding, ["metadata", "judge_review", "remediation_patch"])
  ) as JsonRecord | undefined;

  let remediationPatch: RemediationPatch | null = null;
  const rawDiffLines = asArray(rawPatch?.diff_lines ?? rawPatch?.diffLines);
  if (rawPatch && rawDiffLines.length > 0) {
    remediationPatch = {
      filePath: asString(rawPatch.file_path ?? rawPatch.filePath) || filePath,
      vulnerableSnippet: asString(rawPatch.vulnerable_snippet ?? rawPatch.vulnerableSnippet) || undefined,
      secureSnippet: asString(rawPatch.secure_snippet ?? rawPatch.secureSnippet) || undefined,
      hunkHeader: asString(rawPatch.hunk_header ?? rawPatch.hunkHeader) || undefined,
      diffLines: rawDiffLines.map((dl) => {
        const item = asRecord(dl) ?? {};
        const rawType = asString(item.type) || "context";
        const type: "context" | "remove" | "add" =
          rawType === "remove" ? "remove" : rawType === "add" ? "add" : "context";
        return {
          type,
          lineNum: firstNumber([item.line_num, item.lineNum, item.line]) ?? undefined,
          text: asString(item.text) || "",
        };
      }),
      explanation: asString(rawPatch.explanation) || "No patch explanation was reported.",
    };
  }
  const multiAgentLedger = buildMultiAgentLedger(rawFinding, finalStatus, confidence, agentReviews);

  return {
    fingerprint,
    reviewerDisposition,
    review: isRecord(feedback)
      ? {
          reviewer: asString(feedback.reviewer) || "unknown",
          note: asString(feedback.note) || null,
          reason: asString(feedback.reason) || null,
          expiresAt: asString(feedback.expires_at) || null,
          expired: feedback.expired === true,
          at: asString(feedback.updated_at) || "",
        }
      : null,
    resolution: resolution ?? (finalStatus === "suppressed" ? "dismissed" : "open"),
    machineDismissed: honest.status === "suppressed",
    lifecycle: lifecycle === "new" || lifecycle === "recurring" || lifecycle === "reopened" ? lifecycle : null,
    firstSeen: firstString([rawFinding.first_seen]),
    alsoReportedBy: Array.isArray(also) ? also.filter((item): item is string => typeof item === "string") : [],
    id,
    key: `${reportId}:${id}:${filePath}:${line ?? "?"}`,
    ruleId,
    title,
    family,
    cweId,
    cvssScore,
    owaspCategory,
    severity,
    status: finalStatus,
    decisionSource,
    confidence,
    language,
    filePath,
    fileName,
    line,
    sourceType,
    sinkFunction,
    tier,
    analysisEngine,
    pathLength,
    intermediateStepCount,
    sanitizerCount,
    message,
    explanation,
    recommendation,
    evidencePath,
    sourceContext,
    sinkContext,
    graphSlice,
    knowledgeCards,
    reasonCodes,
    workflowRoute,
    agentReviews,
    reasoningNotes,
    exploitabilityEvidence,
    pocStatus,
    originalSeverity,
    manualReviewRequired,
    taintFlowSteps,
    sanitizerEvidence,
    remediationPatch,
    multiAgentLedger,
  };
}

function collectFrameworkHints(findings: JsonRecord[], rawReport: JsonRecord): string[] {
  const hints = uniqueStrings([
    ...asStringArray(getPath(rawReport, ["workflow_summary", "framework_hints"])),
    ...findings.flatMap((finding) =>
      asStringArray(
        firstRecord([
          getPath(finding, ["agent_reviews", "auditor_review", "metadata"]),
          getPath(finding, ["metadata", "triage", "agent_reviews", "auditor_review", "metadata"]),
          getPath(finding, ["triage_decision", "metadata", "auditor_review", "metadata"]),
          getPath(finding, ["metadata", "auditor_review", "metadata"]),
        ])?.framework_hints,
      ),
    ),
  ]);

  return hints;
}

function detectScanProfile(findings: JsonRecord[], rawReport: JsonRecord): string {
  return (
    firstString([
      getPath(rawReport, ["workflow_summary", "scan_profile"]),
      ...findings.map((finding) =>
        firstString([
          getPath(finding, ["agent_reviews", "auditor_review", "metadata", "scan_profile"]),
          getPath(finding, ["metadata", "triage", "agent_reviews", "auditor_review", "metadata", "scan_profile"]),
          getPath(finding, ["triage_decision", "metadata", "auditor_review", "metadata", "scan_profile"]),
          getPath(finding, ["metadata", "auditor_review", "metadata", "scan_profile"]),
        ]),
      ),
    ]) ?? "scan-default"
  );
}

function collectErrors(rawReport: JsonRecord): string[] {
  return asArray(rawReport.errors)
    .map((errorValue) => {
      if (typeof errorValue === "string") {
        return errorValue.trim();
      }

      if (isRecord(errorValue)) {
        return (
          firstString([errorValue.message, errorValue.error, errorValue.code]) ??
          JSON.stringify(errorValue)
        );
      }

      return null;
    })
    .filter((value): value is string => Boolean(value));
}

function normalizeReportMetrics(rawReport: JsonRecord): ReportMetrics {
  const precision = firstNumber([
    getPath(rawReport, ["metrics", "precision"]),
    getPath(rawReport, ["benchmark", "precision"]),
  ]);
  const owaspScore = firstNumber([
    getPath(rawReport, ["metrics", "owasp_score"]),
    getPath(rawReport, ["metrics", "owaspScore"]),
    getPath(rawReport, ["benchmark", "owasp_score"]),
  ]);
  const filesScanned = firstNumber([
    getPath(rawReport, ["metrics", "files_scanned"]),
    getPath(rawReport, ["summary", "files_scanned"]),
  ]);
  const durationSeconds = firstNumber([
    getPath(rawReport, ["metrics", "duration_seconds"]),
    getPath(rawReport, ["summary", "duration_seconds"]),
  ]);
  const aiEnabled = firstBoolean([
    getPath(rawReport, ["metrics", "ai_enabled"]),
    getPath(rawReport, ["ai", "enabled"]),
    getPath(rawReport, ["summary", "ai", "enabled"]),
  ]);

  return {
    ...EMPTY_REPORT_METRICS,
    precision,
    owaspScore,
    filesScanned,
    durationSeconds,
    aiEnabled,
  };
}

export function normalizeReport(rawReport: unknown, sourcePath: string): NormalizedReport | null {
  if (!isRecord(rawReport)) {
    return null;
  }

  const rawFindings = asArray(rawReport.findings).filter(isRecord);
  if (!rawFindings.length) {
    return null;
  }

  const target =
    firstString([
      getPath(rawReport, ["summary", "target"]),
      getPath(rawReport, ["scan_metadata", "target"]),
      sourcePath,
    ]) ?? sourcePath;
  const reportId = sourcePath;
  const findings = rawFindings.map((rawFinding) =>
    normalizeFinding(rawFinding, reportId, target),
  );
  const severitySummary = normalizeSeveritySummary(
    asRecord(getPath(rawReport, ["summary", "by_severity"])),
    findings,
  );
  const triageSummary = normalizeTriageSummary(
    firstRecord([
      getPath(rawReport, ["triage_summary"]),
      getPath(rawReport, ["workflow_summary", "triage_summary"]),
    ]),
    findings,
  );
  const shortName =
    firstString([getPath(rawReport, ["project_name"])]) ||
    stripExtension(fileNameFromPath(target)) ||
    stripExtension(fileNameFromPath(sourcePath)) ||
    "aegis-report";
  const timestamp =
    firstString([
      getPath(rawReport, ["scan_metadata", "timestamp"]),
      getPath(rawReport, ["metadata", "timestamp"]),
    ]) ?? null;
  const sourceKind = sourcePath.startsWith("api:")
    ? "api"
    : sourcePath.startsWith("imported/")
      ? "imported"
      : "filesystem";
  const scanId = sourceKind === "api"
    ? firstString([rawReport.scan_id, rawReport.id, sourcePath.slice("api:".length)])
    : null;
  const reportKind = detectReportKind(rawReport, findings);

  return {
    id: reportId,
    sourcePath,
    sourceKind,
    scanId,
    shortName,
    target,
    timestamp,
    scanProfile: detectScanProfile(rawFindings, rawReport),
    frameworkHints: collectFrameworkHints(rawFindings, rawReport),
    reportKind,
    totalFindings: findings.length,
    severitySummary,
    triageSummary,
    errors: collectErrors(rawReport),
    findings,
    metrics: normalizeReportMetrics(rawReport),
  };
}

export function normalizeBackendScanResult(
  result: {
    scan_id: string;
    project_id?: string;
    project_name?: string;
    started_at?: string;
    summary: {
      target: string;
      files_scanned: number;
      total_vulnerabilities: number;
      by_severity: Record<string, number>;
      errors: string[];
      duration_seconds?: number;
    };
    findings: unknown[];
    evidence_bundles?: unknown[];
    triage_records: unknown[];
    repo_profile: Record<string, unknown>;
    workflow_metadata: Record<string, unknown>;
    ai: { enabled: boolean };
    comparison?: ScanComparison;
    gate?: GateResult;
  },
): NormalizedReport {
  const findings = result.findings.length
    ? result.findings
    : result.triage_records
        .map((record) => (isRecord(record) ? record.finding : null))
        .filter((finding): finding is JsonRecord => isRecord(finding));
  const rawReport = {
    id: result.scan_id,
    project_name: result.project_name,
    target: result.summary.target,
    findings,
    errors: result.summary.errors,
    scan_metadata: {
      timestamp: result.started_at,
      target: result.summary.target,
    },
    workflow_summary: {
      ...(result.workflow_metadata ?? {}),
      ...(result.repo_profile ?? {}),
    },
    metrics: {
      files_scanned: result.summary.files_scanned,
      duration_seconds: result.summary.duration_seconds,
      ai_enabled: result.ai.enabled,
    },
  };
  const normalized = normalizeReport(rawReport, `api:${result.scan_id}`);
  if (normalized) {
    return { ...normalized, projectId: result.project_id ?? null, comparison: result.comparison ?? null, gate: result.gate ?? null };
  }
  return {
    id: result.scan_id,
    sourcePath: `api:${result.scan_id}`,
    sourceKind: "api",
    projectId: result.project_id ?? null,
    scanId: result.scan_id,
    shortName: result.project_name || result.summary.target.split(/[\\/]/).pop() || "API scan",
    target: result.summary.target,
    timestamp: result.started_at ?? null,
    scanProfile: "api",
    frameworkHints: [],
    reportKind: "workflow",
    totalFindings: 0,
    severitySummary: { ...EMPTY_SEVERITY_SUMMARY },
    triageSummary: { ...EMPTY_TRIAGE_SUMMARY },
    errors: result.summary.errors,
    findings: [],
    metrics: {
      ...EMPTY_REPORT_METRICS,
      filesScanned: result.summary.files_scanned,
      durationSeconds: result.summary.duration_seconds ?? null,
      aiEnabled: result.ai.enabled,
    },
  };
}

export function summarizeReport(report: NormalizedReport): ReportSummaryCard {
  return {
    scanCompleteness: report.scanCompleteness,
    projectId: report.projectId,
    scanId: report.scanId,
    sourceKind: report.sourceKind,
    id: report.id,
    sourcePath: report.sourcePath,
    shortName: report.shortName,
    target: report.target,
    timestamp: report.timestamp,
    scanProfile: report.scanProfile,
    frameworkHints: report.frameworkHints,
    reportKind: report.reportKind,
    totalFindings: report.totalFindings,
    severitySummary: report.severitySummary,
    triageSummary: report.triageSummary,
    metrics: report.metrics,
  };
}
