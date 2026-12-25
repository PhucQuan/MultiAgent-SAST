import type {
  ReportKind,
  ReviewerDisposition,
  Severity,
  TriageStatus,
} from "@/lib/report-types";

export type BadgeTone =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "good"
  | "teal"
  | "warn"
  | "muted"
  | "neutral";

export interface ReportSourceDescriptor {
  label: string;
  detail: string;
  tone: BadgeTone;
}

export function cleanRuleId(ruleId: string): string {
  if (!ruleId) return "";
  return ruleId
    .replace(/^aegis[-._](python[-._])?/i, "")
    .replace(/^python[-._]lang[-._]security[-._]/i, "")
    .replace(/^aegis[-._]/i, "")
    .trim();
}

export function formatVulnerabilityTitle(finding: {
  title?: string | null;
  ruleId?: string | null;
  family?: string | null;
  cweId?: string | null;
}): string {
  let title = (finding.title || "").trim();

  // Clean any corrupted utf-8 characters like Â·
  title = title.replace(/Â·/g, "·").replace(/[\u00C2\u00A0]/g, " ").trim();

  // Strip internal engine prefixes from title if they leaked through
  title = title
    .replace(/^aegis[-._](python[-._])?/i, "")
    .replace(/^python[-._]lang[-._]security[-._]/i, "")
    .replace(/^aegis[-._]/i, "")
    .trim();

  // If title has a "· CWE-..." suffix, clean it up
  if (title.includes("·")) {
    const parts = title.split("·");
    if (parts[0].trim()) {
      title = parts[0].trim();
    }
  }

  // Convert technical slugs like "interprocedural.command_injection" or "cmdi-os-system" into readable title
  const lower = title.toLowerCase();
  if (lower.includes("cmdi-os-system") || lower === "os_command" || lower.includes("cmdi")) {
    return "OS Command Injection";
  }
  if (lower.includes("interprocedural.command_injection") || lower.includes("interprocedural_command_injection")) {
    return "Command Injection (Inter-procedural)";
  }
  if (lower.includes("interprocedural.sql_injection") || lower.includes("interprocedural_sql_injection")) {
    return "SQL Injection (Inter-procedural)";
  }
  if (lower.includes("codeinj-eval") || lower.includes("unsafe_eval")) {
    return "Code Injection via eval()";
  }
  if (lower.includes("codeinj-exec") || lower.includes("unsafe_exec")) {
    return "Code Injection via exec()";
  }
  if (lower.includes("subprocess-run") || lower.includes("subprocess_run")) {
    return "Command Injection via subprocess";
  }
  if (lower.includes("reflected-xss") || lower.includes("reflected_xss")) {
    return "Reflected Cross-Site Scripting (XSS)";
  }
  if (lower.includes("string-concat") || lower === "string_concat") {
    return "Dynamic String Concatenation in Query";
  }
  if (lower.includes("path-traversal") || lower.includes("path_traversal")) {
    return "Path Traversal File Access";
  }
  if (lower.includes("insecure-deserialization") || lower.includes("insecure_deserialization")) {
    return "Insecure Object Deserialization";
  }

  // If title is just a technical rule ID like "interprocedural.command_injection", convert to friendly title
  if (!title || (title.includes(".") && !title.includes(" "))) {
    const cleaned = cleanRuleId(finding.ruleId || title);
    if (cleaned) {
      title = formatLabel(cleaned);
    } else if (finding.family) {
      title = formatLabel(finding.family);
    }
  }

  // Capitalize properly
  if (/^inter-?procedural/i.test(title)) {
    title = title.replace(/^inter-?procedural\s+/i, "Inter-procedural ");
  }

  return title || "Security Vulnerability";
}

export function formatLabel(value: string): string {
  const acronymSet = new Set([
    "api",
    "ast",
    "cfg",
    "cli",
    "cwe",
    "dfg",
    "html",
    "http",
    "json",
    "llm",
    "owasp",
    "php",
    "pr",
    "sarif",
    "sql",
    "sqli",
    "ssrf",
    "sast",
    "xss",
    "yaml",
  ]);

  // SCREAMING_SNAKE values (PATH_TRAVERSAL) are words, not acronyms; only mixed-case input keeps short all-caps parts.
  const screaming = value === value.toUpperCase();

  return value
    .replace(/[-_./]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .split(" ")
    .map((part) => {
      if (!part) {
        return part;
      }

      if (!screaming && part === part.toUpperCase() && part.length <= 6) {
        return part;
      }

      if (acronymSet.has(part.toLowerCase())) {
        return part.toUpperCase();
      }

      return part.charAt(0).toUpperCase() + part.slice(1).toLowerCase();
    })
    .join(" ");
}

export function formatDateTime(value: string | null): string {
  if (!value) {
    return "Unknown time";
  }

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }

  return new Intl.DateTimeFormat("en-US", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

export function formatConfidence(value: number | null): string {
  if (value === null) {
    return "n/a";
  }

  return `${Math.round(value * 100)}%`;
}

export function shortenPath(filePath: string, keepSegments = 3): string {
  const normalized = filePath.replace(/\\/g, "/");
  const segments = normalized.split("/").filter(Boolean);

  if (segments.length <= keepSegments) {
    return normalized;
  }

  return `.../${segments.slice(-keepSegments).join("/")}`;
}

export function severityRank(severity: Severity): number {
  switch (severity) {
    case "critical":
      return 0;
    case "high":
      return 1;
    case "medium":
      return 2;
    case "low":
      return 3;
    case "info":
      return 4;
    default:
      return 5;
  }
}

export function triageRank(status: TriageStatus): number {
  switch (status) {
    case "confirmed":
      return 0;
    case "likely":
      return 1;
    case "needs-review":
      return 2;
    case "untriaged":
      return 3;
    case "suppressed":
      return 4;
    default:
      return 5;
  }
}

export function severityTone(severity: Severity): BadgeTone {
  switch (severity) {
    case "critical":
      return "critical";
    case "high":
      return "high";
    case "medium":
      return "medium";
    case "low":
    case "info":
      return "low";
    default:
      return "neutral";
  }
}

export function triageTone(status: TriageStatus): BadgeTone {
  switch (status) {
    case "confirmed":
      return "good";
    case "likely":
      return "teal";
    case "needs-review":
      return "warn";
    case "suppressed":
      return "muted";
    default:
      return "neutral";
  }
}

export function reviewerTone(
  disposition: ReviewerDisposition | undefined,
): BadgeTone {
  switch (disposition) {
    case "confirmed":
      return "good";
    case "needs-review":
      return "warn";
    case "suppressed":
    case "accepted-risk":
      return "muted";
    case "false-positive":
      return "neutral";
    default:
      return "neutral";
  }
}

export function reportKindTone(kind: ReportKind): BadgeTone {
  switch (kind) {
    case "workflow":
      return "teal";
    case "rich":
      return "good";
    case "triage":
      return "warn";
    case "legacy":
      return "muted";
    default:
      return "neutral";
  }
}

export function describeReportSource(sourcePath: string): ReportSourceDescriptor {
  const normalized = sourcePath.replace(/\\/g, "/").toLowerCase();

  if (normalized.startsWith("imported/")) {
    return {
      label: "Imported JSON",
      detail: "Ad hoc report imported into the dashboard",
      tone: "muted",
    };
  }

  if (normalized.startsWith("benchmark/")) {
    return {
      label: "Benchmark bundle",
      detail: "Reviewed benchmark corpus for thesis evaluation",
      tone: "teal",
    };
  }

  if (normalized.startsWith("manual_targets/")) {
    return {
      label: "Manual target",
      detail: "Hand-picked vulnerable sample used for product demo",
      tone: "good",
    };
  }

  if (normalized.startsWith("manual_smoke/")) {
    return {
      label: "Manual smoke",
      detail: "Quick CLI smoke run against a local sample",
      tone: "warn",
    };
  }

  if (normalized.startsWith("rule_review/") || normalized.startsWith("rule_review_smoke/")) {
    return {
      label: "Rule review",
      detail: "Reviewed scan bundle for rule QA and evidence checks",
      tone: "warn",
    };
  }

  if (normalized.startsWith("_workflow_smoke/")) {
    return {
      label: "Workflow smoke",
      detail: "Planner -> auditor -> skeptic -> judge smoke output",
      tone: "teal",
    };
  }

  if (normalized.startsWith("_triage_smoke/")) {
    return {
      label: "Triage smoke",
      detail: "Normalized triage schema smoke output",
      tone: "warn",
    };
  }

  return {
    label: "Workspace report",
    detail: "Normalized Aegis report discovered under reports/",
    tone: "neutral",
  };
}
