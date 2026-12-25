import { requireScanId } from "./report-identity";
import type { ReviewerDisposition } from "./report-types";

/**
 * API client for the Aegis-SAST FastAPI backend.
 *
 * Set NEXT_PUBLIC_AEGIS_API_URL for a deployed backend. The localhost value
 * is only a development default and is centralized here.
 */

export interface BackendScanConfig {
  enable_ai_verification?: boolean;
  max_analysis_depth?: number;
  rules_path?: string | null;
  append_rules_paths?: string[];
  exclude_dir_names?: string[];
  exclude_globs?: string[];
  scan_engine?: "deterministic" | "semgrep";
  rule_profile?:
    | "auto"
    | "semgrep-python-core4"
    | "semgrep-python-ssrf"
    | "semgrep-oss-full"
    | "semgrep-community-python";
  allow_deterministic_fallback?: boolean;
}

export type BackendScanStatus = "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";

export interface StartBackendScanRequest {
  path: string;
  repo_path?: string;
  language?: string;
  config?: BackendScanConfig;
}

export interface BackendScanJob {
  scan_id: string;
  cancel_requested?: boolean;
  project_id?: string;
  scanned_files?: string[];
  target_path?: string;
  target_type?: string;
  config?: BackendScanConfig;
  status: BackendScanStatus;
  started_at: string;
  finished_at?: string | null;
  progress: Array<Record<string, unknown>>;
  result?: {
    finding_counts?: {total:number;actionable:number;suppressed:number};
    summary: {
      target: string;
      files_scanned: number;
      total_vulnerabilities: number;
      by_severity: Record<string, number>;
      errors: string[];
      duration_seconds?: number;
    };
    ai: {
      requested?: boolean;
      enabled: boolean;
      error?: string | null;
    };
    /** "partial" khi có bộ dò không chạy được hoặc mọi lần gọi mô hình đều lỗi; lý do nằm trong reasons. */
    health?: ScanHealth;
    workflow_metadata?: Record<string, unknown>;
  } | null;
  error?: string | null;
}

export interface ScanHealth {
  status: "complete" | "partial";
  reasons: string[];
  detectors?: { ran: string[]; failed: Record<string, string> };
  triage?: { strategy?: string; total?: number; rule_decided?: number; model_calls_ok?: number; errors?: number };
}

export interface BackendScanResult {
  scan_id: string;
  project_id?: string;
  project_name?: string;
  started_at?: string;
  finished_at?: string | null;
  scanned_files?: string[];
  summary: {
    target: string;
    files_scanned: number;
    total_vulnerabilities: number;
    by_severity: Record<string, number>;
    errors: string[];
    duration_seconds?: number;
  };
  findings: unknown[];
  comparison?: ScanComparison;
  gate?: GateResult;
  evidence_bundles?: unknown[];
  triage_records: unknown[];
  repo_profile: Record<string, unknown>;
  workflow_metadata: Record<string, unknown>;
  engine_metadata?: Record<string, unknown>;
  ai: {
    requested?: boolean;
    enabled: boolean;
    error?: string | null;
  };
}

export interface ScanInsights {
  top_cwe: Array<[string, number]>;
  top_files: Array<{ path: string; count: number; severity: string }>;
  languages: Record<string, number>;
}

export interface GatePolicy {
  enabled: boolean;
  min_severity: "critical" | "high" | "medium" | "low";
  scope: "new" | "all";
  max_findings: number;
  block_undecided: boolean;
}

export type GateStatus = "passed" | "failed" | "review" | "incomplete" | "off";

export interface GateResult {
  status: GateStatus;
  scope: "new" | "all";
  policy: GatePolicy;
  blocking: number;
  undecided: number;
  reasons: string[];
  blocking_ids?: string[];
}

export interface ScanComparison {
  new: number;
  reopened: number;
  recurring: number;
  /** Open in the baseline, absent now. Only call them fixed when comparable is true. */
  gone: number;
  dismissed_since: number;
  baseline_scan_id: string | null;
  baseline_at: string | null;
  /** Same engine commit, model and settings in both scans. */
  comparable: boolean;
  gone_findings?: Array<{ fp: string; sev: string; cwe: string; file: string; line: number | null; rule: string }>;
}

export interface BackendProjectScan {
  hotspots?: number | null;
  actionable?: number | null;
  undecided?: number | null;
  resolved?: number | null;
  comparison?: ScanComparison | null;
  gate?: GateResult | null;
  started_by?: string | null;
  phase?: string | null;
  last_event_at?: string | null;
  cancel_requested?: boolean;
  warning_count?: number;
  language?: string | null;
  git_branch?: string | null;
  max_analysis_depth?: number | null;
  ai_requested?: boolean | null;
  by_triage?: Record<string, number>;
  insights?: ScanInsights | null;
  scan_id: string;
  project_id: string;
  started_at: string | null;
  finished_at: string | null;
  status: BackendScanStatus;
  files_scanned: number | null;
  total_findings: number | null;
  by_severity: Record<string, number>;
  error: string | null;
}

export interface BackendProject {
  id: string;
  name: string;
  path: string;
  created_at: string | null;
  last_scanned_at: string | null;
  languages: string[];
  gate_policy?: GatePolicy;
  scans: BackendProjectScan[];
}

const API_BASE_URL =
  process.env.NEXT_PUBLIC_AEGIS_API_URL || "http://localhost:8000";

export const AUTH_REQUIRED_EVENT = "aegis:auth-required";

/** The session cookie is httpOnly, so every call must send credentials; a 401 brings the sign-in screen back. */
async function apiFetch(url: string, init?: RequestInit): Promise<Response> {
  const response = await fetch(url, { ...init, credentials: "include" });
  if (response.status === 401 && typeof window !== "undefined") {
    window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT));
  }
  return response;
}

/** FastAPI puts the readable reason in "detail"; show that instead of raw JSON. */
function errorDetail(text: string): string {
  try {
    const detail = (JSON.parse(text) as { detail?: unknown }).detail;
    if (typeof detail === "string") return detail;
  } catch {
    // not JSON
  }
  return text;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await apiFetch(url, {
      ...init,
      signal: init?.signal ?? AbortSignal.timeout(30000),
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Network request failed.";
    throw new Error(`Aegis backend is unavailable: ${message}`);
  }

  if (!response.ok) {
    const errorText = errorDetail(await response.text());
    throw new Error(`Aegis backend request failed (${response.status}): ${errorText}`);
  }

  try {
    return (await response.json()) as T;
  } catch {
    throw new Error("Aegis backend returned invalid JSON.");
  }
}

/**
 * Start a new scan via the FastAPI backend.
 */
export async function startBackendScan(
  payload: StartBackendScanRequest,
): Promise<BackendScanJob> {
  return requestJson<BackendScanJob>(`${API_BASE_URL}/api/v1/scan`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}

/**
 * Upload a zip of source code and start a scan. Uses XMLHttpRequest because fetch cannot report upload progress.
 */
export function startBackendUploadScan(
  file: File,
  options: { enableAi: boolean; language: string; maxAnalysisDepth?: number },
  onProgress?: (percent: number) => void,
): Promise<BackendScanJob> {
  return new Promise((resolve, reject) => {
    const form = new FormData();
    form.append("file", file);
    form.append("strategy", options.enableAi ? "S1" : "S0");
    form.append("language", options.language);
    if (options.maxAnalysisDepth !== undefined) {
      form.append("max_analysis_depth", String(options.maxAnalysisDepth));
    }
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${API_BASE_URL}/api/v1/scan/upload`);
    xhr.withCredentials = true;
    xhr.timeout = 600000;
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) onProgress?.(Math.round((event.loaded / event.total) * 100));
    };
    xhr.onerror = () => reject(new Error("Aegis backend is unavailable. Start it with: python -m aegis serve"));
    xhr.ontimeout = () => reject(new Error("The upload timed out."));
    xhr.onload = () => {
      let body: { detail?: unknown } & Partial<BackendScanJob> = {};
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        // fall through to the status check
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(body as BackendScanJob);
      } else {
        reject(new Error(typeof body.detail === "string" ? body.detail : `Upload failed (${xhr.status}).`));
      }
    };
    xhr.send(form);
  });
}

export interface StartSnippetScanRequest {
  code: string;
  filename: string;
  project_name?: string;
  language?: string;
  strategy?: "S0" | "S1";
  enable_ai_verification?: boolean;
  max_analysis_depth?: number;
}

/**
 * Scan a pasted source code snippet directly without zipping.
 */
export async function startBackendSnippetScan(
  payload: StartSnippetScanRequest,
): Promise<BackendScanJob> {
  return requestJson<BackendScanJob>(`${API_BASE_URL}/api/v1/scan/snippet`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export interface StartGitScanRequest {
  repo_url: string;
  branch?: string;
  language?: string;
  strategy?: "S0" | "S1";
  enable_ai_verification?: boolean;
  max_analysis_depth?: number;
}

/**
 * Shallow-clone a public https:// Git repository and start a scan.
 */
export async function startBackendGitScan(
  payload: StartGitScanRequest,
): Promise<BackendScanJob> {
  return requestJson<BackendScanJob>(`${API_BASE_URL}/api/v1/scan/git`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(90000),
  });
}

/**
 * Delete a completed/failed scan from backend history.
 */
export async function deleteBackendScan(scanId: string): Promise<void> {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  await requestJson<{ ok: boolean }>(`${API_BASE_URL}/api/v1/scan/${validScanId}`, {
    method: "DELETE",
  });
}

/**
 * Delete a project and all its saved scans from backend history.
 */
export async function deleteBackendProject(projectId: string): Promise<void> {
  if (!/^project_[0-9a-f]{24}$/.test(projectId)) {
    throw new Error("A valid project ID is required.");
  }
  await requestJson<{ ok: boolean }>(
    `${API_BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}`,
    { method: "DELETE" },
  );
}

/**
 * Return SSE stream URL for live scan progress.
 */
export function getBackendScanStreamUrl(scanId: string): string {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return `${API_BASE_URL}/api/v1/scan/${validScanId}/stream`;
}

/**
 * Request cancellation of a running/queued scan.
 */
export async function cancelBackendScan(scanId: string): Promise<BackendScanJob> {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return requestJson<BackendScanJob>(`${API_BASE_URL}/api/v1/scan/${validScanId}/cancel`, {
    method: "POST",
  });
}

export interface RemediationPatchRecord {
  id: string;
  scan_id: string;
  finding_id: string;
  fingerprint: string;
  file_path: string;
  cwe_id: string;
  title: string;
  unified_diff: string;
  explanation: string;
  generator: "ai" | "deterministic" | string;
  verification_status: "passed" | "failed" | "pending" | string;
  verification_log: {
    passed?: boolean;
    syntax_ok?: boolean;
    security_check_ok?: boolean;
    details?: string[];
  };
  git_branch: string | null;
  commit_sha: string | null;
  pr_url: string | null;
  status: string;
  created_at: string;
  updated_at: string;
}

/**
 * Ask the AI Remediation Agent to generate and verify a unified diff patch for a finding.
 */
export async function generateFindingFix(
  scanId: string,
  findingId: string,
): Promise<RemediationPatchRecord> {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return requestJson<RemediationPatchRecord>(
    `${API_BASE_URL}/api/v1/scan/${validScanId}/findings/${encodeURIComponent(findingId)}/fix`,
    {
      method: "POST",
      signal: AbortSignal.timeout(120000),
    },
  );
}

/**
 * List saved remediation patches for a scan.
 */
export async function listScanPatches(scanId: string): Promise<RemediationPatchRecord[]> {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  const res = await requestJson<{ patches: RemediationPatchRecord[] }>(
    `${API_BASE_URL}/api/v1/scan/${validScanId}/patches`,
    { cache: "no-store" },
  );
  return res.patches;
}

/**
 * List recent AI remediation patches across all scans (for the CI/CD Approval Queue).
 */
export async function listAllPatches(limit = 50): Promise<RemediationPatchRecord[]> {
  const res = await requestJson<{ patches: RemediationPatchRecord[] }>(
    `${API_BASE_URL}/api/v1/patches?limit=${limit}`,
    { cache: "no-store" },
  );
  return res.patches;
}

export interface FixJobState {
  job_id: string;
  scan_id: string;
  status: "queued" | "running" | "completed" | "failed";
  total: number;
  processed: number;
  current_file: string;
  generated: RemediationPatchRecord[];
  skipped: { finding_id?: string; file?: string; reason?: string }[];
  started_at: string;
  finished_at: string | null;
  error: string | null;
}

/**
 * Launch a parallel background AI Remediation job to fix ALL matching actionable findings in a scan.
 */
export async function generateBatchFixes(
  scanId: string,
  options: {
    limit?: number | null;
    min_severity?: "all" | "critical" | "high" | "medium";
    only_confirmed?: boolean;
  } = {},
): Promise<FixJobState> {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return requestJson<FixJobState>(`${API_BASE_URL}/api/v1/scan/${validScanId}/auto-fix-batch`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(options),
  });
}

/**
 * Poll progress of a running background AI Auto-Fix job.
 */
export async function getFixJob(jobId: string): Promise<FixJobState> {
  return requestJson<FixJobState>(
    `${API_BASE_URL}/api/v1/fix-jobs/${encodeURIComponent(jobId)}`,
    { cache: "no-store" },
  );
}

/**
 * Apply a verified patch onto a dedicated aegis-fix/* Git branch, commit, and optionally push & open a PR.
 */
export async function applyPatchToGit(
  patchId: string,
  options: { push?: boolean; open_pr?: boolean; branch_name?: string } = {},
): Promise<RemediationPatchRecord & { git?: Record<string, unknown> }> {
  return requestJson<RemediationPatchRecord & { git?: Record<string, unknown> }>(
    `${API_BASE_URL}/api/v1/patches/${encodeURIComponent(patchId)}/apply`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(options),
      signal: AbortSignal.timeout(60000),
    },
  );
}

/**
 * Fetch ready-to-use GitHub Actions workflow YAML from the backend.
 */
export async function getCiWorkflowTemplate(): Promise<{
  provider: string;
  filename: string;
  content: string;
}> {
  return requestJson<{ provider: string; filename: string; content: string }>(
    `${API_BASE_URL}/api/v1/ci/workflow-template`,
    { cache: "no-store" },
  );
}

export interface CiIntegrationRecord {
  id: string;
  project_id: string;
  provider: "github" | "gitlab" | string;
  repo_full_name: string;
  auto_fix_enabled: boolean;
  auto_fix_min_severity: "critical" | "high" | "medium" | string;
  auto_open_pr: boolean;
  created_at: string;
}

export async function listCiIntegrations(): Promise<{
  integrations: CiIntegrationRecord[];
  webhook_secret_configured: boolean;
  github_token_configured: boolean;
}> {
  return requestJson(`${API_BASE_URL}/api/v1/ci/integrations`, { cache: "no-store" });
}

export async function saveCiIntegration(payload: {
  project_id: string;
  provider: "github" | "gitlab";
  repo_full_name: string;
  auto_fix_enabled: boolean;
  auto_fix_min_severity: "critical" | "high" | "medium";
  auto_open_pr: boolean;
}): Promise<CiIntegrationRecord> {
  return requestJson<CiIntegrationRecord>(`${API_BASE_URL}/api/v1/ci/integrations`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function updateCiIntegration(
  integrationId: string,
  payload: {
    auto_fix_enabled?: boolean;
    auto_open_pr?: boolean;
    auto_fix_min_severity?: "critical" | "high" | "medium";
  },
): Promise<CiIntegrationRecord> {
  return requestJson<CiIntegrationRecord>(
    `${API_BASE_URL}/api/v1/ci/integrations/${encodeURIComponent(integrationId)}`,
    {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    },
  );
}

export async function testCiIntegration(integrationId: string): Promise<{
  ok: boolean;
  repo: string;
  provider: string;
  checks: Record<string, boolean>;
  message: string;
}> {
  return requestJson(
    `${API_BASE_URL}/api/v1/ci/integrations/${encodeURIComponent(integrationId)}/test`,
    { method: "POST" },
  );
}

export async function triggerCiScan(integrationId: string): Promise<BackendScanJob> {
  return requestJson<BackendScanJob>(
    `${API_BASE_URL}/api/v1/ci/integrations/${encodeURIComponent(integrationId)}/scan`,
    { method: "POST", signal: AbortSignal.timeout(90000) },
  );
}

export async function deleteCiIntegration(integrationId: string): Promise<void> {
  await requestJson<{ ok: boolean }>(
    `${API_BASE_URL}/api/v1/ci/integrations/${encodeURIComponent(integrationId)}`,
    { method: "DELETE" },
  );
}

export interface AdminUserRecord {
  id: string;
  name: string;
  email: string;
  role: "admin" | "analyst" | "developer" | "viewer" | string;
  status: "active" | "suspended" | string;
  created_at: string;
  last_active_at: string;
}

export interface AdminTokenRecord {
  id: string;
  name: string;
  prefix: string;
  scopes: string;
  created_by: string;
  created_at: string;
  revoked: boolean;
  secret?: string;
}

export interface AuditLogRecord {
  id: string;
  actor: string;
  action: string;
  resource: string;
  detail: string;
  created_at: string;
}

export async function listAdminUsers(): Promise<AdminUserRecord[]> {
  const res = await requestJson<{ users: AdminUserRecord[] }>(
    `${API_BASE_URL}/api/v1/admin/users`,
    { cache: "no-store" },
  );
  return res.users;
}

export async function createAdminUser(payload: {
  name: string;
  email: string;
  role: string;
}): Promise<AdminUserRecord> {
  return requestJson<AdminUserRecord>(`${API_BASE_URL}/api/v1/admin/users`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function updateAdminUser(
  userId: string,
  payload: { role?: string; status?: string },
): Promise<AdminUserRecord> {
  return requestJson<AdminUserRecord>(
    `${API_BASE_URL}/api/v1/admin/users/${encodeURIComponent(userId)}`,
    {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    },
  );
}

export async function deleteAdminUser(userId: string): Promise<void> {
  await requestJson<{ ok: boolean }>(
    `${API_BASE_URL}/api/v1/admin/users/${encodeURIComponent(userId)}`,
    { method: "DELETE" },
  );
}

export async function listAdminTokens(): Promise<AdminTokenRecord[]> {
  const res = await requestJson<{ tokens: AdminTokenRecord[] }>(
    `${API_BASE_URL}/api/v1/admin/tokens`,
    { cache: "no-store" },
  );
  return res.tokens;
}

export async function createAdminToken(payload: {
  name: string;
  scopes: string;
}): Promise<AdminTokenRecord> {
  return requestJson<AdminTokenRecord>(`${API_BASE_URL}/api/v1/admin/tokens`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function revokeAdminToken(tokenId: string): Promise<void> {
  await requestJson<{ ok: boolean }>(
    `${API_BASE_URL}/api/v1/admin/tokens/${encodeURIComponent(tokenId)}`,
    { method: "DELETE" },
  );
}

export async function listAdminAuditLogs(): Promise<AuditLogRecord[]> {
  const res = await requestJson<{ logs: AuditLogRecord[] }>(
    `${API_BASE_URL}/api/v1/admin/audit-logs`,
    { cache: "no-store" },
  );
  return res.logs;
}

export interface AutonomousAgentStep {
  seq: number;
  agent: "goals" | "planner" | "worker" | "graph" | "stop" | "reporter" | string;
  action: string;
  message: string;
  level: "info" | "success" | "warning" | "error" | string;
  timestamp: string;
  data?: Record<string, unknown>;
}

export interface AutonomousGraphState {
  target: string;
  objective: string;
  revision: number;
  counts: {
    goals: number;
    goals_met: number;
    assets: number;
    facts: number;
    intents: number;
    findings: number;
    confirmed: number;
    suppressed: number;
    patches: number;
    nodes?: number;
    edges?: number;
  };
  graph?: { nodes: KgNode[]; edges: KgEdge[]; truncated?: boolean };
  coverage?: { counts: Record<string, number>; rows: CoverageRow[] };
  lineage?: { nodes: KgNode[]; edges: KgEdge[] };
  todo?: Array<{ text: string; status: "pending" | "done" | string }>;
  goals: Array<{ id: string; title: string; cwe_focus: string[]; status: string; evidence: string }>;
  assets: Array<{ kind: string; name: string; path: string; line?: number }>;
  facts: Array<{ category: string; summary: string; file?: string | null; line?: number | null }>;
  intents: Array<{
    id: string;
    kind: string;
    description: string;
    status: string;
    worker: string;
    result_summary: string;
    decided_by?: "rules" | "llm" | string;
    rationale?: string;
  }>;
}

export interface KgNode {
  id: string;
  kind: "file" | "function" | "sink" | "finding" | "dependency" | string;
  label: string;
  entry?: string | null;
  severity?: string;
  status?: string;
  cwe?: string;
  file?: string;
  line?: number;
}

export interface KgEdge {
  src: string;
  dst: string;
  kind: "contains" | "calls" | "reaches" | "has_sink" | "flags" | string;
  hops?: number;
  tainted?: boolean;
}

export interface CoverageRow {
  surface: string;
  risk_area: string;
  outcome: "reported" | "no_issue_found" | "ruled_out" | "not_applicable" | "needs_follow_up" | string;
  evidence: string;
  source: "static_trace" | "investigator" | string;
  updated: string;
}

export interface AutonomousChatTurn {
  role: "user" | "assistant";
  content: string;
  ts: string;
  resumed?: boolean;
  directive?: string | null;
}

export interface AutonomousRunState {
  run_id: string;
  status: "queued" | "running" | "completed" | "failed" | "stopped" | string;
  prompt: string;
  target: string;
  target_name: string;
  enable_ai: boolean;
  auto_fix: boolean;
  started_at: string;
  finished_at: string | null;
  steps: AutonomousAgentStep[];
  chat?: AutonomousChatTurn[];
  graph: AutonomousGraphState | null;
  report: {
    summary: {
      target: string;
      actionable: number;
      suppressed: number;
      by_severity: Record<string, number>;
      patches: number;
      duration_seconds: number;
    };
    findings: Array<{
      id: string;
      file: string;
      line: number;
      cwe: string;
      type: string;
      severity: string;
      message: string;
      triage_status: string;
      confidence?: number | null;
      explanation?: string;
      recommendation?: string;
      engine?: string;
    }>;
    patches: Array<{
      finding_id: string;
      file_path: string;
      cwe?: string;
      unified_diff: string;
      explanation: string;
      verification: { passed: boolean; syntax_ok: boolean; security_check_ok: boolean };
    }>;
    markdown: string;
  } | null;
  error: string | null;
}

export interface SkillPackSummary {
  id: string;
  label: string;
  count: number;
}

export interface SkillRegistryResponse {
  total: number;
  packs: SkillPackSummary[];
  skills: Array<{
    id: string;
    name: string;
    pack: string;
    pack_label: string;
    description: string;
    path: string;
    tags: string[];
  }>;
}

export async function listBackendSkills(): Promise<SkillRegistryResponse> {
  return requestJson<SkillRegistryResponse>(`${API_BASE_URL}/api/v1/skills`, {
    cache: "no-store",
  });
}

/** Chat với một lượt chạy đã có; nếu người dùng muốn tìm tiếp, server chạy tiếp chính lượt đó (resumed = true). */
export async function sendAutonomousMessage(
  runId: string,
  message: string,
): Promise<{ reply: string; resumed: boolean; directive: string | null; chat: AutonomousChatTurn[]; status: string }> {
  return requestJson(`${API_BASE_URL}/api/v1/autonomous/runs/${encodeURIComponent(runId)}/messages`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message }),
  });
}

export async function startAutonomousRun(payload: {
  prompt: string;
  path?: string;
  project_id?: string;
  enable_ai?: boolean;
  auto_fix?: boolean;
  skill_packs?: string[];
}): Promise<AutonomousRunState> {
  return requestJson<AutonomousRunState>(`${API_BASE_URL}/api/v1/autonomous/runs`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function startAutonomousUploadRun(payload: {
  file: File;
  prompt: string;
  enable_ai?: boolean;
  auto_fix?: boolean;
  skill_packs?: string[];
}): Promise<AutonomousRunState> {
  const form = new FormData();
  form.append("file", payload.file);
  form.append("prompt", payload.prompt);
  form.append("enable_ai", String(payload.enable_ai ?? true));
  form.append("auto_fix", String(payload.auto_fix ?? true));
  if (payload.skill_packs?.length) {
    form.append("skill_packs", payload.skill_packs.join(","));
  }
  return requestJson<AutonomousRunState>(`${API_BASE_URL}/api/v1/autonomous/runs/upload`, {
    method: "POST",
    body: form,
    signal: AbortSignal.timeout(120000),
  });
}

export function getAutonomousStreamUrl(runId: string): string {
  return `${API_BASE_URL}/api/v1/autonomous/runs/${encodeURIComponent(runId)}/stream`;
}

export interface AutonomousRunSummary {
  run_id: string;
  status: string;
  prompt: string;
  target_name: string;
  started_at: string;
  finished_at: string | null;
  findings: number | null;
}

export async function listAutonomousRuns(): Promise<{ runs: AutonomousRunSummary[] }> {
  return requestJson<{ runs: AutonomousRunSummary[] }>(
    `${API_BASE_URL}/api/v1/autonomous/runs`,
    { cache: "no-store" },
  );
}

export async function getAutonomousRun(runId: string): Promise<AutonomousRunState> {
  return requestJson<AutonomousRunState>(
    `${API_BASE_URL}/api/v1/autonomous/runs/${encodeURIComponent(runId)}`,
    { cache: "no-store" },
  );
}

export async function stopAutonomousRun(runId: string): Promise<void> {
  await requestJson<{ ok: boolean }>(
    `${API_BASE_URL}/api/v1/autonomous/runs/${encodeURIComponent(runId)}/stop`,
    { method: "POST" },
  );
}

/**
 * Poll scan status and live progress events.
 */
export async function getBackendScanStatus(
  scanId: string,
): Promise<BackendScanJob> {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return requestJson<BackendScanJob>(`${API_BASE_URL}/api/v1/scan/${validScanId}/status`, {
    cache: "no-store",
  });
}

/**
 * Retrieve completed scan findings, triage records, and summary.
 */
export async function getBackendScanResults(
  scanId: string,
): Promise<BackendScanResult> {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return requestJson<BackendScanResult>(
    `${API_BASE_URL}/api/v1/scan/${validScanId}/results`,
    {
      cache: "no-store",
    },
  );
}

export interface BackendStatus {
  status: string;
  engine: string;
  languages: string[];
  ai?: { configured: boolean; model: string | null };
}

/** Hỏi backend còn sống không; dùng cho chỉ báo trạng thái ở thanh bên. */
export async function getBackendStatus(): Promise<BackendStatus> {
  return requestJson<BackendStatus>(`${API_BASE_URL}/api/v1/status`, {
    cache: "no-store",
    signal: AbortSignal.timeout(4000),
  });
}

export async function listBackendProjects(): Promise<BackendProject[]> {
  const response = await requestJson<{ projects: BackendProject[] }>(
    `${API_BASE_URL}/api/v1/projects`,
    { cache: "no-store" },
  );
  return response.projects;
}

export async function listBackendProjectScans(
  projectId: string,
): Promise<BackendProjectScan[]> {
  if (!/^project_[0-9a-f]{24}$/.test(projectId)) {
    throw new Error("A valid project ID is required.");
  }
  const response = await requestJson<{ scans: BackendProjectScan[] }>(
    `${API_BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}/scans`,
    { cache: "no-store" },
  );
  return response.scans;
}

/**
 * Get download URL for standardized SARIF v2.1.0 report.
 */
export function getExportSarifUrl(scanId: string): string {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return `${API_BASE_URL}/api/v1/scan/${validScanId}/export/sarif`;
}

/**
 * Get download URL for Markdown summary report.
 */
export function getExportMarkdownUrl(scanId: string): string {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return `${API_BASE_URL}/api/v1/scan/${validScanId}/export/markdown`;
}

export function getExportJsonUrl(scanId: string): string {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return `${API_BASE_URL}/api/v1/scan/${validScanId}/export/json`;
}

/**
 * Get download URL for Unified Diff patch document.
 */
export function getExportPatchUrl(scanId: string): string {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return `${API_BASE_URL}/api/v1/scan/${validScanId}/export/patch`;
}

export interface ReviewDecision {
  disposition: ReviewerDisposition | "reopen";
  reason?: string;
  note?: string;
  /** YYYY-MM-DD; required when accepting a risk. */
  expiresAt?: string;
}

/** Save one reviewer decision for one or more findings. The backend recounts, re-evaluates the gate and logs it. */
export async function saveReviewDecision(fingerprints: string[], decision: ReviewDecision): Promise<void> {
  const body = {
    disposition: decision.disposition.replaceAll("-", "_"),
    reason: decision.reason || undefined,
    note: decision.note?.trim() || undefined,
    expires_at: decision.expiresAt || undefined,
  };
  const single = fingerprints.length === 1;
  const path = single ? `${encodeURIComponent(fingerprints[0])}/disposition` : "bulk-disposition";
  await requestJson(`${API_BASE_URL}/api/v1/findings/${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(single ? body : { ...body, fingerprints }),
  });
}

export interface ReviewEvent {
  disposition: string;
  reason: string | null;
  note: string | null;
  reviewer: string;
  expires_at: string | null;
  at: string;
}

export async function getReviewHistory(fingerprint: string): Promise<ReviewEvent[]> {
  const data = await requestJson<{ events: ReviewEvent[] }>(
    `${API_BASE_URL}/api/v1/findings/${encodeURIComponent(fingerprint)}/history`,
    { cache: "no-store" },
  );
  return data.events;
}

export async function saveGatePolicy(projectId: string, policy: GatePolicy): Promise<BackendProject> {
  return requestJson<BackendProject>(`${API_BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}/gate`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(policy),
  });
}

export interface SessionInfo {
  auth_required: boolean;
  user: { id: string; name: string; email: string; role: string } | null;
}

export async function getSession(): Promise<SessionInfo> {
  return requestJson<SessionInfo>(`${API_BASE_URL}/api/v1/auth/me`, { cache: "no-store" });
}

export async function signIn(key: string): Promise<SessionInfo> {
  const response = await fetch(`${API_BASE_URL}/api/v1/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ key }),
  });
  if (!response.ok) throw new Error(errorDetail(await response.text()));
  return (await response.json()) as SessionInfo;
}

export async function signOut(): Promise<void> {
  await requestJson(`${API_BASE_URL}/api/v1/auth/logout`, { method: "POST" });
}

/** Issue a new sign-in key for a member. It is shown once and replaces their earlier key. */
export async function createAccessKey(userId: string): Promise<string> {
  const data = await requestJson<{ secret: string }>(
    `${API_BASE_URL}/api/v1/admin/users/${encodeURIComponent(userId)}/access-key`,
    { method: "POST" },
  );
  return data.secret;
}

export async function getWorkspaceReport(sourcePath: string): Promise<unknown> {
  const response = await fetch(`/api/reports?path=${encodeURIComponent(sourcePath)}`, {
    cache: "no-store", signal: AbortSignal.timeout(30000),
  });
  if (!response.ok) throw new Error(`Unable to load report (${response.status}).`);
  const data = await response.json();
  if (!data.report || !Array.isArray(data.report.findings)) throw new Error("Invalid report response.");
  return data;
}

export async function getBackendSarif(scanId: string): Promise<unknown> {
  const response = await apiFetch(getExportSarifUrl(scanId), { signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw new Error(`SARIF export failed (${response.status}).`);
  const data = await response.json();
  if (data.version !== "2.1.0" || !Array.isArray(data.runs)) throw new Error("Invalid SARIF response.");
  return data;
}

export async function listBackendScans(): Promise<BackendScanJob[]> {
  return requestJson<BackendScanJob[]>(`${API_BASE_URL}/api/v1/scans`, {
    cache: "no-store",
  });
}

export interface CopilotCitation {
  ref: string;
  finding_id: string;
  severity: string;
  cwe: string;
  file: string;
  line: number | null;
  title: string;
}

export interface CopilotReply {
  reply: string;
  citations: CopilotCitation[];
  suggestions: string[];
  mode: "ai" | "local";
  language: "en" | "vi";
  note: string | null;
}

/** Ask the Copilot a question about a completed scan (and optionally the finding the user has open). */
export async function askCopilot(payload: {
  message: string;
  scan_id: string | null;
  finding_id: string | null;
  history: Array<{ role: "user" | "assistant"; content: string }>;
  mode?: "auto" | "local" | "ai";
}): Promise<CopilotReply> {
  return requestJson<CopilotReply>(`${API_BASE_URL}/api/v1/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(120000),
  });
}

// ------------------------------------------------------------- evaluate mode

export type EvaluationLabelValue = "tp" | "fp" | "unsure";
export type EvaluationAnnotator = "A" | "B";

export interface EvaluationRate {
  labelled: number;
  decided: number;
  tp: number;
  unsure: number;
  rate: number | null;
  ci: [number, number] | null;
}

export interface EvaluationMetrics {
  sizes: { open: number; dismissed: number };
  progress: Record<EvaluationAnnotator, { open: number; dismissed: number }>;
  pairs: number;
  kappa: number | null;
  /** A count until both annotators finish, then the fingerprints they disagree on. */
  disagreements: number | string[];
  open_precision: EvaluationRate;
  dismissed_tp_rate: EvaluationRate;
  dismissed_total: number;
  estimated_real_bugs_dismissed: { point: number; ci: [number, number] } | null;
}

export interface EvaluationState {
  scan_id: string;
  sample: { fingerprint: string; stratum: "open" | "dismissed" }[] | null;
  created_at?: string;
  seed?: number;
  dismissed_size?: number;
  labels?: Record<string, EvaluationLabelValue>;
  both_finished?: boolean;
  metrics?: EvaluationMetrics;
  all_labels?: Record<EvaluationAnnotator, Record<string, EvaluationLabelValue>> | null;
}

const evaluationUrl = (scanId: string) => `${API_BASE_URL}/api/v1/scan/${encodeURIComponent(scanId)}/evaluation`;

export async function getEvaluation(scanId: string, annotator: EvaluationAnnotator): Promise<EvaluationState> {
  return requestJson<EvaluationState>(`${evaluationUrl(scanId)}?annotator=${annotator}`);
}

export async function createEvaluation(
  scanId: string,
  payload: { dismissed_size: number; seed: number; reset?: boolean },
): Promise<EvaluationState> {
  return requestJson<EvaluationState>(evaluationUrl(scanId), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function labelEvaluation(
  scanId: string,
  annotator: EvaluationAnnotator,
  fingerprint: string,
  label: EvaluationLabelValue | null,
): Promise<EvaluationState> {
  return requestJson<EvaluationState>(`${evaluationUrl(scanId)}/labels`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ annotator, fingerprint, label }),
  });
}
