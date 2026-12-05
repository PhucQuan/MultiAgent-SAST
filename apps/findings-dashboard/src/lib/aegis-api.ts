import { requireScanId } from "./report-identity";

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

export type BackendScanStatus = "queued" | "running" | "completed" | "partial" | "failed";

export interface StartBackendScanRequest {
  path: string;
  project_id?: string;
  repo_path?: string;
  language?: string;
  config?: BackendScanConfig;
}

export interface BackendScanJob {
  scan_id: string;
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
    workflow_metadata?: Record<string, unknown>;
  } | null;
  error?: string | null;
}

export interface BackendScanResult {
  scan_id: string;
  project_id?: string;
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

export interface BackendProjectScan {
  scan_id: string;
  project_id: string;
  scan_name?: string;
  source_path?: string;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds?: number | null;
  status: BackendScanStatus;
  files_scanned: number | null;
  total_findings: number | null;
  by_severity: Record<string, number>;
  error: string | null;
}

export interface BackendProject {
  id: string;
  name: string;
  description?: string;
  path: string;
  source_path?: string;
  source_type?: string;
  primary_language?: string | null;
  created_at: string | null;
  last_scanned_at: string | null;
  total_findings?: number;
  open_findings?: number;
  fixed_findings?: number;
  by_severity?: Record<string, number>;
  languages: string[];
  scans: BackendProjectScan[];
}

export interface BackendScanRecord extends BackendProjectScan {
  project_name: string;
}

export interface BackendPage<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface BackendProjectPayload {
  name: string;
  source_path: string;
  source_type?: string;
  description?: string;
  primary_language?: string | null;
}

export interface BackendFinding {
  fingerprint: string;
  project_id: string;
  project_name: string;
  vulnerability_type: string;
  title: string;
  description: string;
  cwe_id: string | null;
  severity: string;
  confidence: number | null;
  file_path: string;
  line_number: number | null;
  status: "open" | "fixed" | "false_positive" | "accepted_risk";
  first_seen_at: string;
  last_seen_at: string;
  data_json?: string;
}

export interface BackendFindingDetail extends BackendFinding {
  data: Record<string, unknown>;
  evidence_history: Array<{
    scan_id: string;
    started_at: string;
    code_snippet: string | null;
    source_location: string | null;
    sink_location: string | null;
    taint_trace: string | null;
    agent_analysis: string | null;
    remediation_suggestion: string | null;
  }>;
  status_history: Array<{
    old_status: string | null;
    new_status: string;
    changed_at: string;
    note: string | null;
  }>;
}

export interface BackendDashboardOverview {
  total_projects: number;
  total_scans: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  fixed_findings: number;
  open_findings: number;
  severity_distribution: Record<string, number>;
  findings_trend: Array<{
    scan_id: string;
    project_id: string;
    new_findings: number;
    fixed_findings: number;
    existing_findings: number;
  }>;
  top_projects: Array<{
    id: string;
    name: string;
    open_findings: number;
    critical_count: number;
    high_count: number;
  }>;
  cwe_distribution: Array<{ cwe_id: string; count: number }>;
  scan_activity: Array<{ date: string; scans: number }>;
}

const API_BASE_URL =
  process.env.NEXT_PUBLIC_AEGIS_API_URL || "http://localhost:8000";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      signal: init?.signal ?? AbortSignal.timeout(30000),
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Network request failed.";
    throw new Error(`Aegis backend is unavailable: ${message}`);
  }

  if (!response.ok) {
    const errorText = await response.text();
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
  options: { enableAi: boolean; language: string; projectId?: string | null },
  onProgress?: (percent: number) => void,
): Promise<BackendScanJob> {
  return new Promise((resolve, reject) => {
    const form = new FormData();
    form.append("file", file);
    form.append("strategy", options.enableAi ? "S1" : "S0");
    form.append("language", options.language);
    if (options.projectId) form.append("project_id", options.projectId);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${API_BASE_URL}/api/v1/scan/upload`);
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

export async function createBackendProject(payload: BackendProjectPayload): Promise<BackendProject> {
  return requestJson<BackendProject>(`${API_BASE_URL}/api/v1/projects`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function updateBackendProject(
  projectId: string,
  payload: BackendProjectPayload,
): Promise<BackendProject> {
  return requestJson<BackendProject>(`${API_BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function deleteBackendProject(projectId: string): Promise<void> {
  await requestJson<{ deleted: boolean }>(`${API_BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}`, {
    method: "DELETE",
  });
}

export async function getBackendDashboardOverview(): Promise<BackendDashboardOverview> {
  return requestJson<BackendDashboardOverview>(`${API_BASE_URL}/api/v1/dashboard/overview`, {
    cache: "no-store",
  });
}

export async function listBackendScans(params: {
  project_id?: string;
  status?: string;
  search?: string;
  started_after?: string;
  started_before?: string;
  limit?: number;
  offset?: number;
} = {}): Promise<BackendPage<BackendScanRecord>> {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") query.set(key, String(value));
  }
  return requestJson<BackendPage<BackendScanRecord>>(`${API_BASE_URL}/api/v1/scans?${query}`, {
    cache: "no-store",
  });
}

export async function compareBackendScans(scanA: string, scanB: string): Promise<{
  new_findings: string[];
  reopened_findings: string[];
  fixed_findings: string[];
  persisting_findings: string[];
}> {
  const query = new URLSearchParams({ scan_a: scanA, scan_b: scanB });
  return requestJson(`${API_BASE_URL}/api/v1/scans/compare?${query}`, { cache: "no-store" });
}

export async function listBackendFindings(params: {
  project_id?: string;
  severity?: string;
  status?: string;
  search?: string;
  limit?: number;
  offset?: number;
} = {}): Promise<BackendPage<BackendFinding>> {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") query.set(key, String(value));
  }
  return requestJson<BackendPage<BackendFinding>>(`${API_BASE_URL}/api/v1/findings?${query}`, {
    cache: "no-store",
  });
}

export async function getBackendFinding(fingerprint: string): Promise<BackendFindingDetail> {
  return requestJson<BackendFindingDetail>(
    `${API_BASE_URL}/api/v1/findings/${encodeURIComponent(fingerprint)}`,
    { cache: "no-store" },
  );
}

export async function updateBackendFindingStatus(
  fingerprint: string,
  status: BackendFinding["status"],
  note?: string,
): Promise<BackendFindingDetail> {
  return requestJson<BackendFindingDetail>(
    `${API_BASE_URL}/api/v1/findings/${encodeURIComponent(fingerprint)}/status`,
    {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status, note }),
    },
  );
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

/**
 * Get download URL for Unified Diff patch document.
 */
export function getExportPatchUrl(scanId: string): string {
  const validScanId = encodeURIComponent(requireScanId(scanId));
  return `${API_BASE_URL}/api/v1/scan/${validScanId}/export/patch`;
}

/**
 * Persist reviewer disposition to backend memory.
 */
export async function syncReviewerDisposition(
  fingerprint: string,
  disposition: string,
  note?: string,
): Promise<void> {
    const response = await fetch(
      `${API_BASE_URL}/api/v1/findings/${encodeURIComponent(fingerprint)}/disposition`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          disposition,
          note,
          reviewer: "workbench-reviewer",
        }),
      },
    );
    if (!response.ok) throw new Error(`Reviewer sync failed (${response.status}).`);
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
  const response = await fetch(getExportSarifUrl(scanId), { signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw new Error(`SARIF export failed (${response.status}).`);
  const data = await response.json();
  if (data.version !== "2.1.0" || !Array.isArray(data.runs)) throw new Error("Invalid SARIF response.");
  return data;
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
