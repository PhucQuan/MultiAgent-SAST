/**
 * API client for interacting with the Aegis-SAST FastAPI backend (http://localhost:8000).
 */

export interface BackendScanConfig {
  enable_ai_verification?: boolean;
  max_analysis_depth?: number;
  rules_path?: string | null;
  append_rules_paths?: string[];
  exclude_dir_names?: string[];
  exclude_globs?: string[];
  scan_engine?: "deterministic" | "semgrep";
  rule_profile?: "auto" | "semgrep-oss" | "semgrep-oss-full";
}

export type BackendScanStatus = "queued" | "running" | "completed" | "failed";

export interface StartBackendScanRequest {
  path: string;
  repo_path?: string;
  language?: string;
  engines?: string[];
  ai_triage?: boolean;
  ai_triage_limit?: number;
  max_depth?: number;
  shannon_target?: string;
  agentgg_local_sast_only?: boolean;
  parallel_engines?: boolean;
  config?: BackendScanConfig;
}

export interface BackendScanJob {
  scan_id: string;
  status: BackendScanStatus;
  started_at: string;
  finished_at?: string | null;
  progress: Array<Record<string, unknown>>;
  result?: {
    summary: {
      target: string;
      files_scanned: number | null;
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
    engine_metadata?: { engine_results?: BackendEngineResult[] };
    triage_summary?: {
      enabled?: boolean; skipped?: boolean; reason?: string; total?: number; triaged?: number; llm_failed_count?: number;
      selection?: { available?: number; selected?: number; budget?: number };
      usage_summary?: { input_tokens?: number; output_tokens?: number; api_calls?: number; failed_calls?: number; usage_status?: string };
    };
  } | null;
  error?: string | null;
}

export interface BackendEngineResult {
  engine: string;
  status: string;
  findings_count?: number;
  duration_sec?: number;
  error?: string | null;
}

export interface BackendScanResult {
  scan_id: string;
  summary: {
    target: string;
    files_scanned: number | null;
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

const API_BASE_URL =
  process.env.NEXT_PUBLIC_AEGIS_API_URL || "http://localhost:8000";

/**
 * Start a new scan via the FastAPI backend.
 */
export async function startBackendScan(
  payload: StartBackendScanRequest,
): Promise<BackendScanJob> {
  const response = await fetch(`${API_BASE_URL}/api/v1/scan`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(
      `Failed to start backend scan (${response.status}): ${errorText}`,
    );
  }

  return (await response.json()) as BackendScanJob;
}

/**
 * Poll scan status and live progress events.
 */
export async function getBackendScanStatus(
  scanId: string,
): Promise<BackendScanJob> {
  const response = await fetch(`${API_BASE_URL}/api/v1/scan/${scanId}/status`, {
    cache: "no-store",
  });

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(
      `Failed to fetch scan status (${response.status}): ${errorText}`,
    );
  }

  return (await response.json()) as BackendScanJob;
}

/**
 * Retrieve completed scan findings, triage records, and summary.
 */
export async function getBackendScanResults(
  scanId: string,
): Promise<BackendScanResult> {
  const response = await fetch(
    `${API_BASE_URL}/api/v1/scan/${scanId}/results`,
    {
      cache: "no-store",
    },
  );

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(
      `Failed to fetch scan results (${response.status}): ${errorText}`,
    );
  }

  return (await response.json()) as BackendScanResult;
}

/**
 * Get download URL for standardized SARIF v2.1.0 report.
 */
export function getExportSarifUrl(scanId: string): string {
  return `${API_BASE_URL}/api/v1/scan/${scanId}/export/sarif`;
}

/**
 * Get download URL for Markdown summary report.
 */
export function getExportMarkdownUrl(scanId: string): string {
  return `${API_BASE_URL}/api/v1/scan/${scanId}/export/markdown`;
}

/**
 * Get download URL for Unified Diff patch document.
 */
export function getExportPatchUrl(scanId: string): string {
  return `${API_BASE_URL}/api/v1/scan/${scanId}/export/patch`;
}

/**
 * Persist reviewer disposition to backend memory.
 */
export async function syncReviewerDisposition(
  fingerprint: string,
  disposition: string,
  note?: string,
): Promise<void> {
  try {
    await fetch(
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
  } catch {
    // Graceful offline fallback
  }
}

