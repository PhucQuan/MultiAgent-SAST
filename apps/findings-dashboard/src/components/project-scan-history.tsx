"use client";

import type { BackendProject } from "@/lib/aegis-api";

interface ProjectScanHistoryProps {
  projects: BackendProject[];
  selectedProjectId: string | null;
  selectedScanId: string | null;
  loading: boolean;
  error: string | null;
  onSelectProject: (projectId: string) => void;
  onSelectScan: (scanId: string) => void;
}

export function ProjectScanHistory({
  projects,
  selectedProjectId,
  selectedScanId,
  loading,
  error,
  onSelectProject,
  onSelectScan,
}: ProjectScanHistoryProps) {
  const project = projects.find((item) => item.id === selectedProjectId) ?? null;

  const field = "h-9 min-w-0 rounded border border-input bg-surface px-2.5 text-[13px] text-foreground outline-none focus:border-primary disabled:opacity-60";
  return (
    <div>
      <div className="flex flex-wrap items-center gap-2">
        <select
          aria-label="Repository"
          value={selectedProjectId ?? ""}
          onChange={(event) => onSelectProject(event.target.value)}
          disabled={loading || projects.length === 0}
          className={`${field} max-w-[260px] font-medium`}
        >
          <option value="" disabled>{projects.length ? "Select a repository" : "No repositories scanned yet"}</option>
          {projects.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select>
        <select
          aria-label="Scan"
          value={selectedScanId ?? ""}
          onChange={(event) => onSelectScan(event.target.value)}
          disabled={loading || !project?.scans.length}
          className={`${field} max-w-[380px]`}
        >
          <option value="" disabled>{project?.scans.length ? "Select a scan" : "No scans"}</option>
          {project?.scans.map((scan, index) => (
            <option key={scan.scan_id} value={scan.scan_id}>
              {scan.started_at || "—"}
              {scan.status === "completed" ? ` · ${scan.total_findings ?? "—"} open` : ` · ${scan.status}`}
              {index === 0 ? " · latest" : ""}
            </option>
          ))}
        </select>
        {loading && <span className="text-[12px] text-muted-foreground">Loading history…</span>}
      </div>
      {error && <p role="alert" className="mt-2 text-[12.5px] text-[#d92d20]">Could not load scan history: {error}</p>}
    </div>
  );
}
