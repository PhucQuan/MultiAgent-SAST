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

  return (
    <section className="dashboard-card p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-[13.5px] font-semibold text-foreground">
            Project & Scan Selector
          </h2>
          <p className="mt-0.5 text-[12px] text-muted-foreground">
            Switch between monitored repositories and historical scan runs persisted in the database.
          </p>
        </div>
        {loading && (
          <span className="text-[12px] text-muted-foreground">Loading history…</span>
        )}
      </div>

      {error && (
        <p
          role="alert"
          className="mt-3 rounded border border-[#d92d20]/30 bg-[#d92d20]/8 px-3 py-2 text-[12.5px] text-[#d92d20]"
        >
          Could not load scan history: {error}
        </p>
      )}

      {!loading && !error && projects.length === 0 ? (
        <p className="mt-3 rounded border border-dashed border-border px-3 py-4 text-[12.5px] text-muted-foreground">
          No projects have been scanned yet. Start a scan to create the first project.
        </p>
      ) : (
        <div className="mt-3 grid gap-3 md:grid-cols-2">
          <label className="block text-[12px] font-medium text-foreground">
            Repository
            <select
              aria-label="Select project"
              value={selectedProjectId ?? ""}
              onChange={(event) => onSelectProject(event.target.value)}
              disabled={loading || projects.length === 0}
              className="mt-1.5 h-9 w-full rounded border border-input bg-surface px-2.5 text-[13px] font-normal text-foreground outline-none focus:border-primary"
            >
              <option value="" disabled>
                Select a repository
              </option>
              {projects.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name} · {item.scans.length} scan{item.scans.length === 1 ? "" : "s"}
                </option>
              ))}
            </select>
            {project && (
              <span className="mt-1.5 block font-mono text-[11px] font-normal text-muted-foreground">
                Last scanned: {project.last_scanned_at || "—"}
                {project.languages.length ? ` · ${project.languages.join(", ")}` : ""}
              </span>
            )}
          </label>

          <label className="block text-[12px] font-medium text-foreground">
            Scan Run
            <select
              aria-label="Select scan history"
              value={selectedScanId ?? ""}
              onChange={(event) => onSelectScan(event.target.value)}
              disabled={loading || !project?.scans.length}
              className="mt-1.5 h-9 w-full rounded border border-input bg-surface px-2.5 text-[13px] font-normal text-foreground outline-none focus:border-primary"
            >
              <option value="" disabled>
                {project?.scans.length ? "Select a scan" : "No scans for this repository"}
              </option>
              {project?.scans.map((scan, index) => (
                <option key={scan.scan_id} value={scan.scan_id}>
                  {scan.started_at || "—"} · {scan.status} · {scan.total_findings ?? "—"} findings
                  {index === 0 ? " (Latest)" : ""}
                </option>
              ))}
            </select>
          </label>
        </div>
      )}
    </section>
  );
}
