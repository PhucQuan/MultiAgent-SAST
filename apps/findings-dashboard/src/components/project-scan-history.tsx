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
          <h2 className="text-sm font-semibold text-[#252a33]">Project scan history</h2>
          <p className="mt-1 text-[11px] text-[#818793]">
            Saved by the backend and available after refresh or restart.
          </p>
        </div>
        {loading && <span className="text-[11px] text-[#818793]">Loading history…</span>}
      </div>

      {error && (
        <p role="alert" className="mt-3 rounded-md bg-rose-50 px-3 py-2 text-xs text-rose-700">
          Could not load scan history: {error}
        </p>
      )}

      {!loading && !error && projects.length === 0 ? (
        <p className="mt-3 rounded-md border border-dashed border-[#dfe2e7] px-3 py-4 text-xs text-[#818793]">
          No projects have been scanned yet. Start a scan to create the first project.
        </p>
      ) : (
        <div className="mt-3 grid gap-3 md:grid-cols-2">
          <label className="block text-[11px] font-semibold text-[#535a66]">
            Project
            <select
              aria-label="Select project"
              value={selectedProjectId ?? ""}
              onChange={(event) => onSelectProject(event.target.value)}
              disabled={loading || projects.length === 0}
              className="mt-1.5 h-9 w-full rounded-md border border-[#dfe2e7] bg-white px-2.5 text-xs font-normal text-[#343a45]"
            >
              <option value="" disabled>Select a project</option>
              {projects.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name} · {item.scans.length} scan{item.scans.length === 1 ? "" : "s"}
                </option>
              ))}
            </select>
            {project && (
              <span className="mt-1 block space-y-0.5 font-normal text-[#858b95]">
                <span className="block truncate font-mono text-[10px]" title={project.path}>
                  {project.path}
                </span>
                <span className="block text-[10px]">
                  Last scanned: {project.last_scanned_at || "Not reported"}
                  {project.languages.length ? ` · ${project.languages.join(", ")}` : ""}
                </span>
              </span>
            )}
          </label>

          <label className="block text-[11px] font-semibold text-[#535a66]">
            Scan history
            <select
              aria-label="Select scan history"
              value={selectedScanId ?? ""}
              onChange={(event) => onSelectScan(event.target.value)}
              disabled={loading || !project?.scans.length}
              className="mt-1.5 h-9 w-full rounded-md border border-[#dfe2e7] bg-white px-2.5 text-xs font-normal text-[#343a45]"
            >
              <option value="" disabled>
                {project?.scans.length ? "Select a scan" : "No scans for this project"}
              </option>
              {project?.scans.map((scan, index) => (
                <option key={scan.scan_id} value={scan.scan_id}>
                  {scan.started_at || "Time unavailable"} · {scan.status} · {scan.total_findings ?? "—"} findings
                  {index === 0 ? " · Latest" : ""}
                </option>
              ))}
            </select>
          </label>
        </div>
      )}
    </section>
  );
}
