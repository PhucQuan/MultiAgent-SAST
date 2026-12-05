"use client";

import { useEffect, useMemo, useState } from "react";
import { CodeViewer } from "@/components/code-viewer";
import {
  compareBackendScans,
  createBackendProject,
  deleteBackendProject,
  getBackendFinding,
  listBackendFindings,
  listBackendScans,
  updateBackendFindingStatus,
  updateBackendProject,
  type BackendFinding,
  type BackendFindingDetail,
  type BackendPage,
  type BackendProject,
  type BackendProjectPayload,
  type BackendScanRecord,
} from "@/lib/aegis-api";

const pageSize = 10;

interface ProjectsPageProps {
  projects: BackendProject[];
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
  onRunScan: (project: BackendProject) => void;
  onOpenScan: (scanId: string, projectId: string) => void;
  onViewFindings: (projectId: string) => void;
}

export function ProjectsPage({ projects, loading, error, onRefresh, onRunScan, onOpenScan, onViewFindings }: ProjectsPageProps) {
  const [editing, setEditing] = useState<BackendProject | null>(null);
  const [detailProject, setDetailProject] = useState<BackendProject | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const [name, setName] = useState("");
  const [sourcePath, setSourcePath] = useState("");
  const [sourceType, setSourceType] = useState("folder");
  const [description, setDescription] = useState("");
  const [search, setSearch] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const visibleProjects = useMemo(() => projects.filter((project) =>
    `${project.name} ${project.path} ${project.description ?? ""}`.toLowerCase().includes(search.toLowerCase()),
  ), [projects, search]);

  function startCreate() {
    setEditing(null);
    setName("");
    setSourcePath("");
    setSourceType("folder");
    setDescription("");
    setFormError(null);
    setFormOpen(true);
  }

  function startEdit(project: BackendProject) {
    setEditing(project);
    setName(project.name);
    setSourcePath(project.source_path ?? project.path);
    setSourceType(project.source_type ?? "folder");
    setDescription(project.description ?? "");
    setFormError(null);
    setFormOpen(true);
  }

  async function saveProject(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setFormError(null);
    const payload: BackendProjectPayload = {
      name: name.trim(), source_path: sourcePath.trim(), source_type: sourceType, description: description.trim(),
    };
    try {
      if (editing) await updateBackendProject(editing.id, payload);
      else await createBackendProject(payload);
      setFormOpen(false);
      onRefresh();
    } catch (cause) {
      setFormError(cause instanceof Error ? cause.message : "Could not save this project.");
    } finally {
      setSaving(false);
    }
  }

  async function removeProject(project: BackendProject) {
    if (!window.confirm(`Delete "${project.name}" and its stored scans/findings? This cannot be undone.`)) return;
    try {
      await deleteBackendProject(project.id);
      onRefresh();
    } catch (cause) {
      setFormError(cause instanceof Error ? cause.message : "Could not delete this project.");
    }
  }

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-[#f5f6f8] p-4 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
        <header className="flex flex-wrap items-end justify-between gap-3">
          <div><p className="text-xs text-[#7b818c]">Project management</p><h1 className="mt-1 text-[24px] font-semibold text-[#20232a]">Projects</h1>
            <p className="mt-1 text-xs text-[#737984]">Manage sources and review project scan history.</p></div>
          <button type="button" onClick={startCreate} className="rounded-lg bg-[#3659c9] px-4 py-2 text-xs font-semibold text-white">Add project</button>
        </header>
        {error && <Alert message={error} />}
        {formError && !formOpen && <Alert message={formError} />}
        <section className="dashboard-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#eceef1] p-4">
            <div className="text-xs font-semibold text-[#343a45]">{projects.length} project{projects.length === 1 ? "" : "s"}</div>
            <input aria-label="Search projects" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search name or source path"
              className="h-9 w-full max-w-xs rounded-md border border-[#dfe2e7] px-3 text-xs outline-none focus:border-[#8398dd]" />
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] text-left text-xs">
              <thead className="bg-[#fafbfc] text-[10px] uppercase tracking-wide text-[#818793]">
                <tr><th className="px-4 py-3">Project</th><th className="px-3 py-3">Source / language</th><th className="px-3 py-3">Last scan</th><th className="px-3 py-3">Scans</th><th className="px-3 py-3">Open findings · C/H/M/L</th><th className="px-4 py-3 text-right">Actions</th></tr>
              </thead>
              <tbody className="divide-y divide-[#eff0f2]">
                {visibleProjects.map((project) => {
                  const latest = project.scans[0];
                  const counts = project.by_severity ?? {};
                  return (
                    <tr key={project.id} className="hover:bg-[#fafbfc]">
                      <td className="max-w-[200px] px-4 py-3"><div className="truncate font-semibold text-[#343a45]">{project.name}</div>
                        <div className="mt-1 truncate text-[10px] text-[#9298a2]">{project.description || project.id}</div></td>
                      <td className="max-w-[260px] px-3 py-3"><div className="truncate font-mono text-[10px] text-[#626a76]" title={project.path}>{project.path}</div>
                        <div className="mt-1 text-[10px] capitalize text-[#9298a2]">{project.primary_language || project.languages.join(", ") || "Language unknown"} · {project.source_type || "folder"}</div></td>
                      <td className="px-3 py-3 text-[#737984]">{formatDate(project.last_scanned_at)}</td>
                      <td className="px-3 py-3 font-mono text-[#343a45]">{project.scans.length}</td>
                      <td className="px-3 py-3 font-mono text-[#626a76]">{project.open_findings ?? 0} · {counts.critical ?? 0}/{counts.high ?? 0}/{counts.medium ?? 0}/{counts.low ?? 0}</td>
                      <td className="px-4 py-3"><div className="flex justify-end gap-1.5">
                        <button type="button" onClick={() => setDetailProject(project)} className="rounded border border-[#dfe2e7] px-2 py-1 text-[10px] text-[#4c5664]">Details</button>
                        {latest && <button type="button" onClick={() => onOpenScan(latest.scan_id, project.id)} className="rounded border border-[#dfe2e7] px-2 py-1 text-[10px] text-[#4c5664]">Latest</button>}
                        <button type="button" onClick={() => onRunScan(project)} className="rounded border border-[#ccd5f1] px-2 py-1 text-[10px] text-[#3659c9]">Scan</button>
                        <button type="button" onClick={() => startEdit(project)} className="rounded border border-[#dfe2e7] px-2 py-1 text-[10px] text-[#4c5664]">Edit</button>
                        <button type="button" onClick={() => void removeProject(project)} className="rounded border border-rose-200 px-2 py-1 text-[10px] text-rose-700">Delete</button>
                      </div></td>
                    </tr>
                  );
                })}
                {!loading && visibleProjects.length === 0 && <tr><td colSpan={6} className="px-4 py-10 text-center text-xs text-[#9298a2]">{projects.length ? "No projects match your search." : "No projects yet. Add a project or start a scan."}</td></tr>}
                {loading && <tr><td colSpan={6} className="px-4 py-10 text-center text-xs text-[#9298a2]">Loading projects…</td></tr>}
              </tbody>
            </table>
          </div>
        </section>
        {formOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 p-4" role="presentation">
            <form onSubmit={(event) => void saveProject(event)} className="w-full max-w-lg space-y-4 rounded-xl bg-white p-5 shadow-xl" role="dialog" aria-modal="true" aria-labelledby="project-form-title">
              <h2 id="project-form-title" className="text-base font-semibold text-[#252a33]">{editing ? "Edit project" : "Add project"}</h2>
              <label className="block text-xs font-medium text-[#535a66]">Project name<input required maxLength={160} value={name} onChange={(event) => setName(event.target.value)} className="mt-1.5 h-9 w-full rounded-md border border-[#dfe2e7] px-3 text-sm" /></label>
              <label className="block text-xs font-medium text-[#535a66]">Source path<input required maxLength={2048} value={sourcePath} onChange={(event) => setSourcePath(event.target.value)} className="mt-1.5 h-9 w-full rounded-md border border-[#dfe2e7] px-3 font-mono text-xs" /></label>
              <label className="block text-xs font-medium text-[#535a66]">Source type<select value={sourceType} onChange={(event) => setSourceType(event.target.value)} className="mt-1.5 h-9 w-full rounded-md border border-[#dfe2e7] px-3 text-xs"><option value="folder">Folder</option><option value="file">File</option><option value="repository">Repository</option><option value="upload">Upload</option></select></label>
              <label className="block text-xs font-medium text-[#535a66]">Description<textarea maxLength={2000} value={description} onChange={(event) => setDescription(event.target.value)} className="mt-1.5 min-h-20 w-full rounded-md border border-[#dfe2e7] p-3 text-xs" /></label>
              {formError && <Alert message={formError} />}
              <div className="flex justify-end gap-2"><button type="button" onClick={() => setFormOpen(false)} className="rounded-md border border-[#dfe2e7] px-3 py-2 text-xs">Cancel</button><button disabled={saving} className="rounded-md bg-[#3659c9] px-3 py-2 text-xs font-semibold text-white disabled:opacity-50">{saving ? "Saving…" : "Save project"}</button></div>
            </form>
          </div>
        )}
        {detailProject && (
          <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/30 p-4" role="presentation">
            <section className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-xl bg-white p-5 shadow-xl" role="dialog" aria-modal="true" aria-labelledby="project-detail-title">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div><p className="text-[10px] uppercase tracking-wide text-[#818793]">Project overview</p><h2 id="project-detail-title" className="mt-1 text-lg font-semibold text-[#252a33]">{detailProject.name}</h2><p className="mt-1 break-all font-mono text-[10px] text-[#737984]">{detailProject.path}</p></div>
                <button type="button" onClick={() => setDetailProject(null)} className="rounded-md border border-[#dfe2e7] px-3 py-1.5 text-xs">Close</button>
              </div>
              <div className="mt-4 grid gap-2 sm:grid-cols-4">
                <DetailMetric label="Scans" value={detailProject.scans.length} />
                <DetailMetric label="Open findings" value={detailProject.open_findings ?? 0} />
                <DetailMetric label="Critical / High" value={`${detailProject.by_severity?.critical ?? 0} / ${detailProject.by_severity?.high ?? 0}`} />
                <DetailMetric label="Security status" value={(detailProject.open_findings ?? 0) === 0 ? "No open findings" : (detailProject.by_severity?.critical ?? 0) + (detailProject.by_severity?.high ?? 0) > 0 ? "Needs attention" : "Monitor"} />
              </div>
              <div className="mt-4 flex flex-wrap items-center justify-between gap-2"><h3 className="text-xs font-semibold text-[#343a45]">Scan history</h3><button type="button" onClick={() => { onViewFindings(detailProject.id); setDetailProject(null); }} className="text-xs font-medium text-[#3659c9]">View project findings</button></div>
              <div className="mt-2 divide-y divide-[#eff0f2] rounded-lg border border-[#eceef1]">
                {detailProject.scans.slice(0, 8).map((scan) => <button key={scan.scan_id} type="button" onClick={() => { onOpenScan(scan.scan_id, detailProject.id); setDetailProject(null); }} className="flex w-full flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-left hover:bg-[#fafbfc]">
                  <span><span className="block font-mono text-[10px] text-[#4c5664]">{scan.scan_id}</span><span className="mt-0.5 block text-[10px] text-[#9298a2]">{formatDate(scan.started_at)}</span></span>
                  <span className="text-[10px] text-[#737984]">{scan.status} · {scan.total_findings ?? 0} findings · {scan.duration_seconds == null ? "duration n/a" : `${scan.duration_seconds.toFixed(1)}s`}</span>
                </button>)}
                {!detailProject.scans.length && <p className="px-3 py-5 text-center text-xs text-[#9298a2]">No scans recorded for this project.</p>}
              </div>
            </section>
          </div>
        )}
      </div>
    </main>
  );
}

interface ScanHistoryPageProps {
  projects: BackendProject[];
  onOpenScan: (scanId: string, projectId: string) => void;
}

export function ScanHistoryPage({ projects, onOpenScan }: ScanHistoryPageProps) {
  const [page, setPage] = useState(0);
  const [projectId, setProjectId] = useState("");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const [after, setAfter] = useState("");
  const [before, setBefore] = useState("");
  const [data, setData] = useState<BackendPage<BackendScanRecord> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [scanA, setScanA] = useState("");
  const [scanB, setScanB] = useState("");
  const [comparison, setComparison] = useState<Awaited<ReturnType<typeof compareBackendScans>> | null>(null);
  const [comparisonError, setComparisonError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void listBackendScans({
      project_id: projectId || undefined, status: status || undefined, search: search || undefined,
      started_after: after || undefined, started_before: before || undefined,
      limit: pageSize, offset: page * pageSize,
    }).then((result) => {
      if (active) { setData(result); setError(null); }
    }).catch((cause: unknown) => {
      if (active) setError(cause instanceof Error ? cause.message : "Unable to load scan history.");
    }).finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [after, before, page, projectId, search, status]);

  async function runComparison() {
    setComparison(null);
    setComparisonError(null);
    try { setComparison(await compareBackendScans(scanA, scanB)); }
    catch (cause) { setComparisonError(cause instanceof Error ? cause.message : "Unable to compare scans."); }
  }

  function changeFilter(setter: (value: string) => void, value: string) {
    setPage(0);
    setter(value);
  }

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-[#f5f6f8] p-4 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
        <header><p className="text-xs text-[#7b818c]">Project management</p><h1 className="mt-1 text-[24px] font-semibold text-[#20232a]">Scan history</h1>
          <p className="mt-1 text-xs text-[#737984]">Each row opens the report stored for that exact scan.</p></header>
        <section className="dashboard-card grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-5">
          <input aria-label="Search scans" value={search} onChange={(event) => changeFilter(setSearch, event.target.value)} placeholder="Search scan, project, path" className="h-9 rounded-md border border-[#dfe2e7] px-3 text-xs" />
          <select aria-label="Filter project" value={projectId} onChange={(event) => changeFilter(setProjectId, event.target.value)} className="h-9 rounded-md border border-[#dfe2e7] px-2 text-xs"><option value="">All projects</option>{projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}</select>
          <select aria-label="Filter status" value={status} onChange={(event) => changeFilter(setStatus, event.target.value)} className="h-9 rounded-md border border-[#dfe2e7] px-2 text-xs"><option value="">All statuses</option>{["queued", "running", "completed", "partial", "failed"].map((item) => <option key={item} value={item}>{item}</option>)}</select>
          <input aria-label="Scans after date" type="date" value={after} onChange={(event) => changeFilter(setAfter, event.target.value)} className="h-9 rounded-md border border-[#dfe2e7] px-2 text-xs" />
          <input aria-label="Scans before date" type="date" value={before} onChange={(event) => changeFilter(setBefore, event.target.value)} className="h-9 rounded-md border border-[#dfe2e7] px-2 text-xs" />
        </section>
        {error && <Alert message={error} />}
        <section className="dashboard-card overflow-hidden">
          <div className="overflow-x-auto"><table className="w-full min-w-[880px] text-left text-xs">
            <thead className="bg-[#fafbfc] text-[10px] uppercase tracking-wide text-[#818793]"><tr><th className="px-4 py-3">Scan ID</th><th className="px-3 py-3">Project / source</th><th className="px-3 py-3">Started</th><th className="px-3 py-3">Duration</th><th className="px-3 py-3">Status</th><th className="px-3 py-3">Findings · C/H/M/L</th><th className="px-4 py-3 text-right">Result</th></tr></thead>
            <tbody className="divide-y divide-[#eff0f2]">
              {data?.items.map((scan) => <tr key={scan.scan_id} className="hover:bg-[#fafbfc]">
                <td className="px-4 py-3 font-mono text-[#626a76]">#{scan.scan_id.slice(-8)}</td>
                <td className="max-w-[260px] px-3 py-3"><div className="font-medium text-[#343a45]">{scan.project_name}</div><div className="truncate font-mono text-[10px] text-[#9298a2]" title={scan.source_path}>{scan.source_path}</div></td>
                <td className="px-3 py-3 text-[#737984]">{formatDate(scan.started_at)}</td>
                <td className="px-3 py-3 text-[#737984]">{scan.duration_seconds == null ? "—" : `${scan.duration_seconds.toFixed(1)}s`}</td>
                <td className="px-3 py-3"><span className={`rounded px-2 py-1 text-[10px] ${scan.status === "completed" ? "bg-emerald-50 text-emerald-700" : scan.status === "failed" ? "bg-rose-50 text-rose-700" : "bg-amber-50 text-amber-700"}`}>{scan.status}</span>{scan.error && <div className="mt-1 max-w-36 truncate text-[10px] text-rose-600" title={scan.error}>{scan.error}</div>}</td>
                <td className="px-3 py-3 font-mono text-[#626a76]">{scan.total_findings ?? 0} · {scan.by_severity.critical ?? 0}/{scan.by_severity.high ?? 0}/{scan.by_severity.medium ?? 0}/{scan.by_severity.low ?? 0}</td>
                <td className="px-4 py-3 text-right"><button type="button" disabled={scan.status !== "completed"} onClick={() => onOpenScan(scan.scan_id, scan.project_id)} className="rounded border border-[#dfe2e7] px-2.5 py-1.5 text-[10px] text-[#3659c9] disabled:opacity-40">View scan</button></td>
              </tr>)}
              {!loading && !data?.items.length && <tr><td colSpan={7} className="px-4 py-10 text-center text-xs text-[#9298a2]">No scans match these filters.</td></tr>}
              {loading && <tr><td colSpan={7} className="px-4 py-10 text-center text-xs text-[#9298a2]">Loading scan history…</td></tr>}
            </tbody>
          </table></div>
          <Pagination page={page} pageSize={pageSize} total={data?.total ?? 0} onChange={setPage} />
        </section>
        <section className="dashboard-card p-4">
          <h2 className="text-sm font-semibold text-[#252a33]">Compare scans</h2>
          <p className="mt-1 text-[11px] text-[#818793]">Choose two completed, complete scans from the same project. A failed or incomplete scan cannot mark findings fixed.</p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <select aria-label="Older scan" value={scanA} onChange={(event) => setScanA(event.target.value)} className="h-9 min-w-48 rounded-md border border-[#dfe2e7] px-2 text-xs"><option value="">Older scan</option>{data?.items.map((scan) => <option key={scan.scan_id} value={scan.scan_id}>{scan.project_name} · {scan.scan_id} · {scan.status}</option>)}</select>
            <select aria-label="Newer scan" value={scanB} onChange={(event) => setScanB(event.target.value)} className="h-9 min-w-48 rounded-md border border-[#dfe2e7] px-2 text-xs"><option value="">Newer scan</option>{data?.items.map((scan) => <option key={scan.scan_id} value={scan.scan_id}>{scan.project_name} · {scan.scan_id} · {scan.status}</option>)}</select>
            <button type="button" disabled={!scanA || !scanB || scanA === scanB} onClick={() => void runComparison()} className="h-9 rounded-md bg-[#3659c9] px-3 text-xs font-medium text-white disabled:opacity-40">Compare</button>
          </div>
          {comparisonError && <div className="mt-3"><Alert message={comparisonError} /></div>}
          {comparison && <div className="mt-4 grid gap-2 sm:grid-cols-4">
            <CompareCount label="New findings" count={comparison.new_findings.length} color="amber" />
            <CompareCount label="Reopened" count={comparison.reopened_findings.length} color="rose" />
            <CompareCount label="Fixed" count={comparison.fixed_findings.length} color="green" />
            <CompareCount label="Persisting" count={comparison.persisting_findings.length} color="blue" />
          </div>}
        </section>
      </div>
    </main>
  );
}

interface FindingsPageProps { projects: BackendProject[]; initialProjectId?: string | null }

export function FindingsPage({ projects, initialProjectId }: FindingsPageProps) {
  const [page, setPage] = useState(0);
  const [projectId, setProjectId] = useState(initialProjectId ?? "");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const [result, setResult] = useState<BackendPage<BackendFinding> | null>(null);
  const [selected, setSelected] = useState<BackendFindingDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void listBackendFindings({ project_id: projectId || undefined, severity: severity || undefined,
      status: status || undefined, search: search || undefined, limit: pageSize, offset: page * pageSize })
      .then((response) => { if (active) { setResult(response); setError(null); } })
      .catch((cause: unknown) => { if (active) setError(cause instanceof Error ? cause.message : "Unable to load findings."); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [page, projectId, search, severity, status]);

  async function openFinding(finding: BackendFinding) {
    setSelected(null);
    setDetailLoading(true);
    try { setSelected(await getBackendFinding(finding.fingerprint)); }
    catch (cause) { setError(cause instanceof Error ? cause.message : "Unable to load finding details."); }
    finally { setDetailLoading(false); }
  }

  async function changeStatus(value: BackendFinding["status"]) {
    if (!selected) return;
    try {
      const updated = await updateBackendFindingStatus(selected.fingerprint, value);
      setSelected(updated);
      setResult((current) => current && ({ ...current, items: current.items.map((item) => item.fingerprint === updated.fingerprint ? { ...item, status: updated.status } : item) }));
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Unable to update finding status."); }
  }

  function changeFilter(setter: (value: string) => void, value: string) { setPage(0); setter(value); }

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-[#f5f6f8] p-4 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
        <header><p className="text-xs text-[#7b818c]">Security management</p><h1 className="mt-1 text-[24px] font-semibold text-[#20232a]">Findings</h1><p className="mt-1 text-xs text-[#737984]">Search vulnerabilities across saved scans and manage their status.</p></header>
        {error && <Alert message={error} />}
        <section className="dashboard-card grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-4">
          <input aria-label="Search findings" value={search} onChange={(event) => changeFilter(setSearch, event.target.value)} placeholder="Search title, file, CWE…" className="h-9 rounded-md border border-[#dfe2e7] px-3 text-xs" />
          <select aria-label="Filter findings by project" value={projectId} onChange={(event) => changeFilter(setProjectId, event.target.value)} className="h-9 rounded-md border border-[#dfe2e7] px-2 text-xs"><option value="">All projects</option>{projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}</select>
          <select aria-label="Filter findings by severity" value={severity} onChange={(event) => changeFilter(setSeverity, event.target.value)} className="h-9 rounded-md border border-[#dfe2e7] px-2 text-xs"><option value="">All severities</option>{["critical", "high", "medium", "low"].map((item) => <option key={item} value={item}>{item}</option>)}</select>
          <select aria-label="Filter findings by status" value={status} onChange={(event) => changeFilter(setStatus, event.target.value)} className="h-9 rounded-md border border-[#dfe2e7] px-2 text-xs"><option value="">All statuses</option>{["open", "fixed", "false_positive", "accepted_risk"].map((item) => <option key={item} value={item}>{humanize(item)}</option>)}</select>
        </section>
        <section className="dashboard-card overflow-hidden">
          <div className="overflow-x-auto"><table className="w-full min-w-[950px] text-left text-xs">
            <thead className="bg-[#fafbfc] text-[10px] uppercase tracking-wide text-[#818793]"><tr><th className="px-4 py-3">Severity</th><th className="px-3 py-3">Vulnerability</th><th className="px-3 py-3">Project</th><th className="px-3 py-3">CWE</th><th className="px-3 py-3">Confidence</th><th className="px-3 py-3">File : line</th><th className="px-3 py-3">Status</th><th className="px-4 py-3">Last seen</th></tr></thead>
            <tbody className="divide-y divide-[#eff0f2]">
              {result?.items.map((finding) => <tr key={finding.fingerprint} onClick={() => void openFinding(finding)} className="cursor-pointer hover:bg-[#fafbfc]">
                <td className="px-4 py-3"><span className={`rounded px-2 py-1 text-[10px] font-semibold ${severityClass(finding.severity)}`}>{finding.severity}</span></td>
                <td className="max-w-[210px] truncate px-3 py-3 font-medium text-[#343a45]" title={finding.title}>{finding.title}</td>
                <td className="px-3 py-3 text-[#626a76]">{finding.project_name}</td><td className="px-3 py-3 font-mono text-[#626a76]">{finding.cwe_id || "—"}</td>
                <td className="px-3 py-3 text-[#626a76]">{finding.confidence == null ? "—" : `${Math.round(finding.confidence <= 1 ? finding.confidence * 100 : finding.confidence)}%`}</td>
                <td className="max-w-[230px] truncate px-3 py-3 font-mono text-[10px] text-[#626a76]" title={finding.file_path}>{finding.file_path}{finding.line_number ? `:${finding.line_number}` : ""}</td>
                <td className="px-3 py-3 text-[#626a76]">{humanize(finding.status)}</td><td className="px-4 py-3 text-[#737984]">{formatDate(finding.last_seen_at)}</td>
              </tr>)}
              {!loading && !result?.items.length && <tr><td colSpan={8} className="px-4 py-10 text-center text-xs text-[#9298a2]">No findings match these filters.</td></tr>}
              {loading && <tr><td colSpan={8} className="px-4 py-10 text-center text-xs text-[#9298a2]">Loading findings…</td></tr>}
            </tbody>
          </table></div>
          <Pagination page={page} pageSize={pageSize} total={result?.total ?? 0} onChange={setPage} />
        </section>
        {(selected || detailLoading) && (
          <section className="dashboard-card space-y-4 p-5" aria-label="Finding details">
            {detailLoading ? <p className="text-xs text-[#818793]">Loading evidence…</p> : selected && <>
              <div className="flex flex-wrap items-start justify-between gap-3"><div><p className="text-[10px] uppercase tracking-wide text-[#818793]">Finding detail · {selected.cwe_id || "CWE unavailable"}</p><h2 className="mt-1 text-base font-semibold text-[#252a33]">{selected.title}</h2><p className="mt-1 text-xs text-[#737984]">{selected.project_name} · {selected.file_path}{selected.line_number ? `:${selected.line_number}` : ""}</p></div>
                <label className="text-[10px] font-medium text-[#737984]">Status<select aria-label="Update finding status" value={selected.status} onChange={(event) => void changeStatus(event.target.value as BackendFinding["status"])} className="ml-2 h-8 rounded border border-[#dfe2e7] px-2 text-xs text-[#343a45]">{["open", "fixed", "false_positive", "accepted_risk"].map((item) => <option key={item} value={item}>{humanize(item)}</option>)}</select></label>
              </div>
              <p className="text-xs leading-5 text-[#626a76]">{selected.description || "No analysis description was recorded."}</p>
              <div className="grid gap-3 md:grid-cols-2">
                {selected.evidence_history[0]?.code_snippet ? (
                  <CodeViewer code={selected.evidence_history[0].code_snippet} file={selected.file_path}
                    line={selected.line_number} language={String(selected.data.language ?? "source")} />
                ) : <EvidenceBlock title="Code evidence" />}
                <EvidenceBlock title="Remediation suggestion" value={selected.evidence_history[0]?.remediation_suggestion} />
                <EvidenceBlock title="Source location" value={selected.evidence_history[0]?.source_location} />
                <EvidenceBlock title="Sink location" value={selected.evidence_history[0]?.sink_location} />
                <EvidenceBlock title="Taint trace" value={selected.evidence_history[0]?.taint_trace} />
                <EvidenceBlock title="Agent analysis" value={selected.evidence_history[0]?.agent_analysis} />
              </div>
              <div className="border-t border-[#eceef1] pt-3"><h3 className="text-xs font-semibold text-[#343a45]">Status history</h3>
                {selected.status_history.length ? selected.status_history.map((item, index) => <p key={`${item.changed_at}-${index}`} className="mt-1 text-[10px] text-[#737984]">{formatDate(item.changed_at)} · {humanize(item.old_status || "new")} → {humanize(item.new_status)}{item.note ? ` · ${item.note}` : ""}</p>) : <p className="mt-1 text-[10px] text-[#9298a2]">No manual status changes.</p>}
              </div>
              <div className="border-t border-[#eceef1] pt-3"><h3 className="text-xs font-semibold text-[#343a45]">Scan appearances</h3>
                {selected.evidence_history.map((item) => <p key={item.scan_id} className="mt-1 font-mono text-[10px] text-[#737984]">{item.scan_id} · {formatDate(item.started_at)}</p>)}
              </div>
            </>}
          </section>
        )}
      </div>
    </main>
  );
}

function Alert({ message }: { message: string }) {
  return <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-700">{message}</div>;
}

function Pagination({ page, pageSize: size, total, onChange }: { page: number; pageSize: number; total: number; onChange: (page: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / size));
  return <div className="flex items-center justify-between border-t border-[#eceef1] px-4 py-3 text-[11px] text-[#737984]">
    <span>{total ? `${page * size + 1}–${Math.min(total, (page + 1) * size)} of ${total}` : "0 results"}</span>
    <div className="flex gap-2"><button type="button" disabled={page === 0} onClick={() => onChange(page - 1)} className="rounded border border-[#dfe2e7] px-2.5 py-1 disabled:opacity-40">Previous</button><button type="button" disabled={page + 1 >= pages} onClick={() => onChange(page + 1)} className="rounded border border-[#dfe2e7] px-2.5 py-1 disabled:opacity-40">Next</button></div>
  </div>;
}

function CompareCount({ label, count, color }: { label: string; count: number; color: string }) {
  const colors: Record<string, string> = { amber: "text-amber-700", rose: "text-rose-700", green: "text-emerald-700", blue: "text-blue-700" };
  return <div className="rounded-lg border border-[#eceef1] p-3"><p className="text-[10px] text-[#737984]">{label}</p><p className={`mt-1 text-xl font-semibold ${colors[color]}`}>{count}</p></div>;
}

function DetailMetric({ label, value }: { label: string; value: string | number }) {
  return <div className="rounded-lg border border-[#eceef1] p-3"><p className="text-[10px] text-[#818793]">{label}</p><p className="mt-1 text-sm font-semibold text-[#343a45]">{value}</p></div>;
}

function EvidenceBlock({ title, value }: { title: string; value?: string | null }) {
  let display = value || "Not provided by the scan engine.";
  if (value) {
    try { display = JSON.stringify(JSON.parse(value), null, 2); } catch { /* plain text evidence */ }
  }
  return <div className="min-w-0 rounded-lg bg-[#fafbfc] p-3"><h3 className="text-[10px] font-semibold uppercase tracking-wide text-[#818793]">{title}</h3><pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words text-[10px] leading-4 text-[#4c5664]">{display}</pre></div>;
}

function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function humanize(value: string): string {
  return value.replace(/[_-]/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function severityClass(value: string): string {
  if (value === "critical") return "bg-rose-100 text-rose-700";
  if (value === "high") return "bg-orange-100 text-orange-700";
  if (value === "medium") return "bg-amber-100 text-amber-800";
  return "bg-blue-100 text-blue-700";
}
