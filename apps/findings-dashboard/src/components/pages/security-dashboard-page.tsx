"use client";

import { useEffect, useState } from "react";
import { getBackendDashboardOverview, type BackendDashboardOverview } from "@/lib/aegis-api";

interface SecurityDashboardPageProps {
  onRunScan: () => void;
  onNavigate: (tab: string) => void;
}

const severityColors: Record<string, string> = {
  critical: "#c83b45",
  high: "#dc7a3d",
  medium: "#d5a13b",
  low: "#6782c8",
};

export function SecurityDashboardPage({ onRunScan, onNavigate }: SecurityDashboardPageProps) {
  const [data, setData] = useState<BackendDashboardOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    void getBackendDashboardOverview()
      .then((overview) => {
        if (active) {
          setData(overview);
          setError(null);
        }
      })
      .catch((cause: unknown) => {
        if (active) setError(cause instanceof Error ? cause.message : "Unable to load dashboard.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, []);

  const metrics = data ? [
    ["Projects", data.total_projects, "projects", "blue"],
    ["Total scans", data.total_scans, "saved scan runs", "slate"],
    ["Total findings", data.total_findings, "across all projects", "violet"],
    ["Open findings", data.open_findings, "require attention", "rose"],
    ["Critical", data.critical_count, "open findings", "critical"],
    ["High", data.high_count, "open findings", "high"],
    ["Medium", data.medium_count, "open findings", "medium"],
    ["Low", data.low_count, "open findings", "low"],
  ] as const : [];

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-[#f5f6f8] p-4 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
        <header className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <p className="text-xs text-[#7b818c]">Security management / Overview</p>
            <h1 className="mt-1 text-[24px] font-semibold tracking-[-0.03em] text-[#20232a]">Security dashboard</h1>
            <p className="mt-1 text-xs text-[#737984]">Database-backed project, scan, and finding metrics.</p>
          </div>
          <button type="button" onClick={onRunScan} className="rounded-lg bg-[#3659c9] px-4 py-2 text-xs font-semibold text-white hover:bg-[#2f4fb5]">
            Start a scan
          </button>
        </header>

        {error && <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-700">{error}</div>}

        <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="Security summary">
          {metrics.map(([label, value, note, color]) => (
            <article key={label} className="dashboard-card p-4">
              <p className="text-[11px] font-medium text-[#737984]">{label}</p>
              <p className={`mt-2 text-2xl font-semibold tabular-nums ${
                color === "critical" ? "text-[#c83b45]" :
                color === "high" ? "text-[#dc7a3d]" :
                color === "medium" ? "text-[#b88718]" :
                color === "low" ? "text-[#5572bd]" : "text-[#252a33]"
              }`}>{loading ? "—" : value}</p>
              <p className="mt-1 text-[10px] text-[#9298a2]">{note}</p>
            </article>
          ))}
        </section>

        {data && data.total_scans === 0 && !loading && (
          <section className="dashboard-card border-dashed p-6 text-center">
            <h2 className="text-sm font-semibold text-[#343a45]">No scan data yet</h2>
            <p className="mt-1 text-xs text-[#818793]">Create a project or run your first scan. Metrics will populate from persisted scan results.</p>
            <div className="mt-4 flex justify-center gap-2">
              <button type="button" onClick={() => onNavigate("projects")} className="rounded-md border border-[#dfe2e7] px-3 py-2 text-xs font-medium text-[#4c5664]">Manage projects</button>
              <button type="button" onClick={onRunScan} className="rounded-md bg-[#3659c9] px-3 py-2 text-xs font-medium text-white">New scan</button>
            </div>
          </section>
        )}

        {data && (
          <>
            <div className="grid gap-5 xl:grid-cols-2">
              <section className="dashboard-card p-4 sm:p-5">
                <h2 className="text-sm font-semibold text-[#252a33]">Open findings by severity</h2>
                <div className="mt-5 space-y-4">
                  {Object.entries(severityColors).map(([severity, color]) => {
                    const count = data.severity_distribution[severity] ?? 0;
                    const maxCount = Math.max(1, ...Object.keys(severityColors).map((key) => data.severity_distribution[key] ?? 0));
                    return (
                      <div key={severity}>
                        <div className="mb-1 flex justify-between text-xs">
                          <span className="capitalize text-[#626a76]">{severity}</span>
                          <span className="font-mono font-semibold text-[#343a45]">{count}</span>
                        </div>
                        <div className="h-2 overflow-hidden rounded-full bg-[#eff0f2]">
                          <div className="h-full rounded-full" style={{ width: `${(count / maxCount) * 100}%`, backgroundColor: color }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
                <div className="mt-5 flex justify-between border-t border-[#eceef1] pt-3 text-xs">
                  <span className="text-[#737984]">Fixed findings</span>
                  <span className="font-semibold text-emerald-700">{data.fixed_findings}</span>
                </div>
              </section>

              <section className="dashboard-card p-4 sm:p-5">
                <h2 className="text-sm font-semibold text-[#252a33]">Findings over completed scans</h2>
                <p className="mt-1 text-[11px] text-[#818793]">New, fixed, and persisting fingerprints; failed or incomplete scans do not count as fixed.</p>
                {data.findings_trend.length ? (
                  <div className="mt-5 flex min-h-40 items-end gap-2 overflow-x-auto border-b border-[#e9ebef] pb-2">
                    {data.findings_trend.slice(-12).map((item) => {
                      const total = item.new_findings + item.fixed_findings + item.existing_findings;
                      const max = Math.max(1, ...data.findings_trend.map((entry) => entry.new_findings + entry.fixed_findings + entry.existing_findings));
                      return (
                        <button key={`${item.project_id}:${item.scan_id}`} type="button" title={`${item.scan_id}: ${item.new_findings} new, ${item.fixed_findings} fixed, ${item.existing_findings} persisting`}
                          onClick={() => onNavigate("scan-history")} className="group flex h-36 min-w-8 flex-1 flex-col items-center justify-end">
                          <span className="mb-1 text-[9px] text-[#737984]">{total}</span>
                          <span className="flex w-5 flex-col justify-end overflow-hidden rounded-t-sm" style={{ height: `${Math.max(3, total / max * 100)}%` }}>
                            <i className="w-full bg-[#6782c8]" style={{ height: `${total ? item.existing_findings / total * 100 : 0}%` }} />
                            <i className="w-full bg-[#d5a13b]" style={{ height: `${total ? item.new_findings / total * 100 : 0}%` }} />
                            <i className="w-full bg-[#54a982]" style={{ height: `${total ? item.fixed_findings / total * 100 : 0}%` }} />
                          </span>
                          <span className="mt-1 max-w-12 truncate text-[8px] text-[#818793]">{item.scan_id.slice(-5)}</span>
                        </button>
                      );
                    })}
                  </div>
                ) : <EmptyState loading={loading} text="Completed scan comparisons will appear here." />}
                <div className="mt-3 flex flex-wrap gap-3 text-[10px] text-[#737984]">
                  <Legend color="#d5a13b" label="New" /><Legend color="#54a982" label="Fixed" /><Legend color="#6782c8" label="Persisting" />
                </div>
              </section>
            </div>

            <div className="grid gap-5 xl:grid-cols-3">
              <section className="dashboard-card p-4">
                <h2 className="text-sm font-semibold text-[#252a33]">Most vulnerable projects</h2>
                <div className="mt-3 space-y-2">
                  {data.top_projects.map((project) => (
                    <button key={project.id} type="button" onClick={() => onNavigate("projects")} className="flex w-full items-center justify-between rounded-md px-2 py-2 text-left hover:bg-[#f7f8fa]">
                      <span className="truncate text-xs font-medium text-[#343a45]">{project.name}</span>
                      <span className="ml-3 shrink-0 text-[10px] text-[#737984]">{project.open_findings} open · {project.critical_count} critical</span>
                    </button>
                  ))}
                  {!data.top_projects.length && <EmptyState loading={loading} text="No project findings to rank." />}
                </div>
              </section>
              <section className="dashboard-card p-4">
                <h2 className="text-sm font-semibold text-[#252a33]">CWE distribution</h2>
                <div className="mt-3 space-y-2">
                  {data.cwe_distribution.map((item) => (
                    <div key={item.cwe_id} className="flex justify-between rounded-md bg-[#fafbfc] px-2.5 py-2 text-xs">
                      <span className="font-mono text-[#4c5664]">{item.cwe_id}</span><span className="font-semibold text-[#343a45]">{item.count}</span>
                    </div>
                  ))}
                  {!data.cwe_distribution.length && <EmptyState loading={loading} text="No CWE data available." />}
                </div>
              </section>
              <section className="dashboard-card p-4">
                <h2 className="text-sm font-semibold text-[#252a33]">Scan activity · 30 days</h2>
                <div className="mt-4 flex h-28 items-end gap-1">
                  {data.scan_activity.slice(-14).map((item) => {
                    const max = Math.max(1, ...data.scan_activity.map((entry) => entry.scans));
                    return <div key={item.date} title={`${item.date}: ${item.scans} scans`} className="min-w-1 flex-1 rounded-t bg-[#617bd3]" style={{ height: `${Math.max(4, item.scans / max * 100)}%` }} />;
                  })}
                  {!data.scan_activity.length && <EmptyState loading={loading} text="No scans in this period." />}
                </div>
              </section>
            </div>
          </>
        )}
      </div>
    </main>
  );
}

function Legend({ color, label }: { color: string; label: string }) {
  return <span className="flex items-center gap-1.5"><i className="h-2 w-2 rounded-full" style={{ backgroundColor: color }} />{label}</span>;
}

function EmptyState({ loading, text }: { loading: boolean; text: string }) {
  return <p className="py-5 text-center text-xs text-[#9298a2]">{loading ? "Loading…" : text}</p>;
}
