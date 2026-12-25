"use client";

import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { useSession } from "@/components/auth-gate";
import { GateTag } from "@/components/ds";
import { Button } from "@/components/ui/button";
import { saveGatePolicy, type BackendProject, type GatePolicy } from "@/lib/aegis-api";

const DEFAULT_POLICY: GatePolicy = { enabled: true, min_severity: "high", scope: "new", max_findings: 0, block_undecided: false };

/** Quality gate rules of one repository. Saving re-evaluates every saved scan of it at once. */
export function GatePolicyCard({ projects, onSaved }: { projects: BackendProject[]; onSaved?: () => void }) {
  const { can } = useSession();
  const [projectId, setProjectId] = useState("");
  const project = projects.find((item) => item.id === projectId) ?? projects[0];
  const [draft, setDraft] = useState<{ id: string; policy: GatePolicy } | null>(null);
  const [busy, setBusy] = useState(false);
  if (!project) return null;
  const policy = draft?.id === project.id ? draft.policy : project.gate_policy ?? DEFAULT_POLICY;
  const change = (patch: Partial<GatePolicy>) => setDraft({ id: project.id, policy: { ...policy, ...patch } });
  const latest = project.scans.find((scan) => scan.status === "completed");
  const allowed = can("admin");
  const field = "mt-1.5 h-9 w-full rounded border border-input bg-surface px-2.5 text-[13px] font-normal text-foreground outline-none focus:border-primary disabled:opacity-60";

  const save = async () => {
    setBusy(true);
    try {
      await saveGatePolicy(project.id, policy);
      setDraft(null);
      onSaved?.();
      toast.success(`Quality gate saved for ${project.name}`);
    } catch (error) {
      toast.error("Quality gate was not saved", { description: error instanceof Error ? error.message : undefined });
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="dashboard-card p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <ShieldCheck className="h-4 w-4 text-indigo-500" /> Quality gate
          </h2>
          <p className="mt-1 max-w-[52ch] text-[12.5px] leading-5 text-muted-foreground">
            Decides whether a scan is good enough to ship. Hotspots never fail the gate, and undecided findings never count as a pass.
          </p>
        </div>
        <div className="flex items-center gap-2 text-[12px] text-muted-foreground">Latest scan <GateTag gate={latest?.gate} /></div>
      </div>
      <fieldset disabled={!allowed || busy} className="mt-4 grid gap-4 sm:grid-cols-2">
        <label className="block text-[13px] font-medium text-foreground">
          Repository
          <select value={project.id} onChange={(event) => setProjectId(event.target.value)} className={field}>
            {projects.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </label>
        <label className="block text-[13px] font-medium text-foreground">
          Findings to check
          <select value={policy.scope} onChange={(event) => change({ scope: event.target.value as GatePolicy["scope"] })} className={field}>
            <option value="new">New or reopened since the previous scan</option>
            <option value="all">All open findings</option>
          </select>
        </label>
        <label className="block text-[13px] font-medium text-foreground">
          Lowest severity to check
          <select value={policy.min_severity} onChange={(event) => change({ min_severity: event.target.value as GatePolicy["min_severity"] })} className={field}>
            <option value="critical">Critical</option>
            <option value="high">High and above</option>
            <option value="medium">Medium and above</option>
            <option value="low">Low and above</option>
          </select>
        </label>
        <label className="block text-[13px] font-medium text-foreground">
          Confirmed or likely findings allowed
          <input type="number" min={0} max={10000} value={policy.max_findings}
            onChange={(event) => change({ max_findings: Math.max(0, Math.min(10000, Math.trunc(Number(event.target.value) || 0))) })} className={field} />
        </label>
        <label className="flex items-center gap-2.5 text-[13px] text-foreground">
          <input type="checkbox" checked={policy.enabled} onChange={(event) => change({ enabled: event.target.checked })} className="accent-primary" />
          Gate is on for this repository
        </label>
        <label className="flex items-center gap-2.5 text-[13px] text-foreground">
          <input type="checkbox" checked={policy.block_undecided} onChange={(event) => change({ block_undecided: event.target.checked })} className="accent-primary" />
          Undecided findings also fail the gate
        </label>
      </fieldset>
      <div className="mt-4 flex items-center gap-3">
        <Button size="sm" variant="outline" onClick={() => void save()} disabled={!allowed || busy || draft?.id !== project.id} className="h-9 rounded">Save gate</Button>
        {!allowed && <span className="text-[12px] text-muted-foreground">Changing the gate needs the Admin role.</span>}
      </div>
    </section>
  );
}
