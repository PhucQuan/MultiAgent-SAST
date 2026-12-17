"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  GitBranch,
  GitCommitHorizontal,
  GitPullRequest,
  LoaderCircle,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Webhook,
  Wrench,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { EmptyState, PageHeader, Panel } from "@/components/ds";
import {
  applyPatchToGit,
  deleteCiIntegration,
  generateBatchFixes,
  getCiWorkflowTemplate,
  getFixJob,
  listAllPatches,
  listCiIntegrations,
  saveCiIntegration,
  testCiIntegration,
  triggerCiScan,
  updateCiIntegration,
  type BackendProject,
  type CiIntegrationRecord,
  type FixJobState,
  type RemediationPatchRecord,
} from "@/lib/aegis-api";

const API_URL = process.env.NEXT_PUBLIC_AEGIS_API_URL || "http://localhost:8000";

interface IntegrationsPageProps {
  projects?: BackendProject[];
  onScanStarted?: (scanId: string) => void;
}

export function IntegrationsPage({ projects = [], onScanStarted }: IntegrationsPageProps) {
  const [activeTab, setActiveTab] = useState<"fixes" | "repos" | "setup">("fixes");
  const [patches, setPatches] = useState<RemediationPatchRecord[]>([]);
  const [integrations, setIntegrations] = useState<CiIntegrationRecord[]>([]);
  const [webhookReady, setWebhookReady] = useState(false);
  const [tokenReady, setTokenReady] = useState(false);
  const [workflowYaml, setWorkflowYaml] = useState("");
  const [copied, setCopied] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  // Batch fix generator state
  const completedScans = useMemo(
    () =>
      projects
        .flatMap((p) => p.scans.map((s) => ({ project: p, scan: s })))
        .filter((item) => item.scan.status === "completed")
        .sort((a, b) => (b.scan.started_at ?? "").localeCompare(a.scan.started_at ?? "")),
    [projects],
  );
  const [targetScanId, setTargetScanId] = useState<string>("");
  const [fixSeverity, setFixSeverity] = useState<"all" | "critical" | "high" | "medium">("all");
  const [onlyConfirmed, setOnlyConfirmed] = useState(false);
  const [fixJob, setFixJob] = useState<FixJobState | null>(null);
  const [generatingBatch, setGeneratingBatch] = useState(false);
  const [expandedPatchId, setExpandedPatchId] = useState<string | null>(null);
  const [applyingPatchId, setApplyingPatchId] = useState<string | null>(null);
  const [approvingAll, setApprovingAll] = useState(false);

  // Form state for connecting a repository
  const [provider, setProvider] = useState<"github" | "gitlab">("github");
  const [repoName, setRepoName] = useState("");
  const [autoFix, setAutoFix] = useState(true);
  const [minSeverity, setMinSeverity] = useState<"critical" | "high" | "medium">("high");
  const [autoPr, setAutoPr] = useState(true);
  const [saving, setSaving] = useState(false);
  const [busyRepoId, setBusyRepoId] = useState<string | null>(null);

  const effectiveScanId = targetScanId || completedScans[0]?.scan.scan_id || "";

  const loadAll = async () => {
    setLoading(true);
    try {
      const [ciRes, patchRes] = await Promise.all([
        listCiIntegrations(),
        listAllPatches(50),
      ]);
      setIntegrations(ciRes.integrations);
      setWebhookReady(ciRes.webhook_secret_configured);
      setTokenReady(ciRes.github_token_configured);
      setPatches(patchRes);
      if (patchRes.length > 0 && !expandedPatchId) {
        setExpandedPatchId(patchRes[0].id);
      }
    } catch {
      // Backend offline
    } finally {
      setLoading(false);
    }
    try {
      const tpl = await getCiWorkflowTemplate();
      setWorkflowYaml(tpl.content);
    } catch {
      // Ignore
    }
  };

  useEffect(() => {
    // Tải dữ liệu một lần khi mở trang; setState diễn ra sau await nên không gây render dây chuyền.
    // eslint-disable-next-line react-hooks/set-state-in-effect, react-hooks/exhaustive-deps
    void loadAll();
  }, []);

  useEffect(() => {
    if (!fixJob || (fixJob.status !== "queued" && fixJob.status !== "running")) return;
    const timer = window.setInterval(() => {
      void getFixJob(fixJob.job_id)
        .then((next) => {
          setFixJob(next);
          if (next.generated.length > 0) {
            setPatches((curr) => {
              const incoming = next.generated.filter((g) => !curr.some((c) => c.id === g.id));
              return incoming.length ? [...incoming, ...curr] : curr;
            });
          }
          if (next.status === "completed") {
            setGeneratingBatch(false);
            toast.success(
              `AI Auto-Fix completed: ${next.generated.length} patch(es) generated`,
              {
                description: next.skipped.length
                  ? `${next.skipped.length} finding(s) skipped.`
                  : "All targeted findings have verified diffs ready for approval.",
              },
            );
          } else if (next.status === "failed") {
            setGeneratingBatch(false);
            toast.error("AI Auto-Fix job failed", { description: next.error || "Unknown error" });
          }
        })
        .catch(() => {
          // ignore transient poll error
        });
    }, 1500);
    return () => window.clearInterval(timer);
  }, [fixJob]);

  const handleGenerateBatch = async () => {
    if (!effectiveScanId) {
      toast.error("No completed scan available. Run a scan first.");
      return;
    }
    setGeneratingBatch(true);
    try {
      const started = await generateBatchFixes(effectiveScanId, {
        min_severity: fixSeverity,
        only_confirmed: onlyConfirmed,
      });
      setFixJob(started);
      if (started.total === 0) {
        setGeneratingBatch(false);
        toast.info("All matching findings already have patches generated.");
      } else {
        toast.success(`Started AI Auto-Fix for all ${started.total} finding(s)`, {
          description: "Generating & verifying real patches in parallel...",
        });
      }
    } catch (err) {
      setGeneratingBatch(false);
      toast.error("Failed to start AI Auto-Fix", {
        description: err instanceof Error ? err.message : "Backend request failed.",
      });
    }
  };

  const handleApproveAllVerified = async () => {
    const targets = queue.filter(isReady);
    if (!targets.length) return;
    setApprovingAll(true);
    let ok = 0;
    let failed = 0;
    for (const patch of targets) {
      try {
        const res = await applyPatchToGit(patch.id, { push: false, open_pr: false });
        setPatches((curr) => curr.map((p) => (p.id === patch.id ? res : p)));
        ok += 1;
      } catch {
        failed += 1;
      }
    }
    setApprovingAll(false);
    if (ok > 0) {
      toast.success(`Committed ${ok} verified patch(es) to aegis-fix/* branches`, {
        description: failed ? `${failed} patch(es) require a Git repository or manual .patch download.` : undefined,
      });
    } else {
      toast.error("Unable to commit patches automatically", {
        description: "These patches could not be committed. Use .patch export, or scan via Git URL to push and open a PR.",
      });
    }
  };

  const handleApprovePatch = async (patch: RemediationPatchRecord, openPr: boolean) => {
    setApplyingPatchId(patch.id);
    try {
      const res = await applyPatchToGit(patch.id, {
        push: openPr,
        open_pr: openPr,
      });
      setPatches((curr) => curr.map((p) => (p.id === patch.id ? res : p)));
      if (res.pr_url) {
        toast.success("Pull Request opened on GitHub", {
          description: `${res.git_branch} · ${res.pr_url}`,
        });
      } else {
        toast.success("Approved & committed to Git fix branch", {
          description:
            `Branch ${res.git_branch || "aegis-fix/*"} (${(res.commit_sha || "").slice(0, 7)})` +
            (res.git?.local_only
              ? ". Uploaded copy had no .git, so Aegis created a local repo in its workspace; use .patch to apply it to your own repository."
              : ""),
        });
      }
    } catch (err) {
      toast.error("Git commit / PR failed", {
        description:
          err instanceof Error
            ? err.message
            : "This scan target may be an uploaded ZIP (not a Git repo). Download .patch instead or scan via Git URL.",
      });
    } finally {
      setApplyingPatchId(null);
    }
  };

  const downloadSinglePatch = (patch: RemediationPatchRecord) => {
    const blob = new Blob([patch.unified_diff || ""], { type: "text/x-diff" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${patch.file_path.replace(/[^A-Za-z0-9._-]/g, "_")}-${patch.id}.patch`;
    a.click();
    URL.revokeObjectURL(url);
    toast.success("Downloaded .patch file");
  };

  const handleConnect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!repoName.trim()) {
      toast.error("Enter repository as owner/repo");
      return;
    }
    setSaving(true);
    try {
      const created = await saveCiIntegration({
        project_id: `repo_${repoName.trim().toLowerCase().replace(/[^a-z0-9]/g, "_")}`,
        provider,
        repo_full_name: repoName.trim(),
        auto_fix_enabled: autoFix,
        auto_fix_min_severity: minSeverity,
        auto_open_pr: autoPr,
      });
      setIntegrations((curr) => [
        created,
        ...curr.filter((item) => item.id !== created.id),
      ]);
      setRepoName("");
      toast.success("Repository connected", {
        description: `${created.repo_full_name} (${created.provider}) policy saved.`,
      });
    } catch (err) {
      toast.error("Failed to save integration", {
        description: err instanceof Error ? err.message : "Invalid repository format.",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleTogglePolicy = async (
    item: CiIntegrationRecord,
    patch: { auto_fix_enabled?: boolean; auto_open_pr?: boolean },
  ) => {
    try {
      const updated = await updateCiIntegration(item.id, patch);
      setIntegrations((curr) => curr.map((r) => (r.id === item.id ? updated : r)));
      toast.success(`Updated policy for ${item.repo_full_name}`);
    } catch {
      toast.error("Failed to update policy");
    }
  };

  const handleTestWebhook = async (item: CiIntegrationRecord) => {
    setBusyRepoId(item.id);
    try {
      const res = await testCiIntegration(item.id);
      toast.success(`Webhook & Policy Check: ${res.repo}`, {
        description: res.message,
      });
    } catch (err) {
      toast.error("Webhook test failed", {
        description: err instanceof Error ? err.message : "Backend error.",
      });
    } finally {
      setBusyRepoId(null);
    }
  };

  const handleScanNow = async (item: CiIntegrationRecord) => {
    setBusyRepoId(item.id);
    try {
      const job = await triggerCiScan(item.id);
      toast.success(`Scan started for ${item.repo_full_name}`, {
        description: `Scan ID: ${job.scan_id}`,
      });
      onScanStarted?.(job.scan_id);
    } catch (err) {
      toast.error(`Unable to clone & scan ${item.repo_full_name}`, {
        description: err instanceof Error ? err.message : "Verify repository is public https:// or accessible.",
      });
    } finally {
      setBusyRepoId(null);
    }
  };

  const handleDelete = async (id: string, repo: string) => {
    try {
      await deleteCiIntegration(id);
      setIntegrations((curr) => curr.filter((item) => item.id !== id));
      toast.success(`Disconnected ${repo}`);
    } catch {
      toast.error("Unable to delete integration");
    }
  };

  const copyText = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopied(key);
    toast.success("Copied to clipboard");
    setTimeout(() => setCopied(null), 1500);
  };

  const downloadWorkflow = () => {
    if (!workflowYaml) return;
    const blob = new Blob([workflowYaml], { type: "text/yaml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "aegis-sast.yml";
    a.click();
    URL.revokeObjectURL(url);
  };

  const webhookUrl = `${API_URL}/api/v1/ci/webhook/github`;
  const hasDiff = (p: RemediationPatchRecord) => Boolean(p.unified_diff && p.unified_diff.trim());
  const isReady = (p: RemediationPatchRecord) => p.status === "generated" && p.verification_status === "passed" && hasDiff(p);
  // Queue for the scan picked above: ready to approve first, then needs review, then applied, then "no change".
  const rank = (p: RemediationPatchRecord) =>
    isReady(p) ? 0 : p.status === "generated" && hasDiff(p) ? 1 : p.status !== "generated" ? 2 : 3;
  const queue = patches
    .filter((p) => !effectiveScanId || p.scan_id === effectiveScanId)
    .sort((a, b) => rank(a) - rank(b));
  const pendingFixes = queue.filter((p) => p.status === "generated" && hasDiff(p)).length;
  const readyFixes = queue.filter(isReady).length;
  const appliedFixes = queue.filter((p) => p.status === "committed" || p.status === "pr_opened").length;

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background p-5 sm:p-6">
      <div className="mx-auto w-full max-w-[1440px] space-y-4">
        <PageHeader
          title="CI/CD & Auto-Fix PR Center"
          subtitle="Closed-loop remediation: generate verified AI patches after any scan, approve Git commits or Pull Requests, and automate CI/CD pipelines."
          actions={
            <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
              <span className="inline-flex items-center gap-1.5 rounded border border-border bg-surface px-2.5 py-1">
                {tokenReady ? (
                  <CheckCircle2 className="h-3.5 w-3.5 text-[#079455]" />
                ) : (
                  <XCircle className="h-3.5 w-3.5 text-muted-foreground" />
                )}
                GITHUB_TOKEN: {tokenReady ? "Ready" : "Not set"}
              </span>
              <span className="inline-flex items-center gap-1.5 rounded border border-border bg-surface px-2.5 py-1">
                {webhookReady ? (
                  <CheckCircle2 className="h-3.5 w-3.5 text-[#079455]" />
                ) : (
                  <XCircle className="h-3.5 w-3.5 text-muted-foreground" />
                )}
                Webhook HMAC: {webhookReady ? "Enforced" : "Open"}
              </span>
              <Button
                size="sm"
                variant="outline"
                onClick={() => void loadAll()}
                className="h-8 gap-1.5 rounded text-xs"
              >
                <RefreshCw className="h-3.5 w-3.5" /> Refresh
              </Button>
            </div>
          }
        />

        {/* Compact 3-Step Workflow Banner */}
        <div className="grid gap-3 md:grid-cols-3">
          <div className="dashboard-card flex items-start gap-3 p-3.5">
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary/12 font-mono text-[11px] font-bold text-primary">
              1
            </span>
            <div className="min-w-0">
              <div className="text-[12.5px] font-semibold text-foreground">Scan &amp; Generate AI Fixes</div>
              <p className="mt-0.5 text-[11.5px] text-muted-foreground">
                Pick any completed scan and generate AST/Security-verified diffs ({readyFixes} ready to approve, {pendingFixes - readyFixes} failed the gate).
              </p>
            </div>
          </div>
          <div className="dashboard-card flex items-start gap-3 p-3.5">
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary/12 font-mono text-[11px] font-bold text-primary">
              2
            </span>
            <div className="min-w-0">
              <div className="text-[12.5px] font-semibold text-foreground">Approve → Git Commit / PR</div>
              <p className="mt-0.5 text-[11.5px] text-muted-foreground">
                Approve verified diffs to commit safely to <code>aegis-fix/*</code> or open a GitHub PR ({appliedFixes} applied).
              </p>
            </div>
          </div>
          <div className="dashboard-card flex items-start gap-3 p-3.5">
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary/12 font-mono text-[11px] font-bold text-primary">
              3
            </span>
            <div className="min-w-0">
              <div className="text-[12.5px] font-semibold text-foreground">Automate in CI/CD</div>
              <p className="mt-0.5 text-[11.5px] text-muted-foreground">
                Connect repositories ({integrations.length} active) or drop GitHub Actions YAML to gate every PR.
              </p>
            </div>
          </div>
        </div>

        {/* Unified 3-Tab Operations Workspace */}
        <Panel noPadding>
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface-muted/60 px-4">
            <div className="flex items-center gap-5 text-xs font-medium">
              {(
                [
                  ["fixes", `AI Fix Approval Queue (${queue.length})`, Wrench],
                  ["repos", `Connected Repositories (${integrations.length})`, GitBranch],
                  ["setup", "Pipeline Setup (GitHub Actions & Webhook)", Webhook],
                ] as const
              ).map(([id, label, Icon]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setActiveTab(id)}
                  className={`flex items-center gap-1.5 border-b-2 py-3 transition-colors ${
                    activeTab === id
                      ? "border-primary font-semibold text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground"
                  }`}
                >
                  <Icon strokeWidth={1.6} className="h-3.5 w-3.5" />
                  {label}
                </button>
              ))}
            </div>
          </div>

          {/* TAB 1: AI Fix Approval Queue & Git Commit / PR */}
          {activeTab === "fixes" && (
            <div className="p-4 space-y-4">
              {/* Generate AI Fixes Control Bar (Fixes ALL matching findings in parallel) */}
              <div className="space-y-3 rounded border border-border bg-surface-muted/50 px-4 py-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-xs font-semibold text-foreground">Target Scan:</span>
                    <select
                      value={effectiveScanId}
                      onChange={(e) => setTargetScanId(e.target.value)}
                      aria-label="Select completed scan for AI Auto-Fix"
                      className="h-8.5 min-w-[230px] rounded border border-input bg-surface px-2.5 text-xs text-foreground outline-none focus:border-primary"
                    >
                      {completedScans.length === 0 ? (
                        <option value="">No completed scans yet</option>
                      ) : (
                        completedScans.map(({ project, scan }) => (
                          <option key={scan.scan_id} value={scan.scan_id}>
                            {project.name} · {scan.total_findings ?? 0} issues ({scan.scan_id.slice(-10)})
                          </option>
                        ))
                      )}
                    </select>
                    <select
                      value={fixSeverity}
                      onChange={(e) =>
                        setFixSeverity(e.target.value as "all" | "critical" | "high" | "medium")
                      }
                      aria-label="Severity scope to auto-fix"
                      className="h-8.5 rounded border border-input bg-surface px-2.5 text-xs text-foreground outline-none focus:border-primary"
                    >
                      <option value="all">All Actionable Issues</option>
                      <option value="critical">All Critical</option>
                      <option value="high">All Critical + High</option>
                      <option value="medium">All Medium+</option>
                    </select>
                    <label className="flex cursor-pointer items-center gap-1.5 text-xs text-muted-foreground">
                      <input
                        type="checkbox"
                        checked={onlyConfirmed}
                        onChange={(e) => setOnlyConfirmed(e.target.checked)}
                        className="accent-primary"
                      />
                      Confirmed only
                    </label>
                  </div>
                  <div className="flex items-center gap-2">
                    {readyFixes > 0 && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={approvingAll}
                        onClick={() => void handleApproveAllVerified()}
                        className="h-8.5 gap-1.5 rounded text-xs"
                      >
                        <GitCommitHorizontal className="h-3.5 w-3.5" />
                        {approvingAll ? "Committing..." : `Approve all ready (${readyFixes})`}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      disabled={!effectiveScanId || generatingBatch}
                      onClick={() => void handleGenerateBatch()}
                      className="h-8.5 gap-1.5 rounded bg-primary px-3.5 text-xs font-medium text-primary-foreground"
                    >
                      {generatingBatch ? (
                        <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Wrench className="h-3.5 w-3.5" />
                      )}
                      {generatingBatch ? "AI Fixing All..." : "AI Auto-Fix All"}
                    </Button>
                  </div>
                </div>

                {fixJob && (fixJob.status === "queued" || fixJob.status === "running") && (
                  <div className="space-y-1.5 border-t border-border pt-2.5">
                    <div className="flex items-center justify-between text-[11.5px]">
                      <span className="flex items-center gap-2 font-medium text-foreground">
                        <LoaderCircle className="h-3.5 w-3.5 animate-spin text-primary" />
                        AI Remediation running ({fixJob.processed}/{fixJob.total}) ·{" "}
                        <span className="font-mono text-muted-foreground">
                          {fixJob.current_file || "analyzing..."}
                        </span>
                      </span>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {fixJob.generated.length} generated · {fixJob.skipped.length} skipped
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-border">
                      <div
                        className="h-full bg-primary transition-all duration-300"
                        style={{
                          width: `${fixJob.total > 0 ? Math.round((fixJob.processed / fixJob.total) * 100) : 0}%`,
                        }}
                      />
                    </div>
                  </div>
                )}
              </div>

              {/* Patches List */}
              {loading && patches.length === 0 ? (
                <div className="py-10 text-center text-xs text-muted-foreground">
                  Loading AI remediation queue...
                </div>
              ) : queue.length === 0 ? (
                <EmptyState
                  title="No AI fixes for this scan yet"
                  description="Choose a scan above and click 'AI Auto-Fix All' (or 'AI Auto-Fix' on the Issues page) to propose verified code fixes you can approve and commit to Git."
                />
              ) : (
                <div className="space-y-3">
                  {queue.map((patch) => {
                    const isOpen = expandedPatchId === patch.id;
                    const noChange = !hasDiff(patch);
                    const verified = patch.verification_status === "passed" && !noChange;
                    const gateDetails = patch.verification_log?.details ?? [];
                    const isApplied = patch.status === "committed" || patch.status === "pr_opened";
                    const busy = applyingPatchId === patch.id;
                    return (
                      <div
                        key={patch.id}
                        className="overflow-hidden rounded border border-border bg-surface"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                          <button
                            type="button"
                            onClick={() => setExpandedPatchId(isOpen ? null : patch.id)}
                            className="flex min-w-0 flex-1 items-center gap-2.5 text-left"
                          >
                            {isOpen ? (
                              <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" />
                            ) : (
                              <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground" />
                            )}
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-[12.5px] font-semibold text-foreground">
                                  {patch.file_path}
                                </span>
                                {patch.cwe_id && (
                                  <span className="rounded border border-border bg-surface-muted px-1.5 py-0.5 font-mono text-[10px] font-semibold text-foreground">
                                    {patch.cwe_id}
                                  </span>
                                )}
                                <span className="rounded border border-primary/25 bg-primary/8 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-primary">
                                  {patch.generator === "ai" ? "LLM AI" : "Static Rule"}
                                </span>
                                <span
                                  className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                                    noChange
                                      ? "border-border bg-surface-muted text-muted-foreground"
                                      : verified
                                        ? "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
                                        : "border-[#d92d20]/30 bg-[#d92d20]/10 text-[#d92d20]"
                                  }`}
                                  title={gateDetails.join("\n") || undefined}
                                >
                                  <ShieldCheck className="h-3 w-3" />
                                  {noChange ? "No diff" : `Gate: ${patch.verification_status}`}
                                </span>
                                <span
                                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                                    isApplied
                                      ? "border-primary/30 bg-primary/10 text-primary"
                                      : "border-border bg-surface-muted text-muted-foreground"
                                  }`}
                                >
                                  {patch.status === "pr_opened"
                                    ? "PR Opened"
                                    : patch.status === "committed"
                                      ? `Committed (${patch.git_branch || "branch"})`
                                      : noChange
                                        ? "No change needed"
                                        : verified
                                          ? "Ready to approve"
                                          : "Needs manual review"}
                                </span>
                              </div>
                              <p className="mt-0.5 truncate text-[12px] text-muted-foreground">
                                {patch.explanation || patch.title}
                              </p>
                            </div>
                          </button>

                          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                            {!isApplied && !noChange && (
                              <>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  disabled={busy || !verified}
                                  onClick={() => void handleApprovePatch(patch, false)}
                                  className="h-8 gap-1.5 rounded text-xs"
                                  title="Apply patch to dedicated aegis-fix/* branch and commit locally"
                                >
                                  {busy ? (
                                    <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                                  ) : (
                                    <GitCommitHorizontal className="h-3.5 w-3.5" />
                                  )}
                                  Approve &amp; Commit
                                </Button>
                                <Button
                                  size="sm"
                                  disabled={busy || !verified}
                                  onClick={() => void handleApprovePatch(patch, true)}
                                  className="h-8 gap-1.5 rounded bg-primary px-3 text-xs font-medium text-primary-foreground"
                                  title="Commit to aegis-fix/*, push to remote, and open GitHub Pull Request"
                                >
                                  <GitPullRequest className="h-3.5 w-3.5" />
                                  Approve &amp; Open PR
                                </Button>
                              </>
                            )}
                            {patch.pr_url && (
                              <a
                                href={patch.pr_url}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex h-8 items-center gap-1 rounded border border-primary/30 bg-primary/10 px-2.5 text-xs font-medium text-primary hover:underline"
                              >
                                View PR <ExternalLink className="h-3 w-3" />
                              </a>
                            )}
                            {!noChange && <Button
                              size="sm"
                              variant="outline"
                              onClick={() => downloadSinglePatch(patch)}
                              className="h-8 gap-1 rounded px-2.5 text-xs"
                              title="Download unified .patch file"
                            >
                              <Download className="h-3.5 w-3.5" /> .patch
                            </Button>}
                          </div>
                        </div>

                        {isOpen && (
                          <>
                          {!verified && !noChange && gateDetails.length > 0 && (
                            <ul className="space-y-0.5 border-t border-border bg-[#d92d20]/5 px-4 py-2.5 text-[11.5px] text-foreground">
                              <li className="font-semibold text-[#d92d20]">Why the verification gate failed</li>
                              {gateDetails.map((d, i) => <li key={i} className="break-words font-mono">{d}</li>)}
                            </ul>
                          )}
                          {noChange ? (
                            <p className="border-t border-border px-4 py-3 text-[12px] text-muted-foreground">
                              The model concluded this finding needs no code change. Read its reasoning above; if you agree, mark the finding as a false positive on the Issues page.
                            </p>
                          ) : (
                          <div className="border-t border-border bg-[#0d1117] p-3.5 font-mono text-[11.5px] leading-5 text-[#e6edf3]">
                            <pre className="overflow-x-auto whitespace-pre">
                              {patch.unified_diff.split("\n").map((line, i) => (
                                <div
                                  key={i}
                                  className={
                                    line.startsWith("+") && !line.startsWith("+++")
                                      ? "bg-emerald-500/15 text-emerald-300"
                                      : line.startsWith("-") && !line.startsWith("---")
                                        ? "bg-rose-500/15 text-rose-300"
                                        : line.startsWith("@@")
                                          ? "text-sky-300"
                                          : ""
                                  }
                                >
                                  {line}
                                </div>
                              ))}
                            </pre>
                          </div>
                          )}
                          </>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* TAB 2: Connected Repositories & Live Policies */}
          {activeTab === "repos" && (
            <div className="p-4 space-y-4">
              <form
                onSubmit={(e) => void handleConnect(e)}
                className="rounded border border-border bg-surface-muted/40 p-4 space-y-3"
              >
                <div className="text-[12.5px] font-semibold text-foreground">
                  Connect GitHub / GitLab Repository
                </div>
                <div className="grid gap-3 md:grid-cols-[130px_minmax(0,1fr)_160px_auto]">
                  <select
                    value={provider}
                    onChange={(e) => setProvider(e.target.value as "github" | "gitlab")}
                    className="h-9 rounded border border-input bg-surface px-2.5 text-xs text-foreground outline-none focus:border-primary"
                  >
                    <option value="github">GitHub</option>
                    <option value="gitlab">GitLab</option>
                  </select>
                  <Input
                    value={repoName}
                    onChange={(e) => setRepoName(e.target.value)}
                    placeholder="owner/repository (e.g. PhucQuan/MultiAgent-SAST)"
                    className="h-9 rounded border-input bg-surface font-mono text-xs text-foreground"
                  />
                  <select
                    value={minSeverity}
                    onChange={(e) =>
                      setMinSeverity(e.target.value as "critical" | "high" | "medium")
                    }
                    className="h-9 rounded border border-input bg-surface px-2.5 text-xs text-foreground outline-none focus:border-primary"
                  >
                    <option value="critical">Fix: Critical only</option>
                    <option value="high">Fix: Critical + High</option>
                    <option value="medium">Fix: Medium+</option>
                  </select>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={saving}
                    className="h-9 gap-1.5 rounded bg-primary px-4 text-xs font-medium text-primary-foreground"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {saving ? "Saving..." : "Connect Repo"}
                  </Button>
                </div>

                <div className="flex flex-wrap items-center gap-5 text-xs text-muted-foreground">
                  <label className="flex cursor-pointer items-center gap-2">
                    <input
                      type="checkbox"
                      checked={autoFix}
                      onChange={(e) => setAutoFix(e.target.checked)}
                      className="accent-primary"
                    />
                    Auto-generate verified AI patches on push/PR
                  </label>
                  <label className="flex cursor-pointer items-center gap-2">
                    <input
                      type="checkbox"
                      checked={autoPr}
                      onChange={(e) => setAutoPr(e.target.checked)}
                      className="accent-primary"
                    />
                    Open Pull Request on <code>aegis-fix/*</code> branch
                  </label>
                </div>
              </form>

              <div className="overflow-x-auto rounded border border-border">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-surface-muted text-[10.5px] font-semibold uppercase tracking-wider text-muted-foreground">
                    <tr>
                      <th className="px-4 py-2.5">Repository</th>
                      <th className="px-3 py-2.5">Provider</th>
                      <th className="px-3 py-2.5">AI Auto-Fix</th>
                      <th className="px-3 py-2.5">Auto-PR</th>
                      <th className="px-4 py-2.5 text-right">Operations</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {integrations.map((item) => {
                      const isBusy = busyRepoId === item.id;
                      return (
                        <tr key={item.id} className="hover:bg-surface-muted/40">
                          <td className="px-4 py-3 font-mono font-semibold text-foreground">
                            <span className="inline-flex items-center gap-1.5">
                              <GitBranch className="h-3.5 w-3.5 text-muted-foreground" />
                              {item.repo_full_name}
                            </span>
                          </td>
                          <td className="px-3 py-3 font-mono text-[11px] uppercase text-muted-foreground">
                            {item.provider}
                          </td>
                          <td className="px-3 py-3">
                            <button
                              type="button"
                              onClick={() =>
                                void handleTogglePolicy(item, {
                                  auto_fix_enabled: !item.auto_fix_enabled,
                                })
                              }
                              className={`rounded border px-2 py-0.5 font-mono text-[10.5px] font-semibold transition-colors ${
                                item.auto_fix_enabled
                                  ? "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
                                  : "border-border bg-surface-muted text-muted-foreground"
                              }`}
                              title="Click to toggle AI Auto-Fix"
                            >
                              {item.auto_fix_enabled
                                ? `ON (${item.auto_fix_min_severity}+)`
                                : "OFF (Scan only)"}
                            </button>
                          </td>
                          <td className="px-3 py-3">
                            <button
                              type="button"
                              onClick={() =>
                                void handleTogglePolicy(item, {
                                  auto_open_pr: !item.auto_open_pr,
                                })
                              }
                              className={`rounded border px-2 py-0.5 font-mono text-[10.5px] transition-colors ${
                                item.auto_open_pr
                                  ? "border-primary/30 bg-primary/10 text-primary"
                                  : "border-border bg-surface-muted text-muted-foreground"
                              }`}
                              title="Click to toggle Auto-PR"
                            >
                              {item.auto_open_pr ? "Branch + PR" : "Branch only"}
                            </button>
                          </td>
                          <td className="px-4 py-3 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={isBusy}
                                onClick={() => void handleScanNow(item)}
                                className="h-7.5 gap-1 rounded px-2.5 text-[11.5px]"
                              >
                                <Play className="h-3 w-3 fill-current" /> Scan Now
                              </Button>
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={isBusy}
                                onClick={() => void handleTestWebhook(item)}
                                className="h-7.5 gap-1 rounded px-2.5 text-[11.5px]"
                              >
                                <Webhook className="h-3 w-3" /> Test
                              </Button>
                              <button
                                type="button"
                                onClick={() => void handleDelete(item.id, item.repo_full_name)}
                                className="rounded p-1.5 text-muted-foreground hover:bg-surface-muted hover:text-[#d92d20]"
                                title="Disconnect repository"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                    {integrations.length === 0 && (
                      <tr>
                        <td colSpan={5} className="px-4 py-8 text-center text-xs text-muted-foreground">
                          No repositories connected yet. Add an <code>owner/repo</code> above to run 1-click Git scans and automated PR fixes.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 3: Pipeline Setup (GitHub Actions & Webhook) */}
          {activeTab === "setup" && (
            <div className="grid gap-4 p-4 lg:grid-cols-[minmax(0,1.2fr)_minmax(340px,0.8fr)]">
              <div className="overflow-hidden rounded border border-border">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-muted/60 px-4 py-2.5">
                  <div>
                    <div className="text-[12.5px] font-semibold text-foreground">
                      Option A · GitHub Actions Workflow (Recommended)
                    </div>
                    <div className="font-mono text-[10.5px] text-muted-foreground">
                      Save as <code>.github/workflows/aegis-sast.yml</code> in your repository
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={downloadWorkflow}
                      className="h-7.5 gap-1.5 rounded text-xs"
                    >
                      <Download className="h-3.5 w-3.5" /> Download YAML
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => copyText("yaml", workflowYaml)}
                      className="h-7.5 gap-1.5 rounded text-xs"
                    >
                      {copied === "yaml" ? (
                        <Check className="h-3.5 w-3.5 text-[#079455]" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {copied === "yaml" ? "Copied" : "Copy"}
                    </Button>
                  </div>
                </div>
                <pre className="max-h-[420px] overflow-auto bg-[#0d1117] p-4 font-mono text-[11.5px] leading-5.5 text-[#e6edf3]">
                  {workflowYaml || "Loading workflow template..."}
                </pre>
              </div>

              <div className="space-y-4">
                <div className="rounded border border-border bg-surface p-4 space-y-2.5">
                  <div className="text-[12.5px] font-semibold text-foreground">
                    Option B · Webhook &amp; Auto-PR Server
                  </div>
                  <p className="text-[12px] text-muted-foreground">
                    Point your GitHub repository webhook (<code>push</code> and <code>pull_request</code> events, Content-Type <code>application/json</code>) to:
                  </p>
                  <div className="flex items-center gap-2">
                    <code className="flex-1 truncate rounded border border-border bg-surface-muted px-2.5 py-1.5 font-mono text-[11px] text-foreground">
                      {webhookUrl}
                    </code>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => copyText("webhook", webhookUrl)}
                      className="h-8 rounded text-xs"
                    >
                      {copied === "webhook" ? "Copied" : "Copy"}
                    </Button>
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    Note: GitHub cannot reach <code>localhost</code> directly — expose port 8000 via a public domain, reverse proxy, or <code>ngrok http 8000</code> for live webhooks.
                  </p>
                </div>

                <div className="rounded border border-border bg-surface p-4 space-y-2">
                  <div className="text-[12.5px] font-semibold text-foreground">
                    Server Environment Secrets (<code>.env.local</code>)
                  </div>
                  <p className="text-[12px] text-muted-foreground">
                    To enable automatic GitHub Pull Requests and HMAC-SHA256 webhook verification, add these keys on the backend host and restart <code>python -m aegis serve</code>:
                  </p>
                  <pre className="overflow-x-auto rounded bg-[#0d1117] p-3 font-mono text-[11px] leading-5 text-[#e6edf3]">
{`GITHUB_TOKEN=ghp_your_repo_pat_here
AEGIS_WEBHOOK_SECRET=your_random_hmac_secret`}
                  </pre>
                </div>
              </div>
            </div>
          )}
        </Panel>
      </div>
    </main>
  );
}
