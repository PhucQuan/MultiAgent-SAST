"use client";

import { useEffect, useState } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  GitBranch,
  Plus,
  Trash2,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  deleteCiIntegration,
  getCiWorkflowTemplate,
  listCiIntegrations,
  saveCiIntegration,
  type CiIntegrationRecord,
} from "@/lib/aegis-api";

const API_URL = process.env.NEXT_PUBLIC_AEGIS_API_URL || "http://localhost:8000";

export function IntegrationsPage() {
  const [integrations, setIntegrations] = useState<CiIntegrationRecord[]>([]);
  const [webhookReady, setWebhookReady] = useState(false);
  const [tokenReady, setTokenReady] = useState(false);
  const [workflowYaml, setWorkflowYaml] = useState("");
  const [copied, setCopied] = useState<string | null>(null);

  // Form state for connecting a real repository
  const [provider, setProvider] = useState<"github" | "gitlab">("github");
  const [repoName, setRepoName] = useState("");
  const [autoFix, setAutoFix] = useState(true);
  const [minSeverity, setMinSeverity] = useState<"critical" | "high" | "medium">("high");
  const [autoPr, setAutoPr] = useState(true);
  const [saving, setSaving] = useState(false);

  const loadAll = async () => {
    try {
      const data = await listCiIntegrations();
      setIntegrations(data.integrations);
      setWebhookReady(data.webhook_secret_configured);
      setTokenReady(data.github_token_configured);
    } catch {
      // Backend offline
    }
    try {
      const tpl = await getCiWorkflowTemplate();
      setWorkflowYaml(tpl.content);
    } catch {
      // Ignore
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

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
      toast.success("Repository CI/CD policy saved", {
        description: `${created.repo_full_name} connected (${created.provider}).`,
      });
    } catch (err) {
      toast.error("Failed to save integration", {
        description: err instanceof Error ? err.message : "Invalid repository format.",
      });
    } finally {
      setSaving(false);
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

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background p-4 sm:p-6">
      <div className="mx-auto w-full max-w-[1280px] space-y-4">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
          <div>
            <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-foreground">
              CI/CD & Auto-PR Automation
            </h1>
            <p className="mt-0.5 text-[12px] text-muted-foreground">
              Connect repositories, configure AI Auto-Fix Pull Request policies, and manage incoming CI webhooks.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[11.5px]">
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
          </div>
        </header>

        {/* Connect Repository Form (Persisted in DB) */}
        <section className="dashboard-card p-4">
          <h2 className="text-[13px] font-semibold text-foreground">
            Connect Repository & Auto-Fix Policy
          </h2>
          <form
            onSubmit={(e) => void handleConnect(e)}
            className="mt-3 grid gap-3 md:grid-cols-[130px_minmax(0,1fr)_150px_auto]"
          >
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
              placeholder="owner/repository (e.g. acme/payments-api)"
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
          </form>

          <div className="mt-3 flex flex-wrap items-center gap-5 text-xs text-muted-foreground">
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={autoFix}
                onChange={(e) => setAutoFix(e.target.checked)}
                className="accent-primary"
              />
              Enable AI Remediation + Verification Gate on push/PR
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={autoPr}
                onChange={(e) => setAutoPr(e.target.checked)}
                className="accent-primary"
              />
              Automatically open Pull Request on verified fix branch (<code>aegis-fix/*</code>)
            </label>
          </div>
        </section>

        {/* Connected Repositories Table */}
        <section className="dashboard-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
            <h2 className="text-[13px] font-semibold text-foreground">
              Connected Repositories ({integrations.length})
            </h2>
            <div className="flex items-center gap-2 font-mono text-[11px] text-muted-foreground">
              <span>Webhook: {webhookUrl}</span>
              <button
                type="button"
                onClick={() => copyText("webhook", webhookUrl)}
                className="rounded border border-border bg-surface px-1.5 py-0.5 text-foreground hover:bg-surface-muted"
              >
                {copied === "webhook" ? "Copied" : "Copy URL"}
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead className="border-b border-border bg-surface-muted text-[10.5px] font-semibold uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-4 py-2">Repository</th>
                  <th className="px-3 py-2">Provider</th>
                  <th className="px-3 py-2">Auto-Fix Policy</th>
                  <th className="px-3 py-2">Auto-PR</th>
                  <th className="px-4 py-2 text-right">Remove</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {integrations.map((item) => (
                  <tr key={item.id} className="hover:bg-surface-muted/50">
                    <td className="px-4 py-2.5 font-mono font-medium text-foreground">
                      <span className="inline-flex items-center gap-1.5">
                        <GitBranch className="h-3.5 w-3.5 text-muted-foreground" />
                        {item.repo_full_name}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 uppercase font-mono text-[11px] text-muted-foreground">
                      {item.provider}
                    </td>
                    <td className="px-3 py-2.5">
                      {item.auto_fix_enabled ? (
                        <span className="rounded border border-[#079455]/30 bg-[#079455]/10 px-1.5 py-0.5 font-mono text-[10.5px] text-[#079455]">
                          ON ({item.auto_fix_min_severity}+)
                        </span>
                      ) : (
                        <span className="rounded border border-border bg-surface-muted px-1.5 py-0.5 font-mono text-[10.5px] text-muted-foreground">
                          SCAN ONLY
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-foreground">
                      {item.auto_open_pr ? "Branch + PR" : "Branch only"}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => void handleDelete(item.id, item.repo_full_name)}
                        className="rounded p-1 text-muted-foreground hover:bg-surface-muted hover:text-[#d92d20]"
                        title="Disconnect repository"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
                {!integrations.length && (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-xs text-muted-foreground">
                      No repositories connected yet. Add an <code>owner/repo</code> above to enable automated CI/CD scanning and Auto-PR policies.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* Ready-to-Download GitHub Actions Workflow */}
        <section className="dashboard-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
            <div>
              <h2 className="text-[13px] font-semibold text-foreground">
                GitHub Actions Workflow
              </h2>
              <p className="font-mono text-[10.5px] text-muted-foreground">
                .github/workflows/aegis-sast.yml
              </p>
            </div>
            <div className="flex items-center gap-2">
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
          <pre className="overflow-x-auto bg-[#0d1117] p-4 font-mono text-[11.5px] leading-5.5 text-[#e6edf3]">
            {workflowYaml || "Loading workflow template..."}
          </pre>
        </section>
      </div>
    </main>
  );
}
