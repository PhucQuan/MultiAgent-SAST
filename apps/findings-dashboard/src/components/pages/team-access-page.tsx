"use client";

import { useEffect, useState } from "react";
import {
  Activity,
  Copy,
  KeyRound,
  Plus,
  Trash2,
  UserCheck,
  Users,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useSession } from "@/components/auth-gate";
import { formatDateTime } from "@/lib/dashboard-ui";
import {
  createAccessKey,
  createAdminToken,
  createAdminUser,
  deleteAdminUser,
  listAdminAuditLogs,
  listAdminTokens,
  listAdminUsers,
  revokeAdminToken,
  updateAdminUser,
  type AdminTokenRecord,
  type AdminUserRecord,
  type AuditLogRecord,
} from "@/lib/aegis-api";

export function TeamAccessPage() {
  const { session, can } = useSession();
  const [freshKey, setFreshKey] = useState<{ email: string; secret: string } | null>(null);
  const [tab, setTab] = useState<"members" | "tokens" | "audit">("members");
  const [users, setUsers] = useState<AdminUserRecord[]>([]);
  const [tokens, setTokens] = useState<AdminTokenRecord[]>([]);
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);

  // Invite form
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("analyst");

  // Token form
  const [tokenName, setTokenName] = useState("");
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    "scan:write",
    "ci:webhook",
  ]);
  const [freshSecret, setFreshSecret] = useState<string | null>(null);
  const AVAILABLE_SCOPES = ["scan:write", "scan:read", "ci:webhook"];
  const toggleScope = (scope: string) =>
    setSelectedScopes((curr) =>
      curr.includes(scope) ? curr.filter((s) => s !== scope) : [...curr, scope],
    );

  const refresh = async () => {
    try {
      const [u, t, l] = await Promise.all([
        listAdminUsers(),
        listAdminTokens(),
        listAdminAuditLogs(),
      ]);
      setUsers(u);
      setTokens(t);
      setLogs(l);
    } catch {
      // Backend offline
    }
  };

  useEffect(() => {
    // Tải dữ liệu một lần khi mở trang; setState diễn ra sau await nên không gây render dây chuyền.
    // eslint-disable-next-line react-hooks/set-state-in-effect, react-hooks/exhaustive-deps
    void refresh();
  }, []);

  const handleAddUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !email.trim()) {
      toast.error("Name and email are required.");
      return;
    }
    try {
      await createAdminUser({ name: name.trim(), email: email.trim(), role });
      setName("");
      setEmail("");
      toast.success("Member added");
      await refresh();
    } catch (err) {
      toast.error("Failed to add member", {
        description: err instanceof Error ? err.message : "Request failed.",
      });
    }
  };

  const handleRoleChange = async (userId: string, nextRole: string) => {
    try {
      await updateAdminUser(userId, { role: nextRole });
      toast.success("Role updated");
      await refresh();
    } catch {
      toast.error("Unable to update role");
    }
  };

  const handleIssueKey = async (user: AdminUserRecord) => {
    try {
      setFreshKey({ email: user.email, secret: await createAccessKey(user.id) });
      await refresh();
    } catch (err) {
      toast.error("Unable to issue a sign-in key", { description: err instanceof Error ? err.message : undefined });
    }
  };

  const handleToggleStatus = async (user: AdminUserRecord) => {
    const nextStatus = user.status === "active" ? "suspended" : "active";
    try {
      await updateAdminUser(user.id, { status: nextStatus });
      toast.success(nextStatus === "active" ? "Account reactivated" : "Account suspended");
      await refresh();
    } catch {
      toast.error("Unable to update account status");
    }
  };

  const handleDeleteUser = async (user: AdminUserRecord) => {
    try {
      await deleteAdminUser(user.id);
      toast.success(`Removed ${user.email}`);
      await refresh();
    } catch (err) {
      toast.error("Unable to remove user", {
        description: err instanceof Error ? err.message : undefined,
      });
    }
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tokenName.trim()) {
      toast.error("Enter a descriptive token name.");
      return;
    }
    try {
      const created = await createAdminToken({
        name: tokenName.trim(),
        scopes: selectedScopes.length ? selectedScopes.join(",") : "scan:write",
      });
      setFreshSecret(created.secret ?? null);
      setTokenName("");
      toast.success("API token created — copy it now");
      await refresh();
    } catch {
      toast.error("Unable to create token");
    }
  };

  const handleRevokeToken = async (tokenId: string) => {
    try {
      await revokeAdminToken(tokenId);
      toast.success("Token revoked");
      await refresh();
    } catch {
      toast.error("Unable to revoke token");
    }
  };

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background p-5 sm:p-6">
      <div className="mx-auto w-full max-w-[1280px] space-y-5">
        <header className="border-b border-border pb-4">
          <h1 className="text-[22px] font-semibold tracking-[-0.02em] text-foreground">
            Team & access
          </h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            Members and their roles, tokens for CI pipelines, and a log of every change.
          </p>
        </header>

        {session && !session.auth_required && (
          <div role="status" className="rounded border border-[#f79009]/40 bg-[#f79009]/10 px-4 py-3 text-[12.5px] text-foreground">
            <strong>Sign-in is off.</strong> Anyone who can reach this address has full access. That is fine on your own
            machine. Before sharing the server, start it with <code className="font-mono">AEGIS_AUTH=required</code>; it turns on
            by itself when the server listens beyond this machine.
          </div>
        )}
        {!can("admin") && (
          <div role="status" className="rounded border border-border bg-surface-muted px-4 py-3 text-[12.5px] text-foreground">
            Managing members and keys needs the Admin role.
          </div>
        )}
        {freshKey && (
          <SecretBox label={`Sign-in key for ${freshKey.email}. Copy it now, it is shown only once:`} secret={freshKey.secret} onClose={() => setFreshKey(null)} />
        )}

        {/* Underline Tabs */}
        <div className="flex items-center gap-6 border-b border-border text-[13px] font-medium">
          {(
            [
              ["members", `Members & Roles (${users.length})`, Users],
              ["tokens", `CI tokens (${tokens.filter((t) => !t.revoked).length})`, KeyRound],
              ["audit", `Audit log (${logs.length})`, Activity],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`flex items-center gap-2 border-b-2 pb-2.5 transition-colors ${
                tab === id
                  ? "border-primary font-semibold text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              }`}
            >
              <Icon strokeWidth={1.6} className="h-4 w-4" />
              {label}
            </button>
          ))}
        </div>

        {tab === "members" ? (
          <div className="space-y-4">
            {/* Add Member Form */}
            <section className="dashboard-card p-5">
              <h2 className="text-[14px] font-semibold text-foreground">Add Workspace Member</h2>
              <form
                onSubmit={(e) => void handleAddUser(e)}
                className="mt-3 grid gap-3 md:grid-cols-[1fr_1.2fr_180px_auto]"
              >
                <Input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Full name"
                  className="h-9.5 rounded border-input bg-surface text-[13px]"
                />
                <Input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@company.com"
                  className="h-9.5 rounded border-input bg-surface text-[13px]"
                />
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="h-9.5 rounded border border-input bg-surface px-2.5 text-[13px] text-foreground outline-none focus:border-primary"
                >
                  <option value="admin">Admin</option>
                  <option value="analyst">Security Analyst</option>
                  <option value="developer">Developer</option>
                  <option value="viewer">Viewer</option>
                </select>
                <Button
                  type="submit"
                  className="h-9.5 gap-1.5 rounded bg-primary px-4 text-[13px] font-medium text-primary-foreground"
                >
                  <Plus className="h-4 w-4" /> Add Member
                </Button>
              </form>
            </section>

            {/* Members Table */}
            <section className="dashboard-card overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full min-w-[680px] text-left text-[13px]">
                  <thead className="border-b border-border bg-surface-muted text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                    <tr>
                      <th className="px-4 py-3">Member</th>
                      <th className="px-3 py-3">Role</th>
                      <th className="px-3 py-3">Status</th>
                      <th className="px-3 py-3">Joined</th>
                      <th className="px-4 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {users.map((u) => (
                      <tr key={u.id} className="hover:bg-surface-muted/50">
                        <td className="px-4 py-3">
                          <div className="font-medium text-foreground">{u.name}</div>
                          <div className="font-mono text-[11.5px] text-muted-foreground">{u.email}</div>
                        </td>
                        <td className="px-3 py-3">
                          <select
                            value={u.role}
                            disabled={u.id === "usr_admin_default"}
                            onChange={(e) => void handleRoleChange(u.id, e.target.value)}
                            className="h-8 rounded border border-border bg-surface px-2 text-[12px] text-foreground outline-none focus:border-primary disabled:opacity-60"
                          >
                            <option value="admin">Admin</option>
                            <option value="analyst">Security Analyst</option>
                            <option value="developer">Developer</option>
                            <option value="viewer">Viewer</option>
                          </select>
                        </td>
                        <td className="px-3 py-3">
                          <span
                            className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] uppercase ${
                              u.status === "active"
                                ? "border-[#079455]/30 bg-[#079455]/10 text-[#079455]"
                                : "border-[#d92d20]/30 bg-[#d92d20]/10 text-[#d92d20]"
                            }`}
                          >
                            {u.status}
                          </span>
                        </td>
                        <td className="px-3 py-3 font-mono text-[12px] text-muted-foreground">
                          {formatDateTime(u.created_at)}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <Button size="sm" variant="outline" onClick={() => void handleIssueKey(u)} disabled={u.status !== "active"}
                              title="Create a new sign-in key. The member's earlier key stops working." className="h-7.5 rounded px-2.5 text-[12px]">
                              <KeyRound className="mr-1 h-3.5 w-3.5" /> New sign-in key
                            </Button>
                            {u.id !== "usr_admin_default" ? (
                              <>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => void handleToggleStatus(u)}
                                  className="h-7.5 rounded px-2.5 text-[12px]"
                                >
                                  <UserCheck className="mr-1 h-3.5 w-3.5" />
                                  {u.status === "active" ? "Suspend" : "Activate"}
                                </Button>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => void handleDeleteUser(u)}
                                  className="h-7.5 w-7.5 rounded p-0 text-muted-foreground hover:text-[#d92d20]"
                                  title="Remove member"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </>
                            ) : (
                              <span className="font-mono text-[11px] text-muted-foreground">
                                Primary Admin
                              </span>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        ) : tab === "tokens" ? (
          <div className="space-y-4">
            <section className="dashboard-card p-5">
              <h2 className="text-[14px] font-semibold text-foreground">New CI token</h2>
              <form
                onSubmit={(e) => void handleCreateToken(e)}
                className="mt-3 space-y-3"
              >
                <div className="flex flex-wrap gap-3">
                  <Input
                    value={tokenName}
                    onChange={(e) => setTokenName(e.target.value)}
                    placeholder="Token label (e.g. GitHub Actions Prod)"
                    className="h-9.5 min-w-[260px] flex-1 rounded border-input bg-surface text-[13px]"
                  />
                  <Button
                    type="submit"
                    className="h-9.5 gap-1.5 rounded bg-primary px-4 text-[13px] font-medium text-primary-foreground"
                  >
                    <Plus className="h-4 w-4" /> Create Token
                  </Button>
                </div>
                <div className="flex flex-wrap items-center gap-4 text-[12px] text-muted-foreground">
                  <span className="font-semibold uppercase tracking-wider text-[11px]">
                    Scopes:
                  </span>
                  {AVAILABLE_SCOPES.map((sc) => (
                    <label key={sc} className="flex cursor-pointer items-center gap-1.5 font-mono">
                      <input
                        type="checkbox"
                        checked={selectedScopes.includes(sc)}
                        onChange={() => toggleScope(sc)}
                        className="accent-primary"
                      />
                      {sc}
                    </label>
                  ))}
                </div>
              </form>

              {freshSecret && <div className="mt-4"><SecretBox label="Copy this token now, it is shown only once:" secret={freshSecret} onClose={() => setFreshSecret(null)} /></div>}
            </section>

            <section className="dashboard-card overflow-hidden">
              <table className="w-full min-w-[640px] text-left text-[13px]">
                <thead className="border-b border-border bg-surface-muted text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                  <tr>
                    <th className="px-4 py-3">Name</th>
                    <th className="px-3 py-3">Prefix</th>
                    <th className="px-3 py-3">Scopes</th>
                    <th className="px-3 py-3">Status</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {tokens.map((t) => (
                    <tr key={t.id} className="hover:bg-surface-muted/50">
                      <td className="px-4 py-3 font-medium text-foreground">{t.name}</td>
                      <td className="px-3 py-3 font-mono text-[12px] text-muted-foreground">
                        {t.prefix}
                      </td>
                      <td className="px-3 py-3 font-mono text-[12px] text-muted-foreground">
                        {t.scopes}
                      </td>
                      <td className="px-3 py-3 font-mono text-[11px] uppercase">
                        {t.revoked ? (
                          <span className="text-[#d92d20]">Revoked</span>
                        ) : (
                          <span className="text-[#079455]">Active</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        {!t.revoked && (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => void handleRevokeToken(t.id)}
                            className="h-7.5 rounded text-[12px] text-[#d92d20]"
                          >
                            Revoke
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {!tokens.length && (
                    <tr>
                      <td colSpan={5} className="px-4 py-8 text-center text-muted-foreground">
                        No API tokens issued yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </section>
          </div>
        ) : (
          <section className="dashboard-card overflow-hidden">
            <table className="w-full min-w-[680px] text-left text-[13px]">
              <thead className="border-b border-border bg-surface-muted text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-3 py-3">Actor</th>
                  <th className="px-3 py-3">Action</th>
                  <th className="px-3 py-3">Resource</th>
                  <th className="px-4 py-3">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {logs.map((log) => (
                  <tr key={log.id} className="hover:bg-surface-muted/50">
                    <td className="px-4 py-2.5 font-mono text-[12px] text-muted-foreground">
                      {log.created_at}
                    </td>
                    <td className="px-3 py-2.5 font-medium text-foreground">{log.actor}</td>
                    <td className="px-3 py-2.5 font-mono text-[12px] text-primary">
                      {log.action}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[12px] text-foreground">
                      {log.resource}
                    </td>
                    <td className="px-4 py-2.5 text-muted-foreground">{log.detail}</td>
                  </tr>
                ))}
                {!logs.length && (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-muted-foreground">
                      No administrative audit events recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </section>
        )}
      </div>
    </main>
  );
}

function SecretBox({ label, secret, onClose }: { label: string; secret: string; onClose: () => void }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-[#079455]/40 bg-[#079455]/10 px-4 py-3 text-[12.5px]">
      <div className="min-w-0">
        <div className="font-semibold text-[#067647] dark:text-[#47cd89]">{label}</div>
        <code className="mt-1 block break-all font-mono text-[12px] text-foreground">{secret}</code>
      </div>
      <div className="flex gap-2">
        <Button
          size="sm"
          variant="outline"
          onClick={() => void navigator.clipboard.writeText(secret).then(() => toast.success("Copied"), () => toast.error("Copy failed; select the text instead"))}
          className="h-8 gap-1.5 rounded"
        >
          <Copy className="h-3.5 w-3.5" /> Copy
        </Button>
        <Button size="sm" variant="ghost" onClick={onClose} className="h-8 rounded">Done</Button>
      </div>
    </div>
  );
}
