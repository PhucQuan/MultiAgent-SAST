"use client";

import { useState } from "react";
import { Bot, Save, Server, SlidersHorizontal } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { GatePolicyCard } from "@/components/gate-policy-card";
import type { BackendProject } from "@/lib/aegis-api";
import { useBackendStatus } from "@/lib/backend-status";
import {
  SCAN_LANGUAGE_OPTIONS,
  readScanDefaults,
  writeScanDefaults,
  type ScanLanguage,
} from "@/lib/scan-defaults";

const API_URL = process.env.NEXT_PUBLIC_AEGIS_API_URL || "http://localhost:8000";

export function SettingsPage({ projects = [], onPolicySaved }: { projects?: BackendProject[]; onPolicySaved?: () => void }) {
  const backend = useBackendStatus();
  const [initial] = useState(readScanDefaults);
  const [enableAi, setEnableAi] = useState(initial.enableAi);
  const [language, setLanguage] = useState<ScanLanguage>(initial.language);
  const aiReady = backend.state === "online" && backend.ai?.configured === true;

  const handleSave = () => {
    writeScanDefaults({ enableAi, language });
    toast.success("Scan defaults saved", {
      description: "New audits will start with these defaults.",
    });
  };

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-background p-4 sm:p-6">
      <div className="mx-auto w-full max-w-3xl space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h1 className="text-[22px] font-bold tracking-tight text-foreground">Settings</h1>
            <p className="mt-0.5 text-[12.5px] text-muted-foreground">
              Scan service, quality gate, and the defaults for new scans.
            </p>
          </div>
          <Button
            onClick={handleSave}
            className="gap-2 bg-primary text-primary-foreground"
          >
            <Save className="h-4 w-4" /> Save scan defaults
          </Button>
        </div>

        <section className="dashboard-card p-5">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <Server className="h-4 w-4 text-indigo-500" /> Scan service
          </h2>
          <dl className="mt-4 grid grid-cols-[140px_1fr] gap-y-2.5 text-[13px]">
            <dt className="text-muted-foreground">Status</dt>
            <dd className="font-medium">
              {backend.state === "online" ? (
                <span className="text-emerald-600 dark:text-emerald-400">Online</span>
              ) : backend.state === "offline" ? (
                <span className="text-rose-600 dark:text-rose-400">
                  Offline. Start it with{" "}
                  <code className="rounded bg-surface-muted px-1.5 py-0.5 font-mono text-xs">
                    python -m aegis serve
                  </code>
                </span>
              ) : (
                <span className="text-amber-600 dark:text-amber-400">Checking...</span>
              )}
            </dd>
            <dt className="text-muted-foreground">Address</dt>
            <dd className="font-mono text-[12px] text-foreground">{API_URL}</dd>
            <dt className="text-muted-foreground">Engine</dt>
            <dd className="text-foreground">
              {backend.state === "online" ? backend.engine : "n/a"}
            </dd>
            <dt className="text-muted-foreground">Languages</dt>
            <dd className="text-foreground">
              {backend.state === "online" ? backend.languages.join(", ") : "n/a"}
            </dd>
          </dl>
        </section>

        <section className="dashboard-card p-5">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <Bot className="h-4 w-4 text-indigo-500" /> AI Evidence Triage
          </h2>
          <dl className="mt-4 grid grid-cols-[140px_1fr] gap-y-2.5 text-[13px]">
            <dt className="text-muted-foreground">Model server</dt>
            <dd className="font-medium">
              {backend.state !== "online" ? (
                <span className="text-muted-foreground">n/a</span>
              ) : aiReady ? (
                <span className="text-emerald-600 dark:text-emerald-400">Configured</span>
              ) : (
                <span className="text-amber-600 dark:text-amber-400">Not configured</span>
              )}
            </dd>
            <dt className="text-muted-foreground">Model</dt>
            <dd className="font-mono text-[12px] text-foreground">
              {backend.state === "online" && backend.ai?.model ? backend.ai.model : "n/a"}
            </dd>
          </dl>
          {backend.state === "online" && !aiReady && (
            <p className="mt-3 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12px] text-amber-700 dark:text-amber-300">
              Set <code>OPENAI_COMPATIBLE_BASE_URL</code>, <code>OPENAI_COMPATIBLE_API_KEY</code>{" "}
              and <code>OPENAI_COMPATIBLE_MODEL</code> in <code>.env.local</code> on the server,
              then restart the scan service. Scans without AI still run and report every finding for
              manual review.
            </p>
          )}
          <p className="mt-3 text-[12px] text-muted-foreground">
            API keys remain strictly on the backend server and are never exposed to the browser. A
            finding is only dismissed when the model cites real code as evidence.
          </p>
        </section>

        <GatePolicyCard projects={projects} onSaved={onPolicySaved} />

        <section className="dashboard-card p-5">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <SlidersHorizontal className="h-4 w-4 text-indigo-500" /> Defaults for new scans
          </h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className="block text-[13px]">
              <span className="font-medium text-foreground">Default language</span>
              <select
                value={language}
                onChange={(event) => setLanguage(event.target.value as ScanLanguage)}
                className="mt-1.5 h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-foreground outline-none focus:border-indigo-500"
              >
                {SCAN_LANGUAGE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>
            <label
              className={`flex items-start gap-3 rounded-xl border border-border bg-surface px-3.5 py-3 text-[13px] ${
                aiReady ? "" : "opacity-60"
              }`}
            >
              <input
                type="checkbox"
                checked={enableAi && aiReady}
                disabled={!aiReady}
                onChange={(event) => setEnableAi(event.target.checked)}
                className="mt-0.5 accent-indigo-600"
              />
              <span>
                <span className="font-medium text-foreground">Use AI triage by default</span>
                <span className="mt-0.5 block text-[12px] text-muted-foreground">
                  {aiReady
                    ? "Filters false positives with cited evidence."
                    : "Available once a model server is configured."}
                </span>
              </span>
            </label>
          </div>
        </section>
      </div>
    </main>
  );
}
