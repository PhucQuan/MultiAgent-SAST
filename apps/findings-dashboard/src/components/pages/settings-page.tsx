"use client";

import { useState } from "react";
import { Bot, Save, Server, SlidersHorizontal } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { useBackendStatus } from "@/lib/backend-status";
import { readScanDefaults, writeScanDefaults, type ScanLanguage } from "@/lib/scan-defaults";

const API_URL = process.env.NEXT_PUBLIC_AEGIS_API_URL || "http://localhost:8000";

export function SettingsPage() {
  const backend = useBackendStatus();
  const [initial] = useState(readScanDefaults);
  const [enableAi, setEnableAi] = useState(initial.enableAi);
  const [language, setLanguage] = useState<ScanLanguage>(initial.language);
  const aiReady = backend.state === "online" && backend.ai?.configured === true;

  const handleSave = () => {
    writeScanDefaults({ enableAi, language });
    toast.success("Scan defaults saved", { description: "New scans start with these options." });
  };

  return (
    <main className="min-h-0 flex-1 overflow-y-auto bg-[#f5f6f8] p-4 sm:p-6">
      <div className="mx-auto w-full max-w-3xl space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900">Settings</h1>
            <p className="mt-0.5 text-[12.5px] text-slate-500">Scan service status and the defaults used for new scans.</p>
          </div>
          <Button onClick={handleSave} className="gap-2 bg-[#3659c9] text-white hover:bg-[#2f4fb5]">
            <Save className="h-4 w-4" /> Save
          </Button>
        </div>

        <section className="dashboard-card p-5">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-800">
            <Server className="h-4 w-4 text-slate-500" /> Scan service
          </h2>
          <dl className="mt-4 grid grid-cols-[140px_1fr] gap-y-2.5 text-[13px]">
            <dt className="text-slate-500">Status</dt>
            <dd className="font-medium">
              {backend.state === "online" ? (
                <span className="text-emerald-700">Online</span>
              ) : backend.state === "offline" ? (
                <span className="text-rose-700">Offline. Start it with <code className="rounded bg-slate-100 px-1">python -m aegis serve</code></span>
              ) : (
                <span className="text-amber-700">Checking...</span>
              )}
            </dd>
            <dt className="text-slate-500">Address</dt>
            <dd className="font-mono text-[12px] text-slate-700">{API_URL}</dd>
            <dt className="text-slate-500">Engine</dt>
            <dd className="text-slate-700">{backend.state === "online" ? backend.engine : "n/a"}</dd>
            <dt className="text-slate-500">Languages</dt>
            <dd className="text-slate-700">{backend.state === "online" ? backend.languages.join(", ") : "n/a"}</dd>
          </dl>
        </section>

        <section className="dashboard-card p-5">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-800">
            <Bot className="h-4 w-4 text-slate-500" /> AI triage
          </h2>
          <dl className="mt-4 grid grid-cols-[140px_1fr] gap-y-2.5 text-[13px]">
            <dt className="text-slate-500">Model server</dt>
            <dd className="font-medium">
              {backend.state !== "online" ? (
                <span className="text-slate-500">n/a</span>
              ) : aiReady ? (
                <span className="text-emerald-700">Configured</span>
              ) : (
                <span className="text-amber-700">Not configured</span>
              )}
            </dd>
            <dt className="text-slate-500">Model</dt>
            <dd className="font-mono text-[12px] text-slate-700">{backend.state === "online" && backend.ai?.model ? backend.ai.model : "n/a"}</dd>
          </dl>
          {backend.state === "online" && !aiReady && (
            <p className="mt-3 rounded-lg bg-amber-50 px-3 py-2 text-[12px] text-amber-800">
              Set <code>OPENAI_COMPATIBLE_BASE_URL</code>, <code>OPENAI_COMPATIBLE_API_KEY</code> and <code>OPENAI_COMPATIBLE_MODEL</code> in
              <code> .env.local</code> on the server, then restart the scan service. Scans without AI still run and report every finding for manual review.
            </p>
          )}
          <p className="mt-3 text-[12px] text-slate-500">
            The key stays on the server and is never shown here. A finding is only dismissed when the model cites real code as evidence.
          </p>
        </section>

        <section className="dashboard-card p-5">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-800">
            <SlidersHorizontal className="h-4 w-4 text-slate-500" /> Scan defaults
          </h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className="block text-[13px]">
              <span className="font-medium text-slate-700">Language</span>
              <select
                value={language}
                onChange={(event) => setLanguage(event.target.value as ScanLanguage)}
                className="mt-1.5 h-9 w-full rounded-md border border-slate-300 bg-white px-2 text-slate-900"
              >
                <option value="auto">Detect automatically</option>
                <option value="python">Python</option>
                <option value="java">Java</option>
              </select>
            </label>
            <label className={`flex items-start gap-3 rounded-lg border border-slate-200 bg-white px-3.5 py-3 text-[13px] ${aiReady ? "" : "opacity-60"}`}>
              <input
                type="checkbox"
                checked={enableAi && aiReady}
                disabled={!aiReady}
                onChange={(event) => setEnableAi(event.target.checked)}
                className="mt-0.5"
              />
              <span>
                <span className="font-medium text-slate-800">Use AI triage by default</span>
                <span className="mt-0.5 block text-[12px] text-slate-500">
                  {aiReady ? "Filters false positives with cited evidence." : "Available once a model server is configured."}
                </span>
              </span>
            </label>
          </div>
        </section>
      </div>
    </main>
  );
}
