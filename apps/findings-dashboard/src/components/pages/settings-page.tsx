"use client";

import { useState } from "react";
import { Bot, Key, Save, Settings, Sliders } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";

const SETTINGS_STORAGE_KEY = "aegis_scanner_settings";

type StoredSettings = {
  maxDepth?: string;
  enableAi?: boolean;
  aiModel?: string;
  confidenceThreshold?: string;
  crossFileTracking?: boolean;
};

// Đọc cài đặt đã lưu ngay khi khởi tạo; trang này chỉ vẽ phía trình duyệt nên đọc localStorage ở đây là an toàn.
function readStoredSettings(): StoredSettings {
  if (typeof window === "undefined") return {};
  try {
    return JSON.parse(window.localStorage.getItem(SETTINGS_STORAGE_KEY) ?? "{}") as StoredSettings;
  } catch {
    return {};
  }
}

export function SettingsPage() {
  const [stored] = useState(readStoredSettings);
  const [maxDepth, setMaxDepth] = useState(stored.maxDepth || "5");
  const [enableAi, setEnableAi] = useState(typeof stored.enableAi === "boolean" ? stored.enableAi : true);
  const [aiModel, setAiModel] = useState(stored.aiModel || "gemini-2.5-pro");
  const [confidenceThreshold, setConfidenceThreshold] = useState(stored.confidenceThreshold || "0.85");
  const [crossFileTracking, setCrossFileTracking] = useState(typeof stored.crossFileTracking === "boolean" ? stored.crossFileTracking : true);

  const handleSave = () => {
    try {
      localStorage.setItem(
        SETTINGS_STORAGE_KEY,
        JSON.stringify({
          maxDepth,
          enableAi,
          aiModel,
          confidenceThreshold,
          crossFileTracking,
        }),
      );
      toast.success("Settings saved");
    } catch {
      toast.error("Failed to persist settings");
    }
  };

  return (
    <div className="flex flex-1 flex-col overflow-y-auto bg-slate-50/50 p-6 dark:bg-[#0b0f19]">
      <div className="mx-auto w-full max-w-[960px] space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Settings
            </h1>
            <p className="mt-0.5 text-[12.5px] text-slate-500">
              Taint traversal depth, AI model configuration, and triage thresholds.
            </p>
          </div>

          <Button
            onClick={handleSave}
            className="h-8 gap-1.5 rounded-md bg-blue-600 px-3 text-[12px] font-semibold text-white hover:bg-blue-700"
          >
            <Save className="h-3.5 w-3.5" />
            <span>Save</span>
          </Button>
        </div>

        {/* 1. SAST Analysis Engine */}
        <div className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900 space-y-4">
          <div className="flex items-center gap-2 pb-2.5 border-b border-border">
            <Sliders className="h-4 w-4 text-blue-600" />
            <h2 className="font-semibold text-[14px] text-slate-900 dark:text-slate-100">
              Taint analysis parameters
            </h2>
          </div>

          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-[12px] font-medium text-slate-700 dark:text-slate-300">
                Max traversal depth
              </label>
              <input
                type="number"
                min="1"
                max="20"
                value={maxDepth}
                onChange={(e) => setMaxDepth(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-slate-50/80 px-3 font-mono text-[12.5px] text-slate-800 focus:outline-hidden dark:bg-slate-800 dark:text-slate-200"
              />
              <p className="text-[11px] text-slate-500">
                Inter-procedural propagation depth limit.
              </p>
            </div>

            <div className="space-y-1.5">
              <label className="text-[12px] font-medium text-slate-700 dark:text-slate-300">
                Python cross-file analysis
              </label>
              <div className="flex items-center gap-2.5 pt-2">
                <input
                  type="checkbox"
                  id="crossFile"
                  checked={crossFileTracking}
                  onChange={(e) => setCrossFileTracking(e.target.checked)}
                  className="h-4 w-4 rounded border-border text-blue-600 focus:ring-blue-500"
                />
                <label htmlFor="crossFile" className="text-[12.5px] text-slate-700 dark:text-slate-300">
                  Track imports across module boundaries
                </label>
              </div>
            </div>
          </div>
        </div>

        {/* 2. AI Multi-Agent Verification */}
        <div className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900 space-y-4">
          <div className="flex items-center gap-2 pb-2.5 border-b border-border">
            <Bot className="h-4 w-4 text-blue-600" />
            <h2 className="font-semibold text-[14px] text-slate-900 dark:text-slate-100">
              AI verification engine
            </h2>
          </div>

          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-[12px] font-medium text-slate-700 dark:text-slate-300">
                Verification model
              </label>
              <select
                value={aiModel}
                onChange={(e) => setAiModel(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-slate-50/80 px-3 text-[12.5px] text-slate-800 focus:outline-hidden dark:bg-slate-800 dark:text-slate-200"
              >
                <option value="gemini-2.5-pro">Gemini 2.5 Pro</option>
                <option value="gemini-2.5-flash">Gemini 2.5 Flash</option>
                <option value="claude-3-7-sonnet">Claude 3.7 Sonnet</option>
                <option value="gpt-4o">GPT-4o</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[12px]">
                <label className="font-medium text-slate-700 dark:text-slate-300">
                  Confidence threshold
                </label>
                <span className="font-mono font-bold text-slate-900 dark:text-slate-100">
                  {confidenceThreshold}
                </span>
              </div>
              <input
                type="range"
                min="0.5"
                max="0.99"
                step="0.05"
                value={confidenceThreshold}
                onChange={(e) => setConfidenceThreshold(e.target.value)}
                className="w-full accent-blue-600 pt-2"
              />
              <div className="flex justify-between text-[10.5px] text-slate-400">
                <span>0.50</span>
                <span>0.85 (default)</span>
                <span>0.99</span>
              </div>
            </div>
          </div>

          {/* API Key Status */}
          <div className="rounded-md border border-border bg-slate-50/60 p-3 dark:bg-slate-950/40 flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <Key className="h-4 w-4 text-slate-500" />
              <div className="text-[12px] text-slate-600 dark:text-slate-400">
                Key configured via <code className="font-mono text-slate-800 dark:text-slate-200">GEMINI_API_KEY</code>
              </div>
            </div>

            <span className="rounded-md border border-border bg-white px-2 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
              Active
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
