"use client";

import { AppRail } from "@/components/app-rail";
import type { ReactNode } from "react";
import { useTheme } from "@/lib/theme";

interface ScanRouteShellProps {
  activeTab: string;
  projectName?: string;
  scanId: string;
  status?: string;
  variant?: "standard" | "details";
  onNavigate: (tab: string) => void;
  children: ReactNode;
}

const routeTabs = [
  ["dashboard", "Dashboard"],
  ["new-scan", "New Scan"],
  ["scan-results", "Scan Results"],
  ["ai", "Agents & Rules"],
  ["settings", "Settings"],
] as const;

export function ScanRouteShell({
  activeTab,
  projectName,
  scanId,
  status = "Completed",
  variant = "standard",
  onNavigate,
  children,
}: ScanRouteShellProps) {
  const { theme } = useTheme();
  const detailLayout = variant === "details";
  const dark = detailLayout && theme === "dark";
  return (
    <div className={`flex ${
      detailLayout
        ? `h-screen overflow-hidden ${dark ? "bg-[#0b0f13]" : "bg-[#f5f6f8]"}`
        : "min-h-screen bg-[#f5f6f8]"
    }`}>
      <div className="hidden lg:flex">
        <AppRail
          activeTab={activeTab}
          onTabChange={onNavigate}
          variant={variant}
          projectName={projectName}
        />
      </div>
      <div className="flex min-w-0 flex-1 flex-col">
        {!detailLayout && (
          <header className="flex min-h-14 flex-wrap items-center justify-between gap-2 border-b border-[#e6e8ec] bg-white px-4 sm:px-6">
            <div className="min-w-0">
              <div className="text-[10px] font-medium uppercase tracking-[0.12em] text-[#858b95]">MultiAgentSAST</div>
              <div className="truncate text-xs font-semibold text-[#343a45]">
                {projectName || "Project"} <span className="px-1 text-[#a2a8b1]">/</span>
                <span className="font-mono font-normal text-[#737984]">Scan {scanId}</span>
              </div>
            </div>
            <span className="rounded-full bg-emerald-50 px-2.5 py-1 text-[10px] font-semibold text-emerald-700">{status}</span>
          </header>
        )}
        <nav className={`flex gap-1 overflow-x-auto px-3 py-2 lg:hidden ${
          dark ? "border-b border-[#1a222c] bg-[#080c11]" : "border-b border-[#e6e8ec] bg-white"
        }`}>
          {routeTabs.map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => onNavigate(id)}
              aria-current={activeTab === id ? "page" : undefined}
              className={`whitespace-nowrap rounded-md px-2.5 py-1.5 text-[11px] font-medium ${
                dark
                  ? activeTab === id ? "bg-[#1b2531] text-[#dce9ff]" : "text-[#8795a6]"
                  : activeTab === id ? "bg-[#eef2ff] text-[#3659c9]" : "text-[#737984]"
              }`}
            >
              {label}
            </button>
          ))}
        </nav>
        {children}
      </div>
    </div>
  );
}
