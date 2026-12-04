"use client";

import { useState } from "react";
import {
  AlertTriangle,
  Bot,
  ChevronLeft,
  ChevronRight,
  Code2,
  FileText,
  GitBranch,
  HelpCircle,
  LayoutDashboard,
  ScanSearch,
  Settings,
  Shield,
  Users,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useBackendStatus } from "@/lib/backend-status";

interface AppRailProps {
  activeTab?: string;
  onTabChange?: (tab: string) => void;
  findingsCount?: number;
  variant?: "standard" | "details";
  projectName?: string;
}

interface RailItem {
  id: string;
  label: string;
  icon: LucideIcon;
  badge?: string;
}

export function AppRail({
  activeTab = "dashboard",
  onTabChange,
  findingsCount = 0,
  variant = "standard",
  projectName,
}: AppRailProps) {
  const [collapsed, setCollapsed] = useState(false);
  const backend = useBackendStatus();
  const detailLayout = variant === "details";

  // Streamlined 6-module ZeroPath-style navigation (no duplicate Issues/Triage/Workbench clutter)
  const primaryItems: RailItem[] = [
    { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
    { id: "autonomous", label: "Autonomous Agent", icon: Bot },
    {
      id: "scan-results",
      label: "Issues",
      icon: AlertTriangle,
      badge: findingsCount > 0 ? String(findingsCount) : "",
    },
    { id: "new-scan", label: "Scans", icon: ScanSearch },
  ];

  const platformItems: RailItem[] = [
    { id: "code", label: "Source Explorer", icon: Code2 },
    { id: "integrations", label: "CI/CD & Auto-PR", icon: GitBranch },
    { id: "reports", label: "Reports", icon: FileText },
    { id: "team", label: "Team & Access", icon: Users },
    { id: "settings", label: "Settings", icon: Settings },
  ];

  function renderItems(items: RailItem[]) {
    return items.map((item) => {
      const Icon = item.icon;
      const isActive =
        activeTab === item.id ||
        (item.id === "scan-results" && (activeTab === "ai" || activeTab === "scans"));
      return (
        <button
          key={item.id}
          type="button"
          onClick={() => onTabChange?.(item.id)}
          title={item.label}
          className={`group relative flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[12.5px] font-medium transition-colors ${
            isActive
              ? "bg-[#1a2230] text-white"
              : "text-[#98a2b3] hover:bg-[#151c28] hover:text-[#e4e7ec]"
          } ${collapsed ? "justify-center px-0 py-2.5" : "justify-start"}`}
        >
          <Icon
            strokeWidth={1.6}
            className={`h-4 w-4 shrink-0 ${
              isActive ? "text-[#2e90fa]" : "text-[#667085] group-hover:text-[#98a2b3]"
            }`}
          />
          {!collapsed && (
            <>
              <span className="flex-1 truncate text-left">{item.label}</span>
              {item.badge ? (
                <span className="rounded bg-[#262f40] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#e4e7ec]">
                  {item.badge}
                </span>
              ) : null}
            </>
          )}
          {isActive && (
            <span className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-r bg-[#2e90fa]" />
          )}
        </button>
      );
    });
  }

  const aiReady = backend.state === "online" && backend.ai?.configured === true;

  return (
    <aside
      className={`relative flex flex-col justify-between border-r border-[#1e2634] bg-[#0f141e] text-[#e4e7ec] transition-all duration-150 select-none ${
        collapsed ? "w-[60px] px-2 py-3.5" : detailLayout ? "w-[196px] px-3 py-3.5" : "w-[220px] px-3 py-3.5"
      }`}
    >
      <button
        type="button"
        onClick={() => setCollapsed(!collapsed)}
        title={collapsed ? "Expand navigation" : "Collapse navigation"}
        className="absolute -right-3 top-5 z-20 flex h-6 w-6 items-center justify-center rounded-full border border-[#2a3446] bg-[#141a26] text-[#98a2b3] hover:bg-[#1e2738] hover:text-white"
      >
        {collapsed ? <ChevronRight className="h-3.5 w-3.5" /> : <ChevronLeft className="h-3.5 w-3.5" />}
      </button>

      <div className="flex flex-col gap-5">
        <button
          type="button"
          onClick={() => onTabChange?.("dashboard")}
          className="flex items-center gap-2.5 px-1.5 text-left"
        >
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded bg-[#0052cc] text-white">
            <Shield strokeWidth={2} className="h-4 w-4" />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <div className="truncate text-[13px] font-semibold tracking-tight text-white">
                AEGIS
              </div>
              <div className="truncate font-mono text-[9.5px] tracking-wider text-[#667085] uppercase">
                Code Security
              </div>
            </div>
          )}
        </button>

        <nav className="flex flex-col gap-0.5">
          {!collapsed && (
            <p className="px-2.5 pb-1.5 text-[10px] font-semibold tracking-[0.1em] text-[#667085] uppercase">
              General
            </p>
          )}
          {renderItems(primaryItems)}
          {!detailLayout && !collapsed && (
            <>
              <div className="my-3 border-t border-[#1e2634]" />
              <p className="px-2.5 pb-1.5 text-[10px] font-semibold tracking-[0.1em] text-[#667085] uppercase">
                Config & Ops
              </p>
            </>
          )}
          {!detailLayout && renderItems(platformItems)}
        </nav>
      </div>

      <div className="border-t border-[#1e2634] pt-3">
        {!collapsed && detailLayout ? (
          <div className="min-w-0 px-1.5">
            <div className="truncate text-[11px] font-medium text-[#e4e7ec]" title={projectName}>
              {projectName || "Project"}
            </div>
            <div className="mt-0.5 font-mono text-[10px] text-[#667085]">SAST Engine v3.0</div>
          </div>
        ) : !collapsed ? (
          <div className="space-y-1.5 px-1.5">
            <div className="flex items-center justify-between text-[11px]">
              <span className="flex items-center gap-1.5 text-[#d0d5dd]">
                <i
                  className={`h-1.5 w-1.5 rounded-full ${
                    backend.state === "online"
                      ? "bg-[#12b76a]"
                      : backend.state === "offline"
                        ? "bg-[#f04438]"
                        : "bg-[#f79009]"
                  }`}
                />
                {backend.state === "online"
                  ? "Engine Online"
                  : backend.state === "offline"
                    ? "Engine Offline"
                    : "Connecting"}
              </span>
              <span className="font-mono text-[10px] text-[#667085]">v3.0</span>
            </div>
            <div className="truncate font-mono text-[10px] text-[#667085]">
              {backend.state !== "online"
                ? "python -m aegis serve"
                : aiReady
                  ? backend.ai?.model
                  : "Static mode (S0)"}
            </div>
          </div>
        ) : (
          <div className="flex flex-col items-center gap-2.5">
            <button
              type="button"
              title="Settings"
              onClick={() => onTabChange?.("settings")}
              className="text-[#667085] hover:text-white"
            >
              <HelpCircle className="h-4 w-4" />
            </button>
            <i
              title={backend.state === "online" ? "Engine Online" : "Engine Offline"}
              className={`h-2 w-2 rounded-full ${
                backend.state === "online" ? "bg-[#12b76a]" : "bg-[#f04438]"
              }`}
            />
          </div>
        )}
      </div>
    </aside>
  );
}
