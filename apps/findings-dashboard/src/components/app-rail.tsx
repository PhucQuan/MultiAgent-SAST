"use client";

import { useState } from "react";
import {
  AlertTriangle,
  Bot,
  ChevronLeft,
  ChevronRight,
  Code2,
  FileText,
  HelpCircle,
  LayoutDashboard,
  Layers,
  Settings,
  Shield,
  ShieldCheck,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useTheme } from "@/lib/theme";

interface AppRailProps {
  activeTab?: string;
  onTabChange?: (tab: string) => void;
  findingsCount?: number;
  variant?: "standard" | "details";
  projectName?: string;
}

export function AppRail({
  activeTab = "scans",
  onTabChange,
  findingsCount = 0,
  variant = "standard",
  projectName,
}: AppRailProps) {
  const [collapsed, setCollapsed] = useState(false);
  const { theme } = useTheme();
  const detailLayout = variant === "details";
  const dark = detailLayout && theme === "dark";

  const primaryItems: RailItem[] = [
    { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
    { id: "new-scan", label: "New Scan", icon: Shield },
    {
      id: "scan-results",
      label: "Scan Results",
      icon: AlertTriangle,
      badge: findingsCount > 0 ? String(findingsCount) : "",
      badgeColor: "bg-rose-100 text-rose-700 font-semibold",
    },
    { id: "ai", label: "Agents & Rules", icon: Bot },
    { id: "settings", label: "Settings", icon: Settings },
  ];
  const reviewItems: RailItem[] = [
    { id: "scans", label: "Review Workbench", icon: ShieldCheck },
    { id: "vulnerabilities", label: "Vulnerability Explorer", icon: AlertTriangle },
    { id: "code", label: "Code Browser", icon: Code2 },
    { id: "reports", label: "Reports", icon: FileText },
    { id: "integrations", label: "Integrations", icon: Layers },
  ];

  function renderItems(items: RailItem[]) {
    return items.map((item) => {
      const Icon = item.icon;
      const isActive = activeTab === item.id;
      return (
        <button
          key={item.id}
          type="button"
          onClick={() => onTabChange?.(item.id)}
          title={item.label}
          className={`group relative flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] font-medium transition-colors ${
            dark
              ? isActive
                ? "bg-[#1b2531] font-semibold text-white"
                : "text-[#9aa8b8] hover:bg-[#111923] hover:text-white"
              : isActive
                ? "bg-[#eef2ff] font-semibold text-[#2949a8]"
                : "text-[#606875] hover:bg-[#f3f4f6] hover:text-[#20232a]"
          } ${collapsed ? "justify-center px-0 py-2.5" : "justify-start"}`}
        >
          <Icon className={`h-4 w-4 shrink-0 ${
            dark
              ? isActive ? "text-[#dce9ff]" : "text-[#8795a6]"
              : isActive ? "text-[#3659c9]" : "text-[#7a818c]"
          }`} />
          {!collapsed && (
            <>
              <span className="truncate flex-1 text-left">{item.label}</span>
              {"badge" in item && item.badge ? (
                <span className={`rounded-full px-1.5 py-0.5 text-[10px] ${item.badgeColor}`}>
                  {item.badge}
                </span>
              ) : null}
            </>
          )}
          {isActive && <span className={`absolute -left-3.5 top-2 h-5 w-1 rounded-r-full ${dark ? "bg-[#4b8cff]" : "bg-[#3659c9]"}`} />}
        </button>
      );
    });
  }

  interface RailItem {
    id: string;
    label: string;
    icon: LucideIcon;
    badge?: string;
    badgeColor?: string;
  }

  return (
    <aside
      className={`relative flex flex-col justify-between border-r transition-all duration-200 select-none ${
        dark ? "border-[#1a222c] bg-[#030609]" : "border-r-[#e6e8ec] bg-white"
      } ${
        collapsed ? "w-[68px] px-2 py-4" : detailLayout ? "w-[192px] px-3 py-4" : "w-[230px] px-3.5 py-4"
      }`}
    >
      {/* Collapse / Expand Toggle Button */}
      <button
        type="button"
        onClick={() => setCollapsed(!collapsed)}
        title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        className={`absolute -right-3 top-6 z-20 flex h-6 w-6 items-center justify-center rounded-full border shadow-sm ${
          dark
            ? "border-[#27313d] bg-[#0b1017] text-[#97a5b5] hover:bg-[#18212c] hover:text-white"
            : "border-border bg-white text-slate-500 hover:bg-slate-100 hover:text-slate-800 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
        }`}
      >
        {collapsed ? (
          <ChevronRight className="h-3.5 w-3.5" />
        ) : (
          <ChevronLeft className="h-3.5 w-3.5" />
        )}
      </button>

      {/* Top: Brand Logo & Title */}
      <div className="flex flex-col gap-5">
        <div
          onClick={() => onTabChange?.("dashboard")}
          className="flex cursor-pointer items-center gap-2.5 px-1 transition-opacity hover:opacity-90"
        >
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[#3659c9] text-white">
            <ShieldCheck className="h-4 w-4" />
          </div>
          {!collapsed && (
            <span className={`truncate text-[13px] font-bold tracking-tight ${dark ? "text-[#f4f7fb]" : "text-slate-900 dark:text-slate-100"}`}>
              MultiAgentSAST
            </span>
          )}
        </div>

        <nav className="flex flex-col gap-1">
          {renderItems(primaryItems)}
          {!detailLayout && !collapsed && (
            <>
              <div className="my-2 border-t border-[#eceef1]" />
              <p className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-[0.12em] text-[#9298a2]">
                Review tools
              </p>
            </>
          )}
          {!detailLayout && renderItems(reviewItems)}
        </nav>
      </div>

      {/* Bottom: version */}
      <div className={`flex flex-col gap-1.5 border-t pt-3 ${dark ? "border-[#1a222c]" : "border-[#eceef1]"}`}>
        {!collapsed && detailLayout ? (
          <div className="min-w-0 px-1">
            <div className={`truncate text-[11px] font-semibold ${dark ? "text-[#d9e2ef]" : "text-[#343a45]"}`} title={projectName}>
              {projectName || "Project"}
            </div>
            <div className={`mt-0.5 text-[10px] ${dark ? "text-[#8492a3]" : "text-[#818793]"}`}>AST + Multi-Agent</div>
          </div>
        ) : !collapsed ? (
          <div className="px-1 text-[11px] text-slate-400">
            v2.0.0
          </div>
        ) : (
          <div className="flex flex-col items-center gap-2.5">
            <button
              type="button"
              title="Documentation & Settings"
              onClick={() => onTabChange?.("settings")}
              className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
            >
              <HelpCircle className="h-4 w-4" />
            </button>
            <div
              title="Aegis-SAST v3.0"
              className="flex h-6 w-6 items-center justify-center rounded-lg bg-blue-50 text-[9.5px] font-bold text-blue-700 dark:bg-blue-950 dark:text-blue-300"
            >
              v0.1
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
