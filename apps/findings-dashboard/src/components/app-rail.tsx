"use client";

import { useState, useSyncExternalStore } from "react";
import {
  AlertTriangle,
  Bot,
  ChevronLeft,
  ChevronRight,
  ClipboardCheck,
  Code2,
  FileText,
  GitBranch,
  HelpCircle,
  LayoutDashboard,
  MessageSquare,
  ScanSearch,
  Settings,
  Users,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useBackendStatus } from "@/lib/backend-status";
import { toggleCopilot } from "@/components/copilot/copilot-layer";
import { AegisLogo } from "@/components/aegis-logo";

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

const compactRailQuery = "(min-width: 768px) and (max-width: 1023px)";

function subscribeCompactRail(notify: () => void) {
  const media = window.matchMedia(compactRailQuery);
  media.addEventListener("change", notify);
  return () => media.removeEventListener("change", notify);
}

function isCompactRail() {
  return window.matchMedia(compactRailQuery).matches;
}

export function AppRail({
  activeTab = "dashboard",
  onTabChange,
  findingsCount = 0,
  variant = "standard",
  projectName,
}: AppRailProps) {
  const [collapsed, setCollapsed] = useState(false);
  const compactRail = useSyncExternalStore(subscribeCompactRail, isCompactRail, () => false);
  const railCollapsed = collapsed || compactRail;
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
    { id: "evaluate", label: "Evaluate", icon: ClipboardCheck },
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
          className={`group relative flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[12.5px] font-medium transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--rail-accent)] ${
            isActive
              ? "bg-[image:var(--rail-active)] text-white shadow-[inset_0_0_0_1px_rgb(129_140_248/0.25)]"
              : "text-[var(--rail-muted)] hover:bg-[var(--rail-hover)] hover:text-[var(--rail-fg)]"
          } ${railCollapsed ? "justify-center px-0 py-2.5" : "justify-start"}`}
        >
          <Icon
            strokeWidth={1.6}
            className={`h-4 w-4 shrink-0 ${
              isActive ? "text-[var(--rail-accent)]" : "text-[var(--rail-muted)] group-hover:text-[var(--rail-fg)]"
            }`}
          />
          {!railCollapsed && (
            <>
              <span className="flex-1 truncate text-left">{item.label}</span>
              {item.badge ? (
                <span className="rounded-full bg-rose-500/90 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-white shadow-[0_0_8px_rgb(244_63_94/0.5)]">
                  {item.badge}
                </span>
              ) : null}
            </>
          )}
          {isActive && (
            <span className="absolute -left-3 top-2 bottom-2 w-[3px] rounded-r bg-gradient-to-b from-sky-300 to-indigo-400 shadow-[0_0_10px_rgb(125_211_252/0.7)]" />
          )}
        </button>
      );
    });
  }

  const aiReady = backend.state === "online" && backend.ai?.configured === true;

  return (
    <aside
      className={`relative flex flex-col justify-between border-r border-[var(--rail-border)] bg-[image:var(--rail-bg)] text-[var(--rail-fg)] transition-all duration-150 select-none ${
        railCollapsed ? "w-[60px] px-2 py-3" : detailLayout ? "w-[196px] px-3 py-3" : "w-[200px] px-3 py-3"
      }`}
    >
      <button
        type="button"
        onClick={() => setCollapsed(!railCollapsed)}
        title={railCollapsed ? "Expand navigation" : "Collapse navigation"}
        className={`absolute -right-3 top-5 z-20 flex h-6 w-6 items-center justify-center rounded-full border border-indigo-400/40 bg-[#14215A] text-sky-200 shadow-[0_0_10px_rgb(99_102_241/0.45)] hover:bg-indigo-600 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--rail-accent)] ${compactRail ? "hidden" : ""}`}
      >
        {railCollapsed ? <ChevronRight className="h-3.5 w-3.5" /> : <ChevronLeft className="h-3.5 w-3.5" />}
      </button>

      <div className="flex flex-col gap-4">
        <button
          type="button"
          onClick={() => onTabChange?.("dashboard")}
          className="flex items-center gap-2.5 px-1 pb-1 text-left"
        >
          <AegisLogo size={34} className="shrink-0 drop-shadow-[0_2px_10px_rgb(99_102_241/0.55)]" />
          {!railCollapsed && (
            <div className="min-w-0">
              <div className="truncate bg-gradient-to-r from-white to-sky-200 bg-clip-text text-[15px] font-bold tracking-[0.08em] text-transparent">
                AEGIS
              </div>
              <div className="truncate font-mono text-[9.5px] tracking-[0.18em] text-sky-300/70 uppercase">
                Code Security
              </div>
            </div>
          )}
        </button>

        <nav className="flex flex-col gap-0.5">
          {!railCollapsed && (
            <p className="px-2.5 pb-1.5 text-[10px] font-semibold tracking-[0.14em] text-[var(--rail-section)] uppercase">
              General
            </p>
          )}
          {renderItems(primaryItems)}
          {!detailLayout && !railCollapsed && (
            <>
              <div className="my-2.5 border-t border-[var(--rail-border)]" />
              <p className="px-2.5 pb-1.5 text-[10px] font-semibold tracking-[0.14em] text-[var(--rail-section)] uppercase">
                Config & Ops
              </p>
            </>
          )}
          {!detailLayout && renderItems(platformItems)}
        </nav>
      </div>

      <div className="border-t border-[var(--rail-border)] pt-3">
        {!railCollapsed && detailLayout ? (
          <div className="min-w-0 px-1.5">
            <div className="truncate text-[11px] font-medium text-[var(--rail-fg)]" title={projectName}>
              {projectName || "Project"}
            </div>
            <div className="mt-0.5 font-mono text-[10px] text-[var(--rail-muted)]">SAST Engine v3.0</div>
          </div>
        ) : !railCollapsed ? (
          <div className="space-y-1.5 px-1.5">
            <div className="flex items-center justify-between text-[10px]">
              <span className="flex items-center gap-1.5 text-[var(--rail-muted)]">
                <i
                  className={`h-1.5 w-1.5 rounded-full ${
                    backend.state === "online"
                      ? "bg-emerald-400 shadow-[0_0_6px_rgb(52_211_153/0.8)]"
                      : backend.state === "offline"
                        ? "bg-[var(--sev-critical)]"
                        : "bg-[var(--sev-high)]"
                  }`}
                />
                {backend.state === "online"
                  ? "Engine Online"
                  : backend.state === "offline"
                    ? "Engine Offline"
                    : "Connecting"}
              </span>
              <span className="flex items-center gap-2">
                <button
                  type="button"
                  title="Security Assistant (Ctrl+J)"
                  aria-label="Toggle Assistant"
                  onClick={toggleCopilot}
                  className="rounded p-1 text-[var(--rail-muted)] hover:bg-[var(--rail-hover)] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--rail-accent)]"
                >
                  <MessageSquare className="h-3.5 w-3.5" />
                </button>
                <span className="rounded bg-white/10 px-1.5 py-0.5 font-mono text-[9px] text-sky-200">v3.0</span>
              </span>
            </div>
            <div className="truncate rounded-md bg-white/5 px-2 py-1 font-mono text-[10px] text-[var(--rail-muted)]">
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
              title="Security Assistant (Ctrl+J)"
              aria-label="Toggle Assistant"
              onClick={toggleCopilot}
              className="text-[var(--rail-muted)] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--rail-accent)]"
            >
              <MessageSquare className="h-4 w-4" />
            </button>
            <button
              type="button"
              title="Settings"
              onClick={() => onTabChange?.("settings")}
              className="text-[var(--rail-muted)] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--rail-accent)]"
            >
              <HelpCircle className="h-4 w-4" />
            </button>
            <i
              title={backend.state === "online" ? "Engine Online" : "Engine Offline"}
              className={`h-2 w-2 rounded-full ${
                backend.state === "online" ? "bg-[var(--sev-low)]" : "bg-[var(--sev-critical)]"
              }`}
            />
          </div>
        )}
      </div>
    </aside>
  );
}
