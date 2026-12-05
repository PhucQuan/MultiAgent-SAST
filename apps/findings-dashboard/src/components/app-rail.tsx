"use client";

import { useState, useSyncExternalStore } from "react";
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
  MessageSquare,
  ScanSearch,
  Settings,
  Shield,
  Users,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useBackendStatus } from "@/lib/backend-status";
import { toggleCopilot } from "@/components/copilot/copilot-layer";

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
          className={`group relative flex items-center gap-2 rounded-md px-2.5 py-1.5 text-[12px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
            isActive
              ? "bg-surface-2 text-foreground"
              : "text-muted-foreground hover:bg-surface-2 hover:text-foreground"
          } ${railCollapsed ? "justify-center px-0 py-2.5" : "justify-start"}`}
        >
          <Icon
            strokeWidth={1.6}
            className={`h-4 w-4 shrink-0 ${
              isActive ? "text-accent" : "text-muted-foreground group-hover:text-foreground"
            }`}
          />
          {!railCollapsed && (
            <>
              <span className="flex-1 truncate text-left">{item.label}</span>
              {item.badge ? (
                <span className="rounded-full border border-[var(--sev-critical-bg)] bg-[var(--sev-critical-bg)] px-1.5 py-0.5 font-mono text-[9px] font-semibold text-[var(--sev-critical)]">
                  {item.badge}
                </span>
              ) : null}
            </>
          )}
          {isActive && (
            <span className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-r bg-accent" />
          )}
        </button>
      );
    });
  }

  const aiReady = backend.state === "online" && backend.ai?.configured === true;

  return (
    <aside
      className={`relative flex flex-col justify-between border-r border-border bg-[var(--sidebar)] text-foreground transition-all duration-150 select-none ${
        railCollapsed ? "w-[60px] px-2 py-3" : detailLayout ? "w-[196px] px-3 py-3" : "w-[200px] px-3 py-3"
      }`}
    >
      <button
        type="button"
        onClick={() => setCollapsed(!railCollapsed)}
        title={railCollapsed ? "Expand navigation" : "Collapse navigation"}
        className={`absolute -right-3 top-5 z-20 flex h-6 w-6 items-center justify-center rounded-full border border-border bg-surface text-muted-foreground hover:bg-surface-2 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${compactRail ? "hidden" : ""}`}
      >
        {railCollapsed ? <ChevronRight className="h-3.5 w-3.5" /> : <ChevronLeft className="h-3.5 w-3.5" />}
      </button>

      <div className="flex flex-col gap-4">
        <button
          type="button"
          onClick={() => onTabChange?.("dashboard")}
          className="flex items-center gap-2.5 px-1.5 text-left"
        >
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded bg-accent text-primary-foreground">
            <Shield strokeWidth={2} className="h-4 w-4" />
          </div>
          {!railCollapsed && (
            <div className="min-w-0">
              <div className="truncate text-[13px] font-semibold tracking-tight text-foreground">
                AEGIS
              </div>
              <div className="truncate font-mono text-[9.5px] tracking-wider text-muted-foreground uppercase">
                Code Security
              </div>
            </div>
          )}
        </button>

        <nav className="flex flex-col gap-0.5">
          {!railCollapsed && (
            <p className="px-2.5 pb-1.5 text-[10px] font-semibold tracking-[0.1em] text-muted-foreground uppercase">
              General
            </p>
          )}
          {renderItems(primaryItems)}
          {!detailLayout && !railCollapsed && (
            <>
              <div className="my-2 border-t border-border" />
              <p className="px-2.5 pb-1.5 text-[10px] font-semibold tracking-[0.1em] text-muted-foreground uppercase">
                Config & Ops
              </p>
            </>
          )}
          {!detailLayout && renderItems(platformItems)}
        </nav>
      </div>

      <div className="border-t border-border pt-3">
        {!railCollapsed && detailLayout ? (
          <div className="min-w-0 px-1.5">
            <div className="truncate text-[11px] font-medium text-foreground" title={projectName}>
              {projectName || "Project"}
            </div>
            <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">SAST Engine v3.0</div>
          </div>
        ) : !railCollapsed ? (
          <div className="space-y-1.5 px-1.5">
            <div className="flex items-center justify-between text-[10px]">
              <span className="flex items-center gap-1.5 text-muted-foreground">
                <i
                  className={`h-1.5 w-1.5 rounded-full ${
                    backend.state === "online"
                      ? "bg-[var(--sev-low)]"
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
                  className="rounded p-1 text-muted-foreground hover:bg-surface-2 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                >
                  <MessageSquare className="h-3.5 w-3.5" />
                </button>
                <span className="font-mono text-[9px] text-muted-foreground">v3.0</span>
              </span>
            </div>
            <div className="truncate font-mono text-[10px] text-muted-foreground">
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
              className="text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
            >
              <MessageSquare className="h-4 w-4" />
            </button>
            <button
              type="button"
              title="Settings"
              onClick={() => onTabChange?.("settings")}
              className="text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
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
