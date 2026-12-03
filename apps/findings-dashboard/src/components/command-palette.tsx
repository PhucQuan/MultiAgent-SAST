"use client";

import { useMemo, useRef, useState, type ComponentType } from "react";
import {
  AlertTriangle,
  Bot,
  Clock,
  Code2,
  CornerDownLeft,
  Download,
  FileText,
  Layers,
  LayoutDashboard,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  Sparkles,
  Upload,
} from "lucide-react";
import type { BackendProject } from "@/lib/aegis-api";
import type { NormalizedFinding } from "@/lib/report-types";
import { SEVERITY_DOT } from "@/components/copilot/markdown";

type Icon = ComponentType<{ className?: string }>;

interface PaletteItem {
  id: string;
  group: "Actions" | "Go to" | "Findings" | "Scans" | "Ask";
  label: string;
  hint?: string;
  icon?: Icon;
  dot?: string;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  findings: NormalizedFinding[];
  projects: BackendProject[];
  onNavigate: (tab: string) => void;
  onOpenFinding: (finding: NormalizedFinding) => void;
  onOpenScan: (scanId: string, projectId: string) => void;
  onAskCopilot: (text: string) => void;
  onImport: () => void;
  onExportSarif?: () => void;
}

const TABS: Array<{ id: string; label: string; icon: Icon }> = [
  { id: "dashboard", label: "Overview", icon: LayoutDashboard },
  { id: "new-scan", label: "Scan", icon: Shield },
  { id: "scan-results", label: "Findings", icon: AlertTriangle },
  { id: "ai", label: "AI Triage", icon: Bot },
  { id: "settings", label: "Settings", icon: Settings },
  { id: "scans", label: "Review Queue", icon: ShieldCheck },
  { id: "vulnerabilities", label: "Vulnerabilities", icon: AlertTriangle },
  { id: "code", label: "Source Code", icon: Code2 },
  { id: "reports", label: "Reports", icon: FileText },
  { id: "integrations", label: "Integrations", icon: Layers },
];

const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function matches(haystack: string, query: string): boolean {
  const h = haystack.toLowerCase();
  return query.toLowerCase().split(/\s+/).filter(Boolean).every((token) => h.includes(token));
}

/** Ctrl/Cmd+K: jump to a page, a finding or a past scan, run an action, or hand the text to the Copilot. */
export function CommandPalette(props: CommandPaletteProps) {
  const { open, onClose, findings, projects, onNavigate, onOpenFinding, onOpenScan, onAskCopilot, onImport, onExportSarif } = props;
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const listRef = useRef<HTMLUListElement | null>(null);

  const items = useMemo<PaletteItem[]>(() => {
    const q = query.trim();
    const out: PaletteItem[] = [];
    const actions: PaletteItem[] = [
      { id: "a-scan", group: "Actions", label: "Run a new scan", hint: "Upload a zip or pick a folder", icon: Shield, run: () => onNavigate("new-scan") },
      { id: "a-import", group: "Actions", label: "Import a report (JSON)", icon: Upload, run: onImport },
      ...(onExportSarif ? [{ id: "a-sarif", group: "Actions" as const, label: "Export SARIF", hint: "Current scan", icon: Download, run: onExportSarif }] : []),
      { id: "a-ask", group: "Actions", label: "Open Copilot", hint: "Ask about the selected scan", icon: Sparkles, run: () => onAskCopilot("") },
    ];
    const tabs: PaletteItem[] = TABS.map((tab) => ({ id: `t-${tab.id}`, group: "Go to", label: tab.label, icon: tab.icon, run: () => onNavigate(tab.id) }));
    out.push(...actions.filter((item) => !q || matches(item.label, q)), ...tabs.filter((item) => !q || matches(item.label, q)));
    if (q) {
      const hits = findings
        .filter((f) => matches(`${f.title} ${f.cweId ?? ""} ${f.family} ${f.filePath} ${f.message} ${f.severity}`, q))
        .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5))
        .slice(0, 8);
      out.push(...hits.map<PaletteItem>((f) => ({
        id: `f-${f.key}`,
        group: "Findings",
        label: /^cwe-\d+$/i.test(f.family) ? `${f.cweId ?? f.family} · ${f.title.slice(0, 64)}` : `${f.family.replace(/_/g, " ").toLowerCase()} ${f.cweId ?? ""}`.trim(),
        hint: `${f.fileName}:${f.line ?? "?"}`,
        dot: SEVERITY_DOT[f.severity] ?? "bg-slate-400",
        run: () => onOpenFinding(f),
      })));
      const scans = projects.flatMap((p) => p.scans.map((s) => ({ p, s }))).filter(({ p, s }) => matches(`${p.name} ${s.started_at ?? ""} ${s.scan_id}`, q)).slice(0, 4);
      out.push(...scans.map<PaletteItem>(({ p, s }) => ({
        id: `s-${s.scan_id}`,
        group: "Scans",
        label: p.name,
        hint: `${s.started_at ?? ""} · ${s.total_findings ?? "—"} findings`,
        icon: Clock,
        run: () => onOpenScan(s.scan_id, p.id),
      })));
      out.push({ id: "ask", group: "Ask", label: `Ask Copilot: "${q.length > 48 ? `${q.slice(0, 47)}…` : q}"`, icon: Sparkles, run: () => onAskCopilot(q) });
    }
    return out;
  }, [query, findings, projects, onNavigate, onOpenFinding, onOpenScan, onAskCopilot, onImport, onExportSarif]);

  if (!open) return null;

  const safeCursor = Math.min(cursor, Math.max(items.length - 1, 0));
  const run = (item: PaletteItem | undefined) => {
    if (!item) return;
    onClose();
    item.run();
  };
  const move = (delta: number) => {
    const next = (safeCursor + delta + items.length) % Math.max(items.length, 1);
    setCursor(next);
    listRef.current?.querySelector(`[data-index="${next}"]`)?.scrollIntoView({ block: "nearest" });
  };

  let lastGroup = "";
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-slate-900/40 px-4 pt-[14vh] backdrop-blur-[2px]" onMouseDown={onClose}>
      <div
        role="dialog"
        aria-label="Command palette"
        className="w-full max-w-[600px] overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-slate-100 px-4">
          <Search className="h-4 w-4 text-slate-400" />
          <input
            autoFocus
            value={query}
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-list"
            aria-activedescendant={items[safeCursor] ? `palette-${items[safeCursor].id}` : undefined}
            placeholder="Search findings, files, CWE, pages, or ask the Copilot..."
            onChange={(event) => { setQuery(event.target.value); setCursor(0); }}
            onKeyDown={(event) => {
              if (event.key === "ArrowDown") { event.preventDefault(); move(1); }
              else if (event.key === "ArrowUp") { event.preventDefault(); move(-1); }
              else if (event.key === "Enter") { event.preventDefault(); run(items[safeCursor]); }
              else if (event.key === "Escape") { event.preventDefault(); onClose(); }
            }}
            className="h-12 flex-1 bg-transparent text-[14px] text-slate-900 outline-none placeholder:text-slate-400"
          />
          <kbd className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-500">Esc</kbd>
        </div>
        <ul id="palette-list" ref={listRef} role="listbox" className="max-h-[52vh] overflow-y-auto p-2">
          {items.length === 0 && <li className="px-3 py-8 text-center text-[12.5px] text-slate-500">Nothing matches.</li>}
          {items.map((item, index) => {
            const header = item.group !== lastGroup ? item.group : null;
            lastGroup = item.group;
            const Icon = item.icon;
            return (
              <li key={item.id} role="presentation">
                {header && <div className="px-3 pb-1 pt-2.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">{header}</div>}
                <button
                  id={`palette-${item.id}`}
                  data-index={index}
                  role="option"
                  aria-selected={index === safeCursor}
                  type="button"
                  onMouseMove={() => setCursor(index)}
                  onClick={() => run(item)}
                  className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-[13px] ${index === safeCursor ? "bg-[#eef2ff] text-[#2f4fb5]" : "text-slate-700"}`}
                >
                  {item.dot ? <i className={`h-2 w-2 shrink-0 rounded-full ${item.dot}`} /> : Icon ? <Icon className="h-4 w-4 shrink-0 text-slate-400" /> : null}
                  <span className="min-w-0 flex-1 truncate font-medium">{item.label}</span>
                  {item.hint && <span className="shrink-0 truncate font-mono text-[11px] text-slate-400">{item.hint}</span>}
                  {index === safeCursor && <CornerDownLeft className="h-3.5 w-3.5 shrink-0 text-[#3659c9]" />}
                </button>
              </li>
            );
          })}
        </ul>
        <div className="flex items-center justify-between border-t border-slate-100 bg-slate-50 px-4 py-2 text-[10.5px] text-slate-500">
          <span>↑↓ to move · Enter to select</span>
          <span>Ctrl K to open · Ctrl J for the Copilot</span>
        </div>
      </div>
    </div>
  );
}
