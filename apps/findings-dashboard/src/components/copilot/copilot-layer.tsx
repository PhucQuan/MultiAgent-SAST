"use client";

import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { Sparkles } from "lucide-react";
import { CommandPalette } from "@/components/command-palette";
import { CopilotPanel, type CopilotHandle } from "@/components/copilot/copilot-panel";
import type { BackendProject } from "@/lib/aegis-api";
import type { NormalizedFinding } from "@/lib/report-types";

const noopSubscribe = () => () => {};

export const OPEN_PALETTE_EVENT = "veritrace:open-palette";
export const TOGGLE_COPILOT_EVENT = "veritrace:toggle-copilot";

/** Open the command palette from anywhere (top bar button). */
export function openCommandPalette(): void {
  window.dispatchEvent(new Event(OPEN_PALETTE_EVENT));
}

/** Toggle the Copilot panel from anywhere. */
export function toggleCopilot(): void {
  window.dispatchEvent(new Event(TOGGLE_COPILOT_EVENT));
}

interface CopilotLayerProps {
  scanId: string | null;
  scanLabel: string | null;
  finding: { id: string; title: string } | null;
  findings: NormalizedFinding[];
  projects?: BackendProject[];
  onNavigate: (tab: string) => void;
  onOpenFinding: (finding: NormalizedFinding) => void;
  onOpenFindingById: (findingId: string) => void;
  onOpenScan: (scanId: string, projectId: string) => void;
  onImport?: () => void;
  onExportSarif?: () => void;
}

/** Floating Copilot launcher, chat panel, command palette and their keyboard shortcuts (Ctrl+K, Ctrl+J). */
export function CopilotLayer(props: CopilotLayerProps) {
  const mounted = useSyncExternalStore(noopSubscribe, () => true, () => false);
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const copilotRef = useRef<CopilotHandle | null>(null);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey) return;
      const key = event.key.toLowerCase();
      if (key === "k") {
        event.preventDefault();
        setPaletteOpen((open) => !open);
      } else if (key === "j") {
        event.preventDefault();
        setCopilotOpen((open) => !open);
      }
    };
    const onPalette = () => setPaletteOpen(true);
    const onCopilot = () => setCopilotOpen((open) => !open);
    window.addEventListener("keydown", onKey);
    window.addEventListener(OPEN_PALETTE_EVENT, onPalette);
    window.addEventListener(TOGGLE_COPILOT_EVENT, onCopilot);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener(OPEN_PALETTE_EVENT, onPalette);
      window.removeEventListener(TOGGLE_COPILOT_EVENT, onCopilot);
    };
  }, []);

  if (!mounted) return null;

  const askCopilot = (text: string) => {
    setCopilotOpen(true);
    if (text.trim()) window.setTimeout(() => copilotRef.current?.ask(text), 80);
  };

  return (
    <>
      {!copilotOpen && (
        <button
          type="button"
          onClick={() => setCopilotOpen(true)}
          className="fixed bottom-5 right-5 z-30 flex items-center gap-2 rounded-full border border-[#cfd8f5] bg-white py-2 pl-3 pr-3.5 text-[12.5px] font-semibold text-slate-800 shadow-[0_8px_24px_-6px_rgba(54,89,201,0.45)] transition hover:-translate-y-0.5 hover:shadow-[0_12px_28px_-6px_rgba(54,89,201,0.55)]"
          aria-label="Open Veritrace Copilot (Ctrl+J)"
        >
          <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#3659c9] text-white"><Sparkles className="h-3.5 w-3.5" /></span>
          Copilot
          <span className="rounded bg-[#eef2ff] px-1.5 py-0.5 font-mono text-[9.5px] font-bold uppercase tracking-wide text-[#3659c9]">Ask</span>
        </button>
      )}
      <CopilotPanel
        open={copilotOpen}
        onOpenChange={setCopilotOpen}
        scanId={props.scanId}
        scanLabel={props.scanLabel}
        finding={props.finding}
        onOpenFinding={props.onOpenFindingById}
        controlRef={copilotRef}
      />
      {paletteOpen && (
        <CommandPalette
          open
          onClose={() => setPaletteOpen(false)}
          findings={props.findings}
          projects={props.projects ?? []}
          onNavigate={props.onNavigate}
          onOpenFinding={props.onOpenFinding}
          onOpenScan={props.onOpenScan}
          onAskCopilot={askCopilot}
          onImport={props.onImport ?? (() => props.onNavigate("dashboard"))}
          onExportSarif={props.onExportSarif}
        />
      )}
    </>
  );
}
