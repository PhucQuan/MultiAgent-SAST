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
