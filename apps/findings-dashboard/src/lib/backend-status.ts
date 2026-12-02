"use client";

import { useEffect, useState } from "react";
import { getBackendStatus } from "@/lib/aegis-api";

export type BackendState =
  | { state: "checking" }
  | { state: "online"; engine: string; languages: string[]; ai?: { configured: boolean; model: string | null } }
  | { state: "offline" };

/** Kiểm tra backend định kỳ để người vận hành biết ngay khi dịch vụ quét không chạy. */
export function useBackendStatus(intervalMs = 15000): BackendState {
  const [status, setStatus] = useState<BackendState>({ state: "checking" });

  useEffect(() => {
    let cancelled = false;
    const check = () => {
      getBackendStatus()
        .then((s) => {
          if (!cancelled) setStatus({ state: "online", engine: s.engine, languages: s.languages, ai: s.ai });
        })
        .catch(() => {
          if (!cancelled) setStatus({ state: "offline" });
        });
    };
    check();
    const timer = window.setInterval(check, intervalMs);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [intervalMs]);

  return status;
}
