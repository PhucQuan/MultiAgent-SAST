"use client";

import { useSyncExternalStore } from "react";
import { getBackendStatus } from "@/lib/aegis-api";

export type BackendState =
  | { state: "checking" }
  | { state: "online"; engine: string; languages: string[]; ai?: { configured: boolean; model: string | null } }
  | { state: "offline" };

/*
 * One shared poller for the whole app: every page reads the same answer, so switching pages never
 * flashes "not configured" while a fresh request is in flight, and the backend is asked once per interval.
 */
const INTERVAL_MS = 15000;
const CHECKING: BackendState = { state: "checking" };
let current: BackendState = CHECKING;
let timer: number | undefined;
const listeners = new Set<() => void>();

function publish(next: BackendState) {
  current = next;
  listeners.forEach((notify) => notify());
}

function check() {
  getBackendStatus()
    .then((s) => publish({ state: "online", engine: s.engine, languages: s.languages, ai: s.ai }))
    .catch(() => publish({ state: "offline" }));
}

function subscribe(notify: () => void) {
  listeners.add(notify);
  if (listeners.size === 1) {
    check();
    timer = window.setInterval(check, INTERVAL_MS);
  }
  return () => {
    listeners.delete(notify);
    if (listeners.size === 0) window.clearInterval(timer);
  };
}

/** Ask for a fresh status now (for example after the user presses Refresh). */
export function refreshBackendStatus() {
  check();
}

/** Kiểm tra backend định kỳ để người vận hành biết ngay khi dịch vụ quét không chạy. */
export function useBackendStatus(): BackendState {
  return useSyncExternalStore(subscribe, () => current, () => CHECKING);
}
