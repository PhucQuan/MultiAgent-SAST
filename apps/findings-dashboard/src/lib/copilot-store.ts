import type { CopilotCitation } from "@/lib/aegis-api";

export interface CopilotMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  ts: number;
  mode?: "ai" | "local";
  citations?: CopilotCitation[];
  suggestions?: string[];
  note?: string | null;
  error?: boolean;
}

export interface CopilotConversation {
  id: string;
  title: string;
  updatedAt: number;
  messages: CopilotMessage[];
}

const KEY = "veritrace_copilot_v1";
const MAX_CONVERSATIONS = 30;
const MAX_MESSAGES = 120;

export function newId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
}

export function loadConversations(): CopilotConversation[] {
  if (typeof window === "undefined") return [];
  try {
    const parsed = JSON.parse(window.localStorage.getItem(KEY) ?? "[]") as CopilotConversation[];
    return Array.isArray(parsed) ? parsed.filter((item) => item && Array.isArray(item.messages)) : [];
  } catch {
    return [];
  }
}

export function saveConversations(items: CopilotConversation[]): void {
  try {
    const trimmed = [...items]
      .sort((a, b) => b.updatedAt - a.updatedAt)
      .slice(0, MAX_CONVERSATIONS)
      .map((item) => ({ ...item, messages: item.messages.slice(-MAX_MESSAGES) }));
    window.localStorage.setItem(KEY, JSON.stringify(trimmed));
  } catch {
    // storage full or blocked: keep working in memory
  }
}

export function titleFrom(text: string): string {
  const clean = text.replace(/\s+/g, " ").trim();
  return clean.length > 44 ? `${clean.slice(0, 43)}…` : clean || "New chat";
}

/** Wall-clock time; kept here so components stay free of direct impure calls. */
export function now(): number {
  return Date.now();
}
