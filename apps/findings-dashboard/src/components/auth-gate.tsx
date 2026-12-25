"use client";

import { createContext, useContext, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { KeyRound, LoaderCircle, ShieldCheck } from "lucide-react";
import { AUTH_REQUIRED_EVENT, getSession, signIn, signOut, type SessionInfo } from "@/lib/aegis-api";

const ROLE_RANK: Record<string, number> = { viewer: 0, developer: 1, analyst: 2, admin: 3 };

interface SessionContextValue {
  session: SessionInfo | null;
  /** True when the signed-in role is high enough, or when this workspace does not use sign-in. */
  can: (role: "viewer" | "developer" | "analyst" | "admin") => boolean;
  leave: () => Promise<void>;
}

const SessionContext = createContext<SessionContextValue>({ session: null, can: () => true, leave: async () => {} });

export const useSession = () => useContext(SessionContext);

/** Shows the sign-in screen only when the backend requires it. A local workspace opens directly. */
export function AuthGate({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [locked, setLocked] = useState(false);

  useEffect(() => {
    let cancelled = false;
    getSession()
      .then((info) => {
        if (cancelled) return;
        setSession(info);
        setLocked(info.auth_required && !info.user);
      })
      .catch(() => {
        // Backend offline: the pages already explain that; do not block them with a sign-in form.
      });
    const lock = () => setLocked(true);
    window.addEventListener(AUTH_REQUIRED_EVENT, lock);
    return () => {
      cancelled = true;
      window.removeEventListener(AUTH_REQUIRED_EVENT, lock);
    };
  }, []);

  if (locked) {
    return (
      <SignIn
        onSignedIn={(info) => {
          setSession(info);
          setLocked(false);
        }}
      />
    );
  }
  const can: SessionContextValue["can"] = (role) =>
    !session?.auth_required || (ROLE_RANK[session.user?.role ?? ""] ?? -1) >= ROLE_RANK[role];
  const leave = async () => {
    await signOut();
    setSession((current) => (current ? { ...current, user: null } : current));
    setLocked(true);
  };
  return <SessionContext.Provider value={{ session, can, leave }}>{children}</SessionContext.Provider>;
}

function SignIn({ onSignedIn }: { onSignedIn: (info: SessionInfo) => void }) {
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onSignedIn(await signIn(key.trim()));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to sign in.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="flex min-h-[100dvh] items-center justify-center bg-background px-4">
      <form onSubmit={(event) => void submit(event)} className="dashboard-card w-full max-w-[400px] p-6">
        <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 text-primary">
          <ShieldCheck className="h-5 w-5" />
        </span>
        <h1 className="mt-4 text-[18px] font-semibold text-foreground">Sign in to Aegis</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">Use the access key an administrator gave you.</p>
        <label className="mt-5 block text-[12.5px] font-medium text-foreground">
          Access key
          <span className="relative mt-1.5 block">
            <KeyRound className="absolute left-3 top-3 h-4 w-4 text-muted-foreground" />
            <input
              type="password"
              autoComplete="current-password"
              autoFocus
              value={key}
              onChange={(event) => setKey(event.target.value)}
              className="h-10 w-full rounded border border-input bg-surface pl-9 pr-3 font-mono text-[13px] font-normal text-foreground outline-none focus:border-primary"
            />
          </span>
        </label>
        {error && <p role="alert" className="mt-3 text-[12.5px] text-[#d92d20]">{error}</p>}
        <button
          type="submit"
          disabled={busy || !key.trim()}
          className="mt-5 inline-flex h-10 w-full items-center justify-center gap-2 rounded bg-primary text-[13px] font-semibold text-primary-foreground disabled:opacity-50"
        >
          {busy && <LoaderCircle className="h-4 w-4 animate-spin" />} Sign in
        </button>
      </form>
    </main>
  );
}
