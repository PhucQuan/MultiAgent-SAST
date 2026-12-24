"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Check, CircleHelp, Eye, EyeOff, RefreshCw, X } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { EmptyState, PageHeader, Panel, SeverityTag, StatTile, StatusTag } from "@/components/ds";
import {
  createEvaluation,
  getEvaluation,
  labelEvaluation,
  type EvaluationAnnotator,
  type EvaluationLabelValue,
  type EvaluationRate,
  type EvaluationState,
} from "@/lib/aegis-api";
import type { NormalizedFinding } from "@/lib/report-types";

interface EvaluatePageProps {
  scanId: string | null;
  projectName?: string;
  findings: NormalizedFinding[];
  onOpenFinding: (key: string) => void;
}

type Stratum = "open" | "dismissed";
type Filter = "unlabelled" | "all" | Stratum;

const ANNOTATOR_KEY = "aegis-findings-dashboard/evaluate/annotator";

const LABEL_BUTTONS: { value: EvaluationLabelValue; text: string; icon: typeof Check; tone: string }[] = [
  { value: "tp", text: "Real bug", icon: Check, tone: "border-[#e11d48]/40 bg-[#e11d48]/10 text-[#e11d48]" },
  { value: "fp", text: "False positive", icon: X, tone: "border-[#079455]/40 bg-[#079455]/10 text-[#079455]" },
  { value: "unsure", text: "Unsure", icon: CircleHelp, tone: "border-slate-400/50 bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200" },
];

const pct = (x: number | null | undefined) => (x == null ? "–" : `${Math.round(x * 100)}%`);
const ciText = (r: EvaluationRate) => (r.ci ? `95% CI ${pct(r.ci[0])}–${pct(r.ci[1])}` : "no decided labels yet");

function kappaReading(k: number | null | undefined): string {
  if (k == null) return "needs findings labelled by both A and B";
  if (k < 0.2) return "slight agreement: revisit the labelling guide";
  if (k < 0.4) return "fair agreement";
  if (k < 0.6) return "moderate agreement";
  if (k < 0.8) return "substantial agreement";
  return "almost perfect agreement";
}

export function EvaluatePage({ scanId, projectName, findings, onOpenFinding }: EvaluatePageProps) {
  const [annotator, setAnnotator] = useState<EvaluationAnnotator>(() =>
    typeof window !== "undefined" && window.localStorage.getItem(ANNOTATOR_KEY) === "B" ? "B" : "A",
  );
  const [state, setState] = useState<EvaluationState | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dismissedSize, setDismissedSize] = useState(100);
  const [seed, setSeed] = useState(0);
  const [filter, setFilter] = useState<Filter>("unlabelled");
  const [blind, setBlind] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!scanId) return;
    setLoading(true);
    setError(null);
    try {
      setState(await getEvaluation(scanId, annotator));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [scanId, annotator]);

  useEffect(() => {
    if (!scanId) return;
    let live = true;
    getEvaluation(scanId, annotator)
      .then((next) => {
        if (!live) return;
        setState(next);
        setError(null);
      })
      .catch((e: unknown) => {
        if (live) setError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      live = false;
    };
  }, [scanId, annotator]);

  useEffect(() => {
    window.localStorage.setItem(ANNOTATOR_KEY, annotator);
  }, [annotator]);

  const byFingerprint = useMemo(() => {
    const map = new Map<string, NormalizedFinding>();
    for (const f of findings) if (f.fingerprint) map.set(f.fingerprint, f);
    return map;
  }, [findings]);

  const labels = useMemo(() => state?.labels ?? {}, [state]);
  const sample = useMemo(() => state?.sample ?? [], [state]);
  const rows = useMemo(
    () =>
      sample.filter((s) =>
        filter === "all" ? true : filter === "unlabelled" ? !labels[s.fingerprint] : s.stratum === filter,
      ),
    [sample, labels, filter],
  );
  const missing = sample.filter((s) => !byFingerprint.has(s.fingerprint)).length;

  async function handleCreate(reset: boolean) {
    if (!scanId) return;
    if (reset && !window.confirm("Draw a new sample? Labels from both annotators on the current sample are discarded.")) return;
    setLoading(true);
    try {
      await createEvaluation(scanId, { dismissed_size: dismissedSize, seed, reset });
      setState(await getEvaluation(scanId, annotator));
      toast.success("Evaluation sample drawn");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  async function handleLabel(fingerprint: string, label: EvaluationLabelValue) {
    if (!scanId) return;
    setBusy(fingerprint);
    try {
      const next = labels[fingerprint] === label ? null : label;
      setState(await labelEvaluation(scanId, annotator, fingerprint, next));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  if (!scanId) {
    return (
      <Shell>
        <PageHeader title="Evaluate" subtitle="Measure how good a scan really is by labelling a sample of its findings." />
        <EmptyState
          title="Open a backend scan first"
          description="Evaluation is stored with a scan on the backend. Pick a completed scan from Issues or Reports, then come back here."
        />
      </Shell>
    );
  }

  const m = state?.metrics;
  const mine = m?.progress[annotator];
  const disagreementList = Array.isArray(m?.disagreements) ? m.disagreements : [];
  const disagreementCount = Array.isArray(m?.disagreements) ? m.disagreements.length : (m?.disagreements ?? 0);

  return (
    <Shell>
      <PageHeader
        title="Evaluate"
        subtitle={`${projectName ?? "Scan"} · ${scanId}`}
        actions={
          <>
            <div className="flex items-center rounded-md border border-border p-0.5" role="radiogroup" aria-label="Annotator">
              {(["A", "B"] as const).map((a) => (
                <button
                  key={a}
                  type="button"
                  role="radio"
                  aria-checked={annotator === a}
                  onClick={() => setAnnotator(a)}
                  className={`rounded px-3 py-1 text-[12.5px] font-semibold ${
                    annotator === a ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  Annotator {a}
                </button>
              ))}
            </div>
            <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
              <RefreshCw className={loading ? "animate-spin" : ""} /> Refresh
            </Button>
          </>
        }
      />

      {error && <p className="rounded-md border border-[#e11d48]/30 bg-[#e11d48]/5 px-3 py-2 text-[12.5px] text-[#e11d48]">{error}</p>}

      {state && !state.sample ? (
        <Panel title="Draw an evaluation sample">
          <p className="max-w-3xl text-[13px] leading-5 text-muted-foreground">
            Every finding the scan left open is labelled, which gives the precision of the list a developer actually sees. A
            fixed random sample of the dismissed findings is labelled too, to estimate how many real bugs the triage threw
            away. Two people label independently; neither sees the other&apos;s labels until both have finished.
          </p>
          <div className="mt-4 flex flex-wrap items-end gap-3">
            <label className="text-[12px] text-muted-foreground">
              Dismissed findings to sample
              <input
                type="number"
                min={0}
                max={2000}
                value={dismissedSize}
                onChange={(e) => setDismissedSize(Math.max(0, Math.min(2000, Number(e.target.value) || 0)))}
                className="mt-1 block w-32 rounded-md border border-input bg-background px-2 py-1.5 font-mono text-[13px] text-foreground"
              />
            </label>
            <label className="text-[12px] text-muted-foreground">
              Seed
              <input
                type="number"
                value={seed}
                onChange={(e) => setSeed(Number(e.target.value) || 0)}
                className="mt-1 block w-24 rounded-md border border-input bg-background px-2 py-1.5 font-mono text-[13px] text-foreground"
              />
            </label>
            <Button size="sm" onClick={() => void handleCreate(false)} disabled={loading}>
              Draw sample
            </Button>
          </div>
        </Panel>
      ) : null}

      {state?.sample && m ? (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <StatTile
              label={`Your progress (${annotator})`}
              value={`${(mine?.open ?? 0) + (mine?.dismissed ?? 0)}/${m.sizes.open + m.sizes.dismissed}`}
              detail={`open ${mine?.open ?? 0}/${m.sizes.open} · dismissed ${mine?.dismissed ?? 0}/${m.sizes.dismissed}`}
            />
            <StatTile
              label="Precision of open findings"
              value={pct(m.open_precision.rate)}
              detail={`${m.open_precision.tp}/${m.open_precision.decided} real · ${ciText(m.open_precision)}`}
            />
            <StatTile
              label="Real bugs among dismissed"
              value={pct(m.dismissed_tp_rate.rate)}
              detail={
                m.estimated_real_bugs_dismissed
                  ? `≈ ${m.estimated_real_bugs_dismissed.point} of ${m.dismissed_total} dismissed (CI ${m.estimated_real_bugs_dismissed.ci[0]}–${m.estimated_real_bugs_dismissed.ci[1]})`
                  : `${m.dismissed_total} dismissed in total; label the sample to estimate`
              }
            />
            <StatTile
              label="Agreement (Cohen's κ)"
              value={m.kappa == null ? "–" : m.kappa.toFixed(2)}
              detail={`${m.pairs} labelled by both · ${disagreementCount} disagree · ${kappaReading(m.kappa)}`}
            />
          </div>
          <p className="text-[12px] leading-5 text-muted-foreground">
            Metrics use the consensus label when both annotators labelled a finding, a single label otherwise, and leave
            out findings the two disagree on and those marked unsure. Sample drawn {state.created_at ?? ""} with seed{" "}
            {state.seed}.
            {missing > 0 ? ` ${missing} sampled findings are not in the loaded report; reload the scan to label them.` : ""}
          </p>

          {state.both_finished && state.all_labels && disagreementList.length > 0 ? (
            <Panel title="Disagreements to discuss" meta={`${disagreementList.length}`}>
              <ul className="divide-y divide-border">
                {disagreementList.map((fp) => {
                  const f = byFingerprint.get(fp);
                  return (
                    <li key={fp} className="flex flex-wrap items-center justify-between gap-2 py-2 text-[12.5px]">
                      <button type="button" className="min-w-0 truncate text-left font-medium text-foreground hover:underline" onClick={() => f && onOpenFinding(f.key)}>
                        {f ? `${f.title} · ${f.filePath}${f.line ? `:${f.line}` : ""}` : fp}
                      </button>
                      <span className="font-mono text-muted-foreground">
                        A: {state.all_labels?.A[fp]} · B: {state.all_labels?.B[fp]}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </Panel>
          ) : null}

          <Panel
            title="Label findings"
            meta={`${rows.length} shown`}
            noPadding
            action={
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={filter}
                  onChange={(e) => setFilter(e.target.value as Filter)}
                  aria-label="Filter sample"
                  className="rounded-md border border-input bg-background px-2 py-1 text-[12px] text-foreground"
                >
                  <option value="unlabelled">Not yet labelled by me</option>
                  <option value="all">Whole sample</option>
                  <option value="open">Open stratum</option>
                  <option value="dismissed">Dismissed stratum</option>
                </select>
                <Button variant="ghost" size="sm" onClick={() => setBlind((b) => !b)} title="Hiding the tool's verdict keeps it from anchoring your label">
                  {blind ? <EyeOff /> : <Eye />} {blind ? "Tool verdict hidden" : "Tool verdict shown"}
                </Button>
                <Button variant="outline" size="sm" onClick={() => void handleCreate(true)} disabled={loading}>
                  New sample
                </Button>
              </div>
            }
          >
            {rows.length === 0 ? (
              <div className="p-6 text-center text-[13px] text-muted-foreground">
                {filter === "unlabelled" ? "You have labelled every finding in the sample." : "Nothing in this view."}
              </div>
            ) : (
              <ul className="divide-y divide-border">
                {rows.slice(0, 200).map((s) => {
                  const f = byFingerprint.get(s.fingerprint);
                  const current = labels[s.fingerprint];
                  return (
                    <li key={s.fingerprint} className="grid gap-2 px-4 py-3 md:grid-cols-[1fr_auto] md:items-center">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          {f ? <SeverityTag severity={f.severity} /> : null}
                          {!blind && f ? <StatusTag status={f.status} /> : null}
                          <span className="rounded border border-border px-1.5 py-0.5 font-mono text-[10.5px] uppercase text-muted-foreground">
                            {s.stratum}
                          </span>
                          {f?.cweId ? <span className="font-mono text-[11px] text-muted-foreground">{f.cweId}</span> : null}
                        </div>
                        {f ? (
                          <button type="button" onClick={() => onOpenFinding(f.key)} className="mt-1 block max-w-full truncate text-left text-[13px] font-medium text-foreground hover:underline">
                            {f.title}
                          </button>
                        ) : (
                          <p className="mt-1 font-mono text-[12px] text-muted-foreground">{s.fingerprint} (not in loaded report)</p>
                        )}
                        {f ? (
                          <p className="truncate font-mono text-[11.5px] text-muted-foreground">
                            {f.filePath}
                            {f.line ? `:${f.line}` : ""}
                            {f.sinkFunction ? ` · sink ${f.sinkFunction}` : ""}
                          </p>
                        ) : null}
                      </div>
                      <div className="flex gap-1.5" role="group" aria-label="Label">
                        {LABEL_BUTTONS.map(({ value, text, icon: Icon, tone }) => (
                          <button
                            key={value}
                            type="button"
                            disabled={busy === s.fingerprint}
                            aria-pressed={current === value}
                            onClick={() => void handleLabel(s.fingerprint, value)}
                            className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-[12px] font-medium transition-colors disabled:opacity-50 ${
                              current === value ? tone : "border-border text-muted-foreground hover:text-foreground"
                            }`}
                          >
                            <Icon className="h-3.5 w-3.5" /> {text}
                          </button>
                        ))}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
            {rows.length > 200 ? (
              <p className="border-t border-border px-4 py-2 text-[12px] text-muted-foreground">
                Showing the first 200; label these and the list moves on.
              </p>
            ) : null}
          </Panel>
        </>
      ) : null}
    </Shell>
  );
}

function Shell({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex flex-1 flex-col overflow-y-auto bg-background p-6">
      <div className="mx-auto w-full max-w-[1380px] space-y-4">{children}</div>
    </div>
  );
}
