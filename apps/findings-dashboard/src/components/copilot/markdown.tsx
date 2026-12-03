"use client";

import { Fragment, useState, type ReactNode } from "react";
import { Check, Copy } from "lucide-react";
import type { CopilotCitation } from "@/lib/aegis-api";

const INLINE = /(\*\*[^*]+\*\*|`[^`]+`|\[F\d+\]|(?<![\w*])_[^_]+_(?![\w*])|(?<![\w*])\*[^*\s][^*]*\*(?![\w*]))/g;

export const SEVERITY_DOT: Record<string, string> = {
  critical: "bg-rose-500",
  high: "bg-orange-500",
  medium: "bg-amber-400",
  low: "bg-sky-400",
  info: "bg-slate-400",
};

interface InlineProps {
  text: string;
  citations: CopilotCitation[];
  onCite: (citation: CopilotCitation) => void;
}

function Inline({ text, citations, onCite }: InlineProps): ReactNode {
  return text.split(INLINE).map((part, index) => {
    if (!part) return null;
    if (part.startsWith("**") && part.endsWith("**")) {
      const inner = part.slice(2, -2);
      const hit = /^F\d+$/.test(inner) ? citations.find((item) => item.ref === inner) : undefined;
      if (hit) {
        return (
          <button
            key={index}
            type="button"
            onClick={() => onCite(hit)}
            title={`Open ${hit.title} · ${hit.file}:${hit.line ?? "?"}`}
            className="rounded-md bg-blue-50 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-blue-700 hover:bg-blue-100"
          >
            {inner}
          </button>
        );
      }
      return <strong key={index} className="font-semibold text-slate-900">{inner}</strong>;
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return <code key={index} className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[11.5px] text-slate-800">{part.slice(1, -1)}</code>;
    }
    const cite = /^\[(F\d+)\]$/.exec(part);
    if (cite) {
      const hit = citations.find((item) => item.ref === cite[1]);
      return hit ? (
        <button
          key={index}
          type="button"
          onClick={() => onCite(hit)}
          title={`${hit.title} · ${hit.file}:${hit.line ?? "?"}`}
          className="mx-0.5 rounded-md bg-blue-50 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-blue-700 hover:bg-blue-100"
        >
          {cite[1]}
        </button>
      ) : (
        <span key={index} className="font-mono text-[11px] text-slate-500">{part}</span>
      );
    }
    if ((part.startsWith("_") && part.endsWith("_")) || (part.startsWith("*") && part.endsWith("*"))) {
      return <em key={index} className="text-slate-600">{part.slice(1, -1)}</em>;
    }
    return <Fragment key={index}>{part}</Fragment>;
  });
}

function CodeBlock({ code, lang }: { code: string; lang: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="my-2 overflow-hidden rounded-lg border border-slate-800 bg-[#14181f]">
      <div className="flex items-center justify-between px-3 py-1.5 text-[10px] uppercase tracking-wide text-slate-400">
        <span>{lang || "code"}</span>
        <button
          type="button"
          onClick={() => {
            void navigator.clipboard.writeText(code).then(() => {
              setCopied(true);
              window.setTimeout(() => setCopied(false), 1500);
            });
          }}
          className="flex items-center gap-1 normal-case text-slate-300 hover:text-white"
          aria-label="Copy code"
        >
          {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="overflow-x-auto px-3 pb-3 font-mono text-[11.5px] leading-5 text-slate-200"><code>{code}</code></pre>
    </div>
  );
}

interface MarkdownProps {
  text: string;
  citations?: CopilotCitation[];
  onCite: (citation: CopilotCitation) => void;
}

/** Small, dependency-free markdown renderer: headings, lists, bold, italics, inline code, fenced code, finding references. */
export function Markdown({ text, citations = [], onCite }: MarkdownProps) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;
  let key = 0;
  const inline = (value: string) => <Inline text={value} citations={citations} onCite={onCite} />;

  while (i < lines.length) {
    const line = lines[i];
    const fence = /^```(\w*)\s*$/.exec(line);
    if (fence) {
      const code: string[] = [];
      i += 1;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) code.push(lines[i++]);
      i += 1;
      blocks.push(<CodeBlock key={key++} code={code.join("\n")} lang={fence[1]} />);
      continue;
    }
    const heading = /^(#{1,4})\s+(.*)$/.exec(line);
    if (heading) {
      blocks.push(<h4 key={key++} className="mb-1 mt-2 text-[13px] font-semibold text-slate-900">{inline(heading[2])}</h4>);
      i += 1;
      continue;
    }
    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) items.push(lines[i++].replace(/^\s*[-*]\s+/, ""));
      blocks.push(
        <ul key={key++} className="my-1.5 space-y-1 pl-4">
          {items.map((item, index) => <li key={index} className="list-disc marker:text-slate-400">{inline(item)}</li>)}
        </ul>,
      );
      continue;
    }
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) items.push(lines[i++].replace(/^\s*\d+\.\s+/, ""));
      blocks.push(
        <ol key={key++} className="my-1.5 space-y-1 pl-4">
          {items.map((item, index) => <li key={index} className="list-decimal marker:text-slate-400">{inline(item)}</li>)}
        </ol>,
      );
      continue;
    }
    if (!line.trim()) {
      i += 1;
      continue;
    }
    const para: string[] = [];
    while (i < lines.length && lines[i].trim() && !/^```/.test(lines[i]) && !/^#{1,4}\s/.test(lines[i]) && !/^\s*([-*]|\d+\.)\s+/.test(lines[i])) para.push(lines[i++]);
    blocks.push(<p key={key++} className="my-1.5 whitespace-pre-wrap">{inline(para.join("\n"))}</p>);
  }
  return <div className="text-[12.5px] leading-6 text-slate-700">{blocks}</div>;
}
