"use client";

import { Fragment, useState, type ReactNode } from "react";
import { Check, Copy } from "lucide-react";
import type { CopilotCitation } from "@/lib/aegis-api";

const INLINE =
  /(\*\*[^*]+\*\*|`[^`]+`|\[F\d+\]|(?<![\w*])_[^_]+_(?![\w*])|(?<![\w*])\*[^*\s][^*]*\*(?![\w*]))/g;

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
      const hit = /^F\d+$/.test(inner)
        ? citations.find((item) => item.ref === inner)
        : undefined;
      if (hit) {
        return (
          <button
            key={index}
            type="button"
            onClick={() => onCite(hit)}
            title={`Open ${hit.title} · ${hit.file}:${hit.line ?? "?"}`}
            className="rounded border border-primary/25 bg-primary/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-primary hover:bg-primary hover:text-primary-foreground"
          >
            {inner}
          </button>
        );
      }
      return (
        <strong key={index} className="font-semibold text-foreground">
          {inner}
        </strong>
      );
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return (
        <code
          key={index}
          className="rounded bg-surface-muted px-1 py-0.5 font-mono text-[11.5px] text-foreground"
        >
          {part.slice(1, -1)}
        </code>
      );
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
          className="mx-0.5 rounded border border-primary/25 bg-primary/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-primary hover:bg-primary hover:text-primary-foreground"
        >
          {cite[1]}
        </button>
      ) : (
        <span key={index} className="font-mono text-[11px] text-muted-foreground">
          {part}
        </span>
      );
    }
    if (
      (part.startsWith("_") && part.endsWith("_")) ||
      (part.startsWith("*") && part.endsWith("*"))
    ) {
      return (
        <em key={index} className="text-muted-foreground">
          {part.slice(1, -1)}
        </em>
      );
    }
    return <Fragment key={index}>{part}</Fragment>;
  });
}

function CodeBlock({ code, lang }: { code: string; lang: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="my-2 overflow-hidden rounded border border-border bg-[#0d1117]">
      <div className="flex items-center justify-between border-b border-white/10 px-3 py-1.5 text-[10px] uppercase tracking-wide text-slate-400">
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
      <pre className="overflow-x-auto px-3 py-2.5 font-mono text-[11.5px] leading-5 text-slate-200">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function isTableRow(line: string): boolean {
  const trimmed = line.trim();
  return trimmed.includes("|") && trimmed.replace(/[^|]/g, "").length >= 2;
}

function isTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes("|") || !trimmed.includes("-")) return false;
  const cells = parseTableCells(trimmed);
  return cells.length > 0 && cells.every((c) => /^:?-{2,}:?$/.test(c));
}

function parseTableCells(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|")) trimmed = trimmed.slice(0, -1);
  return trimmed.split("|").map((c) => c.trim());
}

interface MarkdownProps {
  text: string;
  citations?: CopilotCitation[];
  onCite: (citation: CopilotCitation) => void;
}

/** Dependency-free GFM markdown renderer: tables, headings, lists, bold, italics, inline code, fenced code, finding references. */
export function Markdown({ text, citations = [], onCite }: MarkdownProps) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;
  let key = 0;
  const inline = (value: string) => <Inline text={value} citations={citations} onCite={onCite} />;

  while (i < lines.length) {
    const line = lines[i];

    // Fenced code blocks
    const fence = /^```(\w*)\s*$/.exec(line);
    if (fence) {
      const code: string[] = [];
      i += 1;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) code.push(lines[i++]);
      i += 1;
      blocks.push(<CodeBlock key={key++} code={code.join("\n")} lang={fence[1]} />);
      continue;
    }

    // GFM Markdown Tables
    if (isTableRow(line) && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = parseTableCells(line);
      i += 2; // skip header + separator
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim() && isTableRow(lines[i])) {
        rows.push(parseTableCells(lines[i++]));
      }
      blocks.push(
        <div
          key={key++}
          className="my-2.5 overflow-x-auto rounded border border-border bg-surface"
        >
          <table className="w-full border-collapse text-left text-[12px]">
            <thead className="border-b border-border bg-surface-muted/80">
              <tr>
                {headers.map((h, hIdx) => (
                  <th
                    key={hIdx}
                    className="whitespace-nowrap px-3 py-2 font-semibold text-foreground"
                  >
                    {inline(h)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {rows.map((row, rIdx) => (
                <tr key={rIdx} className="hover:bg-surface-muted/40">
                  {headers.map((_, cIdx) => (
                    <td
                      key={cIdx}
                      className="px-3 py-2 align-top text-foreground/90"
                    >
                      {inline(row[cIdx] ?? "")}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    // Headings
    const heading = /^(#{1,4})\s+(.*)$/.exec(line);
    if (heading) {
      blocks.push(
        <h4 key={key++} className="mb-1 mt-2.5 text-[13px] font-semibold text-foreground">
          {inline(heading[2])}
        </h4>,
      );
      i += 1;
      continue;
    }

    // Horizontal rule
    if (/^\s*([-*_])\1{2,}\s*$/.test(line)) {
      blocks.push(<hr key={key++} className="my-2 border-border" />);
      i += 1;
      continue;
    }

    // Unordered list
    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(lines[i++].replace(/^\s*[-*]\s+/, ""));
      }
      blocks.push(
        <ul key={key++} className="my-1.5 space-y-1 pl-4">
          {items.map((item, index) => (
            <li key={index} className="list-disc marker:text-muted-foreground">
              {inline(item)}
            </li>
          ))}
        </ul>,
      );
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i++].replace(/^\s*\d+\.\s+/, ""));
      }
      blocks.push(
        <ol key={key++} className="my-1.5 space-y-1 pl-4">
          {items.map((item, index) => (
            <li key={index} className="list-decimal marker:text-muted-foreground">
              {inline(item)}
            </li>
          ))}
        </ol>,
      );
      continue;
    }

    if (!line.trim()) {
      i += 1;
      continue;
    }

    // Paragraph (stop before tables, headings, lists, fences)
    const para: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^```/.test(lines[i]) &&
      !/^#{1,4}\s/.test(lines[i]) &&
      !/^\s*([-*]|\d+\.)\s+/.test(lines[i]) &&
      !(isTableRow(lines[i]) && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
    ) {
      para.push(lines[i++]);
    }
    blocks.push(
      <p key={key++} className="my-1.5 whitespace-pre-wrap">
        {inline(para.join("\n"))}
      </p>,
    );
  }
  return <div className="text-[12.5px] leading-6 text-foreground/90">{blocks}</div>;
}
