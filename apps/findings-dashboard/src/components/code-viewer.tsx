"use client";

import type { ReactNode } from "react";
import { useTheme } from "@/lib/theme";

const KEYWORDS = new Set([
  "async", "await", "break", "class", "const", "def", "else", "elif", "export",
  "false", "for", "from", "function", "if", "import", "let", "new", "null",
  "pass", "return", "self", "static", "switch", "this", "throw", "true", "try",
  "var", "while", "with",
]);

function highlight(line: string, dark: boolean): ReactNode[] {
  const tokens = line.match(/\s+|#[^\n]*|\/\/[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b[A-Za-z_$][\w$]*\b|\b\d+(?:\.\d+)?\b|[^\s]/g) ?? [];
  return tokens.map((token, index) => {
    let className = "text-[#24292f] dark:text-[#d7dce5]";
    if (token.startsWith("#") || token.startsWith("//")) className = "text-[#6a737d] dark:text-[#7f8a9d]";
    else if (/^["'`]/.test(token)) className = "text-[#116329] dark:text-[#b8d7a3]";
    else if (/^\d/.test(token)) className = "text-[#8250df] dark:text-[#d6b77c]";
    else if (KEYWORDS.has(token)) className = "text-[#8250df] dark:text-[#c792ea]";
    else if (/^[A-Za-z_$]/.test(token)) className = dark
      ? "text-[#9cc7e8]"
      : "text-[#0550ae]";
    return <span key={index} className={className}>{token}</span>;
  });
}

export function CodeViewer({
  code,
  file,
  line,
  startLine,
  language,
  showHeader = true,
  fill = false,
}: {
  code: string;
  file: string;
  line: number | null;
  startLine?: number | null;
  language?: string;
  showHeader?: boolean;
  fill?: boolean;
}) {
  const { theme } = useTheme();
  const dark = theme === "dark";
  const lines = code.split("\n");
  const firstLine = startLine ?? line;
  return (
    <div className={`overflow-hidden rounded-lg border border-[#dfe2e7] bg-[#f8fafc] dark:border-[#272d38] dark:bg-[#0d1117] ${fill ? "flex h-full flex-col" : ""}`}>
      {showHeader && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e1e4e9] bg-[#f1f3f5] px-3 py-2 dark:border-[#2a303b] dark:bg-[#1d222b]">
          <span className="truncate font-mono text-[10px] text-[#343a45] dark:text-[#c4ccd8]" title={file}>
            {file}{line ? `:${line}` : ""}
          </span>
          <span className="text-[9px] uppercase tracking-[0.12em] text-[#737984] dark:text-[#828d9d]">{language || "source"}</span>
        </div>
      )}
      <div className={`overflow-x-auto py-2 font-mono text-[11px] leading-6 ${fill ? "min-h-[300px] flex-1" : ""}`}>
        {lines.map((content, index) => (
          <div
            key={index}
            className={`flex min-w-max px-3 ${
              firstLine !== null && firstLine + index === line
                ? "bg-[#eaf2ff] ring-1 ring-inset ring-[#438cff]/25 dark:bg-[#29364a] dark:ring-[#5e8ce1]/35"
                : ""
            }`}
          >
            <span className="mr-4 w-8 select-none text-right text-[#8c959f] dark:text-[#707b8b]">
              {firstLine === null ? "—" : firstLine + index}
            </span>
            <code className="whitespace-pre">{highlight(content, dark)}</code>
          </div>
        ))}
      </div>
    </div>
  );
}
