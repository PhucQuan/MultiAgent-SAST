"use client";

import { useState } from "react";
import { Check, Copy, Terminal } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";

interface IntegrationSnippet {
  id: string;
  title: string;
  runtime: string;
  command: string;
}

const SNIPPETS: IntegrationSnippet[] = [
  {
    id: "cli",
    title: "CLI scan & SARIF export",
    runtime: "Terminal / Bash",
    command: "python -m aegis scan . --strategy S1 --trace-routes --config rules/semgrep-oss-full -o aegis-out",
  },
  {
    id: "github-actions",
    title: "GitHub Actions code scanning",
    runtime: ".github/workflows/aegis-sast.yml",
    command: `name: Aegis-SAST Scan
on: [push, pull_request]
jobs:
  sast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install -r requirements-aegis.txt
      - run: python -m aegis scan . --strategy S0 --trace-routes --config rules/semgrep-oss-full -o aegis-out
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: aegis-out/aegis.sarif`,
  },
  {
    id: "pre-commit",
    title: "Git pre-commit hook",
    runtime: ".pre-commit-config.yaml",
    command: `repos:
  - repo: local
    hooks:
      - id: aegis-sast
        name: Aegis SAST Security Guard
        entry: python -m aegis scan . --strategy S0 --trace-routes --config rules/semgrep-oss-full -o aegis-out
        language: system
        pass_filenames: false
        stages: [pre-push]`,
  },
  {
    id: "api",
    title: "REST API scan trigger",
    runtime: "HTTP POST /api/v1/scan",
    command: `curl -X POST http://localhost:8000/api/v1/scan \\
  -H "Content-Type: application/json" \\
  -d '{"path": ".", "config": {"enable_ai_verification": false, "language": "python"}}'`,
  },
];

export function IntegrationsPage() {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    toast.success("Copied to clipboard");
    setTimeout(() => setCopiedId(null), 1600);
  };

  return (
    <div className="flex flex-1 flex-col overflow-y-auto bg-slate-50/50 p-6 dark:bg-[#0b0f19]">
      <div className="mx-auto w-full max-w-[1100px] space-y-5">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Pipeline integration
          </h1>
          <p className="mt-0.5 text-[12.5px] text-slate-500">
            CI/CD runners, git hooks, and REST endpoints for automated scanning.
          </p>
        </div>

        <div className="space-y-4">
          {SNIPPETS.map((snippet) => {
            const isCopied = copiedId === snippet.id;
            return (
              <div
                key={snippet.id}
                className="rounded-lg border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900"
              >
                <div className="flex items-center justify-between pb-2.5">
                  <div className="flex items-center gap-2">
                    <Terminal className="h-4 w-4 text-slate-500" />
                    <span className="font-semibold text-[13px] text-slate-900 dark:text-slate-100">
                      {snippet.title}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">
                      ({snippet.runtime})
                    </span>
                  </div>

                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => handleCopy(snippet.id, snippet.command)}
                    className="h-7 gap-1.5 rounded-md text-[11.5px]"
                  >
                    {isCopied ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-600" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        <span>Copy</span>
                      </>
                    )}
                  </Button>
                </div>

                <pre className="overflow-x-auto rounded-md bg-slate-950 p-3 font-mono text-[11.5px] leading-relaxed text-slate-200">
                  <code>{snippet.command}</code>
                </pre>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
