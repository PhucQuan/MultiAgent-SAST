# EAI RAIDS 2027 Short Paper Draft (Handoff Guide)

- **Venue:** EAI RAIDS 2027 (*Responsible Artificial Intelligence and Data Science*) — https://raids.eai-conferences.org/2027/call-for-papers/
- **Deadline:** January 1, 2027
- **Format:** Springer LNICST (`llncs.cls`), English, Double-Blind PDF, Short Paper (6–11 pages).

## Files in This Folder

- `main.tex`: Complete double-blind Springer LNICST draft with verified experimental tables (`RQ1` OWASP Python+Java vs Semgrep/ReAct/Codex CLI + held-out `seed=99`, `RQ2` 10 Real CVEs vulnerable vs fixed, `RQ3` 48-case controlled Patch-Delta ablation).
- `references.bib`: BibTeX references (please double-check exact author lists for `vulagent2026`, `ni2025jitvul`, and `vlocbench2026` from the original PDFs before camera-ready/submission).

## How to Compile on Overleaf

1. Download Springer's official LNICST/LNCS LaTeX template (`llncs.cls`, `splncs04.bst`) from Springer's conference guidelines page.
2. Create a new Overleaf project with `llncs.cls`, `splncs04.bst`, `main.tex`, and `references.bib`.
3. Compile with `pdfLaTeX` + `BibTeX`. Target length: 8–10 pages (within the 6–11 page short paper limit).

## Verified Evidence Artifacts in Repo

- `artifacts/aegis_v3/owasp_vs_harness/summary.json` (OWASP 20 balanced cases, `seed=42`, Semgrep vs Aegis vs Generic ReAct)
- `artifacts/aegis_v3/owasp_vs_codex/summary.json` (OWASP 20 balanced cases, `seed=42`, Codex CLI `gpt-6.2-sol`)
- `artifacts/aegis_v3/owasp_heldout_seed99/summary.json` (OWASP 20 unseen held-out cases, `seed=99`, after general Java interprocedural fix)
- `artifacts/aegis_v3/real_cve_vs_harness/summary.json` (10 real open-source CVEs, 6 Python + 4 Java, vulnerable vs fixed; see `docs/thesis/149-...` for the list)
- `artifacts/aegis_v3/variant_bench/summary.json` (48-case controlled multi-language Patch-Delta ablation)

## Final Pre-Submission Checklist (For Teammate)

1. Verify exact BibTeX author names & page numbers for every citation in `references.bib`.
2. Add 1 clean vector architecture diagram (export from Mermaid in `docs/thesis/147-variant-analysis-va-dong-gop-khoa-hoc.md` to PDF/PNG and include via `\includegraphics`).
3. Ensure double-blind anonymization: remove any mention of `Aegis` / `PhucQuan` / `HCMUTE` / GitHub URLs in PDF text and PDF metadata.
4. Optionally expand Table~\ref{tab:realcve} from 4 to 8--12 real CVEs if time permits before Jan 1, 2027.
