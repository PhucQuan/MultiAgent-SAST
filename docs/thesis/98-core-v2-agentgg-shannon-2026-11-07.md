# Core v2 — AgentGG + Shannon + Aegis control plane (2026-11-07)

## 1. Quyêt dinh

Core aegis_sast (AST taint + rules) giu vai **control plane**, khong con la
detection core duy nhat:

| Vai tro | Cong cu | Ghi chu |
|---|---|---|
| **Detection core chính** | **AgentGG** (Apache-2.0, v0.1.29, source tại `integrations/agentgg/`) | 266 agents (v0.1.41 catalog): recon → call graph/imports → specialist agents → validation. Agentic, khong pattern-match |
| Detection bổ sung (deterministic) | aegis_sast plugins + semgrep OSS | giu cho cost thap + baseline so sanh |
| Dynamic lane (web app/API) | Shannon (Keygraph, `integrations/shannon/`) | pentester dong, can target chay — **khong** vao lane benchmark tinh |
| Agent/skill scanning | SkillSpector (NVIDIA, `integrations/skillspector/`) | prompt injection, langgraph |
| Normalization + triage + scoring + gate | aegis_sast (`models.py`, `triage/`, `scripts/score_owasp_benchmark.py`, `backend/orchestrator/`) | schema finding, AI triage (0.6445), scorer case-level OWASP |
| Prompt patterns tham khao | utkusen/sast-skills (1.4k stars) | 13 detection skills 2 pha recon→verify; `sast-analysis` → `architecture.md` cho discovery layer |

Ly do: T1 detection cu yeu o 3 ho (LDAP recall 0.25, XPATH 38 FN, XSS P 0.18)
va chi bat duoc 130/677 case — AgentGG duoc mong doi mo recall nhom nay bang
reasoning thay vi rule. Mo so hien co (0.2574 → 0.6445) van duoc giu lam
baseline T1 de so sanh.

## 2. Da lam (2026-11-07)

- `integrations/agentgg/` build source: `pnpm install` + `pnpm build`
  (tsx runner, khong can rebuild khi sua nguon: `pnpm agentgg <cmd>`).
- **Cắm vLLM endpoint khong sua code**: provider `openrouter` cua agentgg
  dung `createOpenAI({ apiKey, baseURL })` voi
  `baseURL = $OPENROUTER_BASE_URL ?? config.openrouter.baseUrl`. Config tai
  `integrations/agentgg/agentgg-home/config.json` (AGENTGG_HOME):

  ```json
  {
    "provider": "openrouter",
    "openrouter": {
      "apiKey": "…(vLLM key, xem .env.local)",
      "model": "Qwen/Qwen3.8-27B-FP8",
      "baseUrl": "http://117.1.29.208:8236/llm3/v1"
    },
    "schemaVersion": 1
  }
  ```

  Luu y: fetch wrapper cua openrouter them truong `provider` (routing) vao
  body — vLLM bo qua truong lan; neu endpoint khi nao reject thi sua
  `packages/cli/src/providers/openrouter.ts` (boi ruot `buildProviderRouting`).
- **Pilot 15 files OWASP PATH_TRAVERSAL** (10 TRUE + 5 FALSE) — **ĐÃ XONG
  2026-11-07, 46 phút** (`pilot_out/summary.md`):
  - 24 findings, phase validation tự lọc 22/24 (2 FP + 20 out-of-scope),
    2 qua scoring CVSS: HIGH 7.5 (00177), MEDIUM 5.8 (00001).
  - Agent `path-traversal` bắt đúng 3 biến thể PT và **diễn giải khác nhau**:
    "via URL-decoded cookie" (00001), "via always-true guard" (00002),
    "via cookie through helper" (00003) — reasoning thật, không pattern-match.
  - `fs-write-symlink-boundary` bắt thêm 00085/00175/00177/00178/00277
    (TRUE) nhưng cũng flag 00006/00007 (FALSE — model không nhận ra sanitizer).
  - 00273/00353 (TRUE, file-read) chỉ bị flag bởi `missing-auth` — chưa có
    finding PT-specific.
  - Case-level (chất lượng pilot): 10/10 TRUE có finding; PT-specific
    8/10 TRUE; FP case-level 5/5 (nhưng PT-family FP thật chỉ 00006/00007).
  - **Nợ chính: tốc độ** — 46 ph/15 files trên Qwen3.8-27B → chạy 1230 files
    cần song song hóa / batch cap, dự kiến 1-2 ngày cho full benchmark.
- **Don docs**: 71 file md cu chuyen vao `docs/thesis/archive/`, giu 12 file
  cot loi (00/04/14/16/41/42/88/89/92/96/97/README). Khong xoa.

## 3. Ke hoach tiep (sau pilot xong)

1. **Danh gia pilot**: so findings PT do agentgg bat duoc tren 15 files
   (chu doi 10 TRUE), thoi gian/tokens per file, chat luong reasoning trong
   markdown findings.
2. **Adapter** `scripts/agentgg_to_aegis_report.py`: doc `pilot_out/`
   (summary.md + `*.md` per finding + `state/`) → report aegis schema
   (file/line/rule/family/evidence) → di qua `score_owasp_benchmark.py`.
   Ca case `BenchmarkTestXXXXX[_label].py` → case ID cuas scoring.
3. **Chay 4 ho** (CI/PT/IDS/SQL, ~258 files) → F1 so sanh voi T1-only
   (0.2697) va T1+AI triage (0.6445). Neu agentgg mo recall PT/IDS →
   chay toan bo 1230.
4. **Shannon**: chi chay khi co web app target (demo lane), khong vao scoring
   OWASP tinh.
5. **sast-skills**: borrow `sast-analysis` prompt cho discovery layer
   (architecture.md); dung 13 skill prompt lam baseline "pure LLM SAST"
   (thi nghiem E1) de chu ngia tri thuc cua deterministic core.

## 4. Rui ro

- Qwen3.8-27B-FP8 la model local 27B — chat luong agentic tool-loop co the
  thap hon Claude/GPT ma agentgg duoc thiet ke cho; neu pilot yeu → sua
  prompt agents (source co san, duoc sua) hoac doi model.
- Qwen3 thinking mode: neu agentgg goi voi reasoning mac dinh, latency
  co the le (truoc day 124-155s/call khi thinking on); theo doi `--thinking off`
  hoac patch `chat_template_kwargs` vao body neu can.
- 266 agents × 1230 files = chi phi/thoi gian lon — dung batch cap
  (`--max-batches`) + resume (state/ co san) + chia theo ho.
- agentgg beta: schema output co the doi giua cac ban — adapter can kiem tra
  version catalog.

## 5. Ca cap nhat — chieu 2026-11-07

### 5.1. Nguyen nhan scan lau = thinking mode ON (da fix)

Probe endpoint cho thay **mac dinh vLLM chay Qwen3 o che do thinking ON**:
goi `max_tokens=300` → toan bo 300 tokens nam trong `reasoning_content`,
`content` rong. Pilot 15 files (46 phut) chay voi thinking ON — dung hanh vi
124-155s/call da thay o triage.

Fix (sua source agentgg, build lai): `packages/cli/src/providers/openrouter.ts`
— fetch wrapper inject `chat_template_kwargs: {"enable_thinking": false}` vao
moi body chat/completions khi `AGENTGG_DISABLE_THINKING=1`.

**Pilot5 kiem chung** (5 files PT: 4 TRUE + 1 FALSE, thinking OFF):
- **229.1s cho 5 files = 45.8s/file** (vs 184s/file khi thinking ON → ~4x nhanh).
- 12 findings; `path-traversal` agent bat dung 00001/00002/00003 (TRUE),
  `fs-write-symlink-boundary` bat 00177 (TRUE) + flag 00006 (FALSE — model FP).
- Noise: `missing-auth` x5, `missing-security-headers` x1 — adapter loai vi
  khong thuoc 4 family (benchmark khong co family "auth").

### 5.2. Kho model tren 117.1.29.208:8236

| Model | Endpoint | Trang thai |
|---|---|---|
| `Qwen/Qwen3.8-27B-FP8` | `/llm3/v1` | OK dang dung cho agentgg + triage |
| `Qwen/Qwen3.6-35B-A3B-FP8` (MoE 3B-active) | `/v1` | OK kha dung, ping 0.9s |
| `MiniMax/MiniMax-M3` | — | **403 Forbidden** (khong tren server nay) |
| `zai-org/GLM-5.3-Flash` | — | **403 Forbidden** (khong tren server nay) |

→ Khong co su lua chon 3 model nhu nghi; chi 2 Qwen. Giu **27B** cho
detection ( manh hon, chay dem nen latency it quan trong); 35B-A3B de danh
khi can nhanh (triage, Shannon neu 27B qua cham).

### 5.3. Adapter AgentGG → Aegis report (da validate)

`scripts/agentgg_to_aegis_report.py`: parse `findings/*.md` (Agent/File/
Lines/Severity/CVSS/Validation + sections Summary/Details/PoC/Impact),
map agent slug → Aegis family (bang `AGENT_TO_FAMILY`, ~35 agents),
extract case ID tu `BenchmarkTestXXXXX.py`, giu validation verdict lam
`triage_status` (confirmed/false-positive/uncertain/...) de scorer dung duoc
3 mode all/visible/high-confidence ngay tren pipeline agentic.

Validate tren pilot5: 5 findings PATH_TRAVERSAL (4 TRUE + 1 FALSE 00006),
loai 6 noise; chay `score_owasp_benchmark.py` end-to-end OK
(All: TP=4 FP=1 P=0.80 tren 5 case pilot).

### 5.4. Chay 4-family benchmark (258 files) — DANG CHAY

Target: `reports/benchmark/agentgg/four_family_target/chunk{0,1,2}/`
(258 files = cmdi 20 + pathtraver 168 + deserialization 54 + sqli 16,
chia 3x86, manifest tai `four_family_target/manifest.json`).

- **Lan 1 (that bai)**: 3 scan song song × concurrency 5 → **cham rate limit
  gateway 60 requests/phut** (api key vLLM) → 49 batches fail sau 3 retries,
  0 findings. Bai hoc: server nay cap theo **request**, khong theo token.
- **Lan 2 (dang chay)**: `run_four_family_seq.bat` — 3 chunks **tuan tu**,
  `--concurrency 3` (duoi 60 RPM), `AGENTGG_DISABLE_THINKING=1`, resume-safe
  (state trong moi `-o`, source-id = absolute path). PID 8540,
  log `four_family_seq.log`. Du kien ~3h (~45s/file × 258).
- Theo doi: `python scripts/_watch_agentgg_four_family.py`.

### 5.5. Shannon lane — con cho WSL Ubuntu

- **Docker Desktop: DANG CHAY** (`docker ps` OK) — blocker Docker het.
- Shannon CLI **tu choi chay native Windows** ("Run Shannon inside WSL2").
  WSL2 co san nhung chi distro `docker-desktop` (noi bo Docker), may
  **khong co quyen admin** → can user chay `wsl --install -d Ubuntu`
  (admin) roi lam theo `scripts/_run_shannon.sh` (runbook WSL: cai node,
  env `SHANNON_AI_*` tro vLLM, `npx @keygraph/shannon start -u
  http://host.docker.internal:8765 -r <target>`).
- Target san sang: `reports/benchmark/shannon/target/` — Flask app (port
  8765, bind 0.0.0.0) boc 5 file PT benchmark + `helpers/` goc; endpoint
  tra HTML benchmark page, da verify `/health`.
- Luu y: Shannon (openai provider) khong inject `chat_template_kwargs` →
  Qwen thinking ON co the lam `content` rong; `--validate-model` se lo ngay.
  Neu fail: nhoe admin vLLM tat thinking mac dinh hoac chi dinh model khac.
- **Bonus phat hien**: agentgg co `--live-validate` (sandbox Docker +
  Playwright reproduce finding tren target dang chay) — co the dung voi
  Flask target nay lam "dynamic verification" bo sung; de danh sau khi
  4-family static xong.

### 5.6. Viec cho (khong chay xen vi canh tranh 60 RPM)

1. **Re-triage 4-family + 10-family** voi context extractor da fix
   (short Python file → ca file; long file → boundary def/class):
   - `python scripts/run_ai_triage_benchmark.py --report reports/benchmark/owasp/owasp_run_20261106_170048/aegis_sast_report.json --output reports/benchmark/owasp/triaged_4fam_v2/aegis_sast_report_triaged.json --workers 2`
   - `python scripts/run_ai_triage_benchmark.py --report reports/benchmark/owasp/owasp_run_20261106_170048/aegis_sast_report.json --output reports/benchmark/owasp/triaged_all10_v2/aegis_sast_report_triaged.json --all-families --workers 2`
   - Check: BenchmarkTest00667 khong con bi suppress; recall visible
     4-family ve bang recall raw; high-confidence F1 ~0.6445.
2. **Score 4-family AgentGG** sau khi 3 chunks xong: adapter ×3 + merge →
   `score_owasp_benchmark.py` → so voi T1-only 0.2697 / T1+triage 0.6445.
