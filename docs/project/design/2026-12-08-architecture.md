# DFIR Agent — Complete Architecture (as of 2026-12-08, main `4009d38`)

> Local-only design document (docs/design/*.md is never committed).
> **Status legend:** ✅ on `main` · 🔧 building (branch) · 📋 planned (not started)

---

## 1. Purpose and principles

An autonomous DFIR agent. It takes evidence from **collection to a cited report**, with agents managing each phase and minimal human interaction.

**Principles (non-negotiable):**
1. **Evidence is read-only.**
   - Every evidence item is hashed (MD5 + SHA-256) at intake and re-verified at end of run.
   - Every file the system writes is declared with MD5 + SHA-256.
2. **Every claim is cited.**
   - Findings cite event ids.
   - A claim-level verifier rejects any IP, hash, path, user, domain or timestamp not present in the cited events.
3. **A failure becomes a limitation, never an abort.**
   - Every failed or partial step is listed in the report with its reason.
   - No step fails silently (runner guard).
4. **Reproducible.** Deterministic event ids, pinned tools (hash or Authenticode signer), recorded tool versions and rules fingerprints.
5. **Chain of custody.** An append-only, hash-chained, fsynced custody log. An end-of-run anchor in `activity.jsonl` and the report. `dfir verify-custody` checks it.
6. **Nothing sensitive leaves the machine.**
   - Evidence, cases, plans, design docs and tool binaries are never committed.
   - The Researcher uses policy A: case hosts, users, domains and private IPs are never sent to outside lookups.
   - Tests never contain real evidence values or credential-shaped literals.
7. **One-command install.** A downloaded agent installs every analysis tool itself, verified. Users can add tools through a registry.

---

## 2. System overview

![System overview](../../images/diagrams/01-system-overview.png)

```
                        ┌──────────────────────────── Analyst ────────────────────────────┐
                        │  CLI `dfir` (run/answer/doctor/verify-custody/console)  │  Browser UI   │
                        └───────────────┬─────────────────────────────────────────┬───────┘
                                        │                                         │ cookie auth, 127.0.0.1
   📋 Plan F: run control / supervisor ─┤                              ✅ Console server (stdlib HTTP, SSE)
      (kill switch, auto-restart,       │                                 read-only case reader + run manager
       up-front key/tool check,         ▼                                         │
       interim reports)          ┌──────────────┐                                 │
                                 │  dfir run    │◄──── CaseLock (_system/state/run.lock) ─────┘
                                 └──────┬───────┘
   ┌────────────────────────────────────┼─────────────────────────────────────────────────────────┐
   │ PHASE 1 PRESERVATION   intake → identify → manifest → hash (MD5+SHA-256) → custody            │
   │ PHASE 2 EXAMINATION    playbooks → runner (parallel steps, worker processes) → rows.jsonl     │
   │                        → loader thread (deterministic ids) → DuckDB case DB → exports         │
   │ PHASE 3 ANALYSIS       single lead agent  ── or ──  agent team (agent_mode: team)             │
   │ PHASE 4 VERIFICATION   deterministic verifier + claim verifier + end-of-run evidence re-hash  │
   │ PHASE 5 REPORTING      report.md (verified findings, unverified, rejected, limitations,       │
   │                        integrity/custody anchor), CASE_README, timeline/detection CSVs        │
   └──────────────────────────────────────────────────────────────────────────────────────────────┘
          │ writes everything into the CASE FOLDER (<cases-root>\<case>)  +  activity.jsonl + custody.log
```

---

## 3. Case folder (layout 2) ✅

```
<case>/
  case.json            run ids, investigator, evidence_inputs, persisted hints
  CASE_README.md       generated guide to the folder (statuses, raw vs escaped CSVs, scratch)
  00_brief/            analyst brief (copied)
  01_evidence/         register (evidence list, statuses, hashes) — evidence itself is never copied/modified
  02_extracted/        files copied OUT of images (triage targets, EVTX, Linux logs/configs) + _index.csv
  03_parsed/           per-evidence, per-artifact CSVs (RAW values, machine-oriented)
                       🔧 03_parsed/ez/<tool>/ raw EZ tool CSVs (Timeline Explorer-ready)
  04_detections/       detections per evidence/step (formula-escaped CSV)
  05_timeline/         super-timeline (excludes events already represented by a detection)
  06_analysis/         agent outputs; team records per run (06_analysis/agents/team/<run_id>/), QA notes
  07_reports/final/    report.md
  logs/activity.jsonl  every action (step start/finish, agent turns/tool calls, custody_anchor, …)
  logs/custody.log     hash-chained custody records
  _system/
    case.duckdb        case DB (events, detections, entities, artifacts, hypotheses, leads, findings)
    state/             steps.json (step state, pending_load, watch, expanded_from), manifest.json,
                       questions.json (+questions.lock), run.lock, secrets/ (archive passwords; never inventoried)
    work/<EID>/<step>/ tool work folders (rows.jsonl, tool logs, raw outputs)
    tmp/               scratch only (DuckDB spill, spools) — excluded from inventory
```

**Evidence statuses:**
- pending: identified, about to be parsed.
- unsupported, encrypted, missing: shown as warnings.
- attached, merged, listed, unpacked: neutral (not limitations).

---

## 4. Phase 1 — Preservation and intake ✅

| Component | File(s) | Responsibility |
|---|---|---|
| Identify | `intake/identify.py` | Magic/extension → kind: disk (EWF/raw/VMDK/VHD), memory, pcap, archive, log, imaging_log, ftk_listing, text_document, raw_segment, … |
| Probe | `intake/probe.py` | Dissect OS probe (windows / linux / unix / …). Capped at 2 attempts. |
| Manifest | `intake/manifest.py` | Stable evidence ids and labels (D1, L2, N1…). Moved evidence keeps its id only if sha256 matches, else `missing`. Routes OS and kind to a playbook. Saved atomically. |
| Archives | `intake/archives.py` | Safe zip/7z/tar unpacking (path safety, passwords via `dfir answer`). Only unknown/text children are `listed`; others roll up as limitations. |
| Log sources | `intake/log_sources.py`, `logs/*` | Loose logs: encoding sniff (UTF-16, gzip), 20 YAML profiles, score 0.7×structure + 0.2×ts + 0.1×hint (thresholds 0.80/0.50), stable `source_key`. |
| Acquisition | `intake/acquisition.py` | FTK imaging logs attached to images. FTK listing becomes a log source. `media_hash` compares content hashes with the log. `listing_check` compares the listing with extracted files. |
| Hashing | `intake/hashing.py`, `parsers/hash_step.py` | MD5 + SHA-256 (+ SHA-1 when media_hash runs) in one pass. A raw image is hashed once. |
| Questions | `questions.py`, `dfir answer` | The agent asks the analyst (timezone, archive password, log profile). Answers are picked up live, crash-safe. |
| Custody | `custody.py` | Append-only hash chain, fsync. Records: hash, parse, evidence_moved, evidence_reverified, step_input_bound, custody_event. End-of-run anchor. |

---

## 5. Phase 2 — Examination pipeline ✅ (+🔧 EZ tools)

![Examination pipeline](../../images/diagrams/02-examination-pipeline.png)

### 5.1 Runner (`pipeline/runner.py`)
- **Playbooks:** `src/dfir/playbooks/*.yaml`. Steps declare `needs` (data dependency), `after` (ordering only), `when:` (condition), `timeout_s`, and `expand:` (one step per plugin group).
- **Execution:** each step runs in a spawned worker process, with workers=8 in parallel.
- **Process control:**
  - Timeout → process-tree kill (psutil). Complete rows already written are loaded and the step is `partial`.
  - Ctrl-C → the loader is abandoned with rollback.
- **Resume:** done and partial steps are reused, failed steps retried. The resume key includes params (plugin lists) and the tool version. `pending_load` steps are loaded from their rows.jsonl after a crash, with sha256 verification. Dependants of a re-run step re-run.
- **Integrity:** every declared output is re-checked after the step and at end of run (exists + size). The antivirus helper `avblock.py` maps WinError 225/226 to "antivirus quarantine likely" and marks the step for re-run.
- **Migrations:** the old `dissect_windows` step was split into groups. Renamed or removed groups have their rows deleted.

### 5.2 Loader and store (`store/loader.py`, `store/schema.py`)
- A single `INSERT … SELECT` from `read_json` with an ordinality column (one pass, no temp copies). DuckDB `memory_limit` (8GB) with spill to `_system/tmp`.
- **Deterministic ids:** a loader thread with a reorder buffer applies loads in (evidence_id, step_id) order. Only row-emitting steps take part.
- **Host normalisation (`hostnorm.py`):** `HOST.domain` → `HOST`, with the original kept in `extra.host_raw`.
- **Tables:** events, detections, entities, artifacts, hypotheses, leads, findings.

### 5.3 Parsers / playbooks

| Playbook | Steps (parallel unless noted) | Status |
|---|---|---|
| `windows_disk` | hash · dissect_evtx_extract → hayabusa · extract_triage · dissect_<group>: evtx, execution, persistence, accounts, filesystem, browser, mft, usnjrnl, registry_activity, defender, sru · media_hash (after) · listing_check (after) | ✅ |
| `linux_disk` | hash · extract_triage (logs, /etc, cron, systemd, histories, ssh) · dissect_<group>: auth, syslog, journal, audit, logins, shell_history, accounts, persistence, ssh, packages | ✅ (not yet run on a real Linux image) |
| `memory` | hash · memory_info (windows.info, COMPUTERNAME) · volatility_<group>: processes, psscan, cmdline, network, dlls, malfind (detections, T1055), services (deduplicated), registry | ✅ (real dumps OK) |
| `pcap` | hash · pcap_parse (dpkt streaming): flows, DNS, HTTP (secrets masked), TLS SNI; detections: rare TLD, beacon, cleartext credentials (length only) | ✅ |
| `log_source` / `evtx_logs` | log_parse (profiles) / evtx_parse + Hayabusa (include allowlist) | ✅ |
| **EZ tools** | one step per tool on 02_extracted: EvtxECmd (maps), MFTECmd, PECmd, AmcacheParser, AppCompatCacheParser, RECmd (Kroll batch), LECmd, JLECmd, SBECmd, RBCmd, SrumECmd, SQLECmd (maps), WxTCmd, RecentFileCacheParser; `artifact_engine` (ez/dissect/both, default ez, Dissect fallback) | 🔧 branch `claude/ez-tools-75894f` |
| **yara_scan** | YARA Forge rules over 02_extracted; matches become detections | 🔧 same branch |

### 5.4 Tool registry and installer (🔧 EZ branch)
- **Registry:**
  - Built-in entries: `src/dfir/toolreg/builtin/*.yaml` (eztools, malware = capa/FLOSS, yara = YARA Forge core/extended + signature-base).
  - User entries: `config/tools/*.yaml`.
  - Each entry has: name, version, download URL + sha256 or Authenticode signer, install path, run template, input globs, output mapping, whether agents may call it.
- **`install.ps1`:**
  - One command installs pip deps, Hayabusa (pinned), EZ tools (signature-verified ZimTech LLC), YARA, rules, capa and FLOSS.
  - Writes `tools/…/manifest` with versions + MD5/SHA-256.
  - Offline mode: `-Offline <folder>`.
  - `dfir tools bundle` builds an offline zip.
- **`dfir doctor`:** OK / missing / bad-signature per tool, .NET 9 check, Defender exclusion check (read-only), optional tools shown as `[WARN]`.

---

## 6. Phase 3 — Analysis

### 6.1 Single lead agent ✅ (default `agent_mode: single`)
- **Code:** `agents/loop.py`, `agents/tools.py`, `prompts/lead.md`.
- **Tools:** SQL over the case DB (row cap, DB memory/thread limits), search, timeline (normalised host filter), record_finding (runs the claim check, so unsupported claims go back as a draft), and questions to the analyst.
- **Prompt safety:** evidence data is wrapped as `<evidence_data untrusted>`.
- **LLM layer (`llm/`):**
  - Anthropic backend with prompt caching and context editing (`clear_tool_uses`, trigger 600k, keep 10, clear_at_least 100k).
  - An OpenAI-compatible fallback (`DFIR_ALT_MODEL`), a mid-run fallback switch, and a router.
  - A **fake/scripted backend** for tests.

### 6.2 Agent team ✅ G1 core (`agent_mode: team`)

![Agent team](../../images/diagrams/03-agent-team.png)
- **Roles (10):** Lead, Evidence Officer, Examiner, data-family Specialists (+ `specialist-other`), Researcher, Malware Analyst, Correlation Analyst, Reviewer, Quality Auditor, Report Writer.
- **Flow:**
  1. Planning meeting.
  2. Task board (`team/board.py`).
  3. Specialists investigate.
  4. Proposals are stored `unreviewed`.
  5. Debate: the Reviewer challenges blind to the proposer's reasoning, with witnesses (`deliberation.py`).
  6. **3 independent tool-less votes** (`votes.py`): 3/3 high, 2/3 medium, else contested.
  7. Quality gates (checklist → Quality Auditor → one rework loop, `gates.py`).
  8. Case conference.
  9. Report.
- **Skills:** `team/skills.py` loader plus starter skills (🔧 EZ branch adds artifact-interpretation and capa/FLOSS skills).
- **Researcher policy A** (`research.py`): fail-closed filter that blocks case hosts (including `host_raw` FQDNs), users, domains and private IPs, and logs every lookup.
- **Budgets:** per-run USD/token caps (`budget.py`). Run records are append-only and hashed.
- **Planned:**
  - 🔧 `tool_run` agent tool (allowlisted registry tools on case files; capa, FLOSS, bstrings, RECmd).
  - 📋 G2:
    - team records in DuckDB;
    - running under Plan F run control (pause/resume, crash restart);
    - report sections: method, contested, research, QA;
    - console team panel;
    - routing for the `memory` and `network` families.
  - 📋 G3: about 15 more skills.
  - 📋 G4: Examiner tool runs, a real Researcher lookup backend (VirusTotal/MISP/OTX keys asked up front), Malware Analyst tools, real-model evaluation.

---

## 7. Phase 4 — Verification ✅

![Integrity and verification](../../images/diagrams/04-integrity.png)
- **Deterministic verifier** (`verify/deterministic.py`): cited event ids exist and belong to the case.
- **Claim verifier** (`verify/claims.py`): extracts IPs (incl. ip:port, IPv6), hashes, Windows/UNC paths (backtick-safe), registry keys, users, domains (URL host/host=/DNS fields regardless of TLD) and timestamps. Every one must appear in the cited events' haystack, which includes decoded `extra`.
- **Outcome:** a finding is verified, unverified (narrative) or rejected (appendix with reason).
- **Evidence re-verification** at end of run (`reverify.py`), with `step_input_bound` custody records (bound only for matched items, `bound_from`).

## 8. Phase 5 — Reporting ✅
- `report/markdown.py` writes report.md with these sections:
  - executive summary (verified only);
  - findings with citations;
  - unverified narrative;
  - rejected-by-verifier appendix;
  - evidence register (with statuses);
  - limitations (per-kind roll-ups, antivirus, missing, OS unsupported);
  - Integrity (custody anchor).
- **Exports:** 03_parsed (raw), 04_detections and 05_timeline (formula-escaped), CASE_README.

---

## 9. Console ✅ (Plan C UI + Plan B server)
- **UI:** React 18 + TS + Vite in `console/`; the built bundle is served from `src/dfir/console/static/`. Screens:
  - overview, plus one screen per phase (Preservation … Reporting) with phase-log panels;
  - activity log, live feed (hold policy), timeline;
  - findings, custody, questions;
  - evidence statuses (neutral vs warning).
- **Server:** `dfir console`, stdlib HTTP on 127.0.0.1.
  - **Auth:** a startup token is swapped for an HttpOnly per-port cookie. Host/Origin are checked and security headers are sent.
  - **Endpoints:** activity paging plus SSE with resume (Last-Event-ID). Cases, steps, agents (one per name+run) and trails. Findings (F-prefixed ids), timeline (page_size ≤ 500), custody, questions. Case-relative file downloads (no absolute paths, `..` or NUL; junctions refused).
  - **Runs:** create/resume (`--` before evidence) and stop (console-started runs only). A busy case returns 409.
- **Contract:** `docs/plans/2026-12-05-plan-b-console-contract.md` (15 items).
- **Known gaps:**
  - `worker_slot` is always null.
  - There is no live DB proxy: during a run, timeline and finding detail return 503.
  - Stop only works for console-started runs.
  - 🔧 New-case/Stop/Resume buttons and the EZ tool cards / artifact coverage / "open in Timeline Explorer" are being built on the EZ branch.

---

## 10. Security model
- **Local-only:** the console binds 127.0.0.1 behind a cookie, and every file path is case-relative.
- **Prompt injection:** evidence is untrusted data. The agent's SQL is guarded (row cap, limits), and agent tools are allowlisted and confined to the case.
- **Tool supply chain:**
  - Hayabusa zip pinned by sha256.
  - EZ tools checked by Authenticode signer.
  - YARA Forge / capa / FLOSS pinned by release and sha256.
  - Every tool is recorded with version + hashes.
- **Secrets:**
  - Archive passwords go in `_system/state/secrets/`, never inventoried.
  - HTTP query secrets in pcaps are masked.
  - Cleartext credential detections store only the password length.
- **Repo hygiene:** `.gitignore` covers tools/, eztools/, cases, evidence extensions, docs/plans, docs/design/*.md and config/lessons. The pre-push checklist (sensitive paths, evidence strings, credential-shaped literals) runs before every push.
- **Antivirus:** Defender quarantines evidence-derived files (e.g. Hayabusa CSVs that quote malicious PowerShell). The pipeline detects it, reports it and re-runs the step. The user must add exclusions (README + doctor).

## 11. Reliability model
- CaseLock (one run per case; stale lock takeover, PID-reuse safe).
- Atomic state writes (tmp + fsync + replace, with retry on Windows sharing violations).
- Crash resume (reuse/pending_load/rerun of dependants).
- The process-tree kill leaves no orphans.
- Partial loads on timeout.
- 📋 Plan F supervisor: auto-restart crashed runs, kill switch (stop / kill / halt all), interim reports, an up-front key/tool check before a run starts.

---

## 11a. Extension points
1. **New artifact plugin:** add it to `dissect_plugin_groups` / `linux_plugin_groups` / `memory_plugin_groups` in settings (one parallel step per group).
2. **New tool (🔧):** add a registry YAML in `config/tools/`. Installer, doctor, pipeline step and agent `tool_run` pick it up.
3. **New log format:** add a YAML profile in `config/log_profiles/`.
4. **New skill:** add a SKILL.md folder (team `skills_dir`).
5. **New model provider:** `llm/` backend, wired through the router and `models.yaml`.

---

## 12. Roadmap (remaining, agreed order)

| # | Milestone | Scope | Depends on |
|---|---|---|---|
| 1 | 🔧 EZ tools + tool platform | Registry, one-command installer/offline bundle, EZ parsers, YARA/capa/FLOSS, `tool_run`, skills, console tool cards / coverage / launch / run buttons | — |
| 2 | Benchmark 3 | Re-run public benchmark case with EZ tools after the Defender exclusions; compare against benchmark 2 (16 min, ~2.6 M events) | 1 |
| 3 | 📋 Plan F run control | Supervisor and auto-restart; kill switch (stop/kill/halt-all); up-front API key and tool check; interim reports; worker_slot; console live DB proxy; stop for CLI-started runs | 1 |
| 4 | 📋 G2 team integration | Team under run control, DuckDB records, report sections, console team panel, memory/network family routing | 3 |
| 5 | 📋 G3 skills | About 15 more skills (incl. memory, network, Linux) | 4 |
| 6 | 📋 G4 team tools | Examiner tool runs, Researcher lookups (VirusTotal etc., keys up front), Malware Analyst (capa/FLOSS/YARA), real-model evaluation | 4, API key |
| 7 | 📋 New PCAP rules | Connection burst / brute force, executable over HTTP from a bare IP, long-lived external sessions | — |
| 8 | 📋 Alert-driven collection | Alert → collection agent → supervisor discussion → collect (Velociraptor; installer already in tools/) → triage → analyse. **Needs the user's A/B/C approval rule.** | 3, 4 |
| 9 | 📋 Final audit | Whole-system code/system audit (inputs: H2 deferred list, G1/B/QW/memory-pcap gaps, audit-1) | all |
