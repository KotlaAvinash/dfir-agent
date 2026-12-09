# Part A — Build Guide: set up, run and rebuild the DFIR Agent from scratch

This part is written for an engineer who has never seen the project. Follow it top to bottom and you will have:
1. a working install;
2. a first case processed end to end;
3. the specifications you need to re-implement, extend or continue any part of the system.

Parts B–D cover the architecture, the current status and the working rules.

---

## A1. What you are building

![System overview](../../images/diagrams/01-system-overview.png)

An **autonomous digital-forensics (DFIR) agent**. You point it at evidence: disk images, memory dumps, packet captures, log files or triage zips. It then:
1. **Preserves** the evidence: identifies each item, hashes it (MD5 + SHA-256), opens a chain of custody, and never modifies the evidence.
2. **Examines** it: runs forensic parsers in parallel and loads every record into one database.
3. **Analyses** it: an AI agent, or a team of agents, queries the data and records findings that cite events.
4. **Verifies** it: rejects any finding whose facts are not in the cited events, and re-hashes the evidence.
5. **Reports**: writes `report.md` with findings, limitations and an integrity section.

It also ships a local web **console** that shows all of this live.

**Language and stack:**
- Python 3.12, with the CLI built on `typer`.
- **Dissect** (disk images), **Volatility 3** (memory), **dpkt** (pcap) and **Hayabusa** (Sigma rules on event logs).
- **DuckDB** (case database).
- Anthropic Claude through the `anthropic` SDK, with an optional OpenAI-compatible fallback.
- The console is React 18 + TypeScript + Vite, served by a standard-library Python HTTP server.
- Windows 10/11 is the primary platform.

---

## A2. Prerequisites

| Need | Version | Notes |
|---|---|---|
| Windows 10/11 x64 | — | Linux works for most of the Python code; the installer and EZ tools are Windows-only |
| Python | 3.12 (≥3.12, <3.14) | `install.ps1` installs it with winget if missing |
| .NET runtime | 9 | Needed by Eric Zimmerman tools (EZ tools milestone) |
| Node.js | 20+ | Only to build or test the console UI |
| Git | any | |
| Disk | 50 GB+ free | Case folders hold the parsed data; a 16 GB image produced ~2.6 M events |
| Anthropic API key | — | `ANTHROPIC_API_KEY`. Without it, everything except the AI analysis still runs |

**Before the first real case, run once in an elevated PowerShell:**
```powershell
Add-MpPreference -ExclusionPath '<cases-root>', '<repo>\tools'
```
Adjust both paths to your own case folder and repository. Windows Defender otherwise quarantines files the agent writes from malicious evidence, such as decoded attacker PowerShell in parsed logs and Hayabusa results. The agent detects this and reports it, but those results are lost.

---

## A3. Get the code and install

```powershell
git clone https://github.com/KotlaAvinash/dfir-agent.git "<repo>"   # private repo: ask for access
cd "<repo>"
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

**What `install.ps1` does today:**
1. Makes sure Python 3.12 exists (winget if not).
2. Creates `.venv`.
3. Installs exact versions from `requirements.lock`, then the package itself (`pip install -e . --no-deps`).
4. Runs `python -m dfir.doctor --fix`, which downloads the **pinned Hayabusa release** (zip verified by SHA-256) and its rules into `tools\hayabusa\`.

**After the EZ tools milestone merges**, the same command will also install the following. Each tool is verified (Authenticode signer or pinned SHA-256) and recorded in a tools manifest with its version, MD5 and SHA-256:
- every Eric Zimmerman CLI tool;
- YARA and the YARA Forge rules;
- capa and FLOSS.

Further options: `install.ps1 -Offline <folder>` installs from local zips, and `dfir tools bundle` builds an offline bundle.

**Verify the install:**
```powershell
.\.venv\Scripts\dfir.exe doctor
```
Every line should be `[OK]` or `[WARN]` (`[WARN]` = optional tool missing). `[FAIL]` means something required is missing.

**Run the tests:**
```powershell
.\.venv\Scripts\python.exe -m pytest -q          # ~1,600 tests, ~10-12 min
cd console; npm ci; npx vitest run; npx tsc --noEmit -p .; cd ..
```

---

## A4. Run your first case

```powershell
$env:ANTHROPIC_API_KEY = "<your key>"              # optional; without it analysis is skipped with a limitation
.\.venv\Scripts\dfir.exe run --case-dir <cases-root>\case1 --investigator "Your Name" `
    --brief .\brief.md  "D:\evidence\disk.E01"  "D:\evidence\memory.mem"  "D:\evidence\logs.zip"
```

- **Evidence arguments** are files or folders. Folders are scanned, and every item is identified automatically.
- **Results:** `<cases-root>\case1\07_reports\final\report.md`. The case layout is in section B3.
- **Re-running the same command resumes.** Finished and partial steps are reused, failed steps are retried, and steps whose output was deleted (e.g. by antivirus) are redone.

**Other commands:**

| Command | Purpose |
|---|---|
| `dfir doctor [--fix]` | Check, or install, dependencies and tools |
| `dfir console` | Start the web console at http://127.0.0.1:<port> (prints a login URL) |
| `dfir answer --case-dir X <QID> <value>` | Answer a question the agent asked (timezone, archive password, log format) |
| `dfir verify-custody --case-dir X` | Check the custody chain and its anchor (exit code 1 = tampered) |
| `dfir run --log-hint SUB=PROFILE --log-tz SUB=TZ --log-year SUB=YYYY` | Hints for unusual log files |
| `dfir run … --config <dir>` | Use another `settings.yaml` / `models.yaml` |

**Switch on the agent team** with `agent_mode: team` in `config/settings.yaml`. The default is the single lead agent.

---

## A5. Repository map

```
install.ps1                  bootstrap (venv, locked deps, doctor --fix)
pyproject.toml               package "dfir", entry point dfir = dfir.cli:app, bounded deps
requirements.lock            exact versions
config/settings.yaml         settings documentation (every default shown commented; uncomment to override)
config/models.yaml           which LLM each role uses (provider list = fallback order)
config/log_hints.yaml        default log hints
console/                     React/TS UI source (Vite). `npm run build` -> src/dfir/console/static/
src/dfir/
  cli.py                     typer app: run / answer / doctor / console / verify-custody; the 5-stage run
  settings.py                Settings dataclass (single source of defaults) + load_settings + validation
  case.py, case_folder.py    case folder layout, CaseLock (run.lock), atomic writes
  activity.py                activity log (logs/activity.jsonl) + OutputFile (MD5+SHA-256 for every file)
  activity_export.py         end-of-run inventory of undeclared files
  custody.py                 hash-chained custody log, verify_custody, anchor
  reverify.py                end-of-run evidence re-hash + step_input_bound
  questions.py               analyst questions (questions.json) and live answers
  hostnorm.py                host normalisation rule (SQL + Python mirror)
  pathsafe.py                safe/long (\\?\) paths
  doctor.py, deps.py         dependency checks, pinned tool downloads (PINS registry)
  intake/                    identify, probe (OS), manifest (ids, routing), hashing, archives, log_sources,
                             acquisition (FTK logs), labels, register
  logs/                      log profiles (profile_data/*.yaml), scoring, streaming reader, timestamp parsing
  parsers/                   one module per pipeline step (dissect_windows, dissect_linux, hayabusa, evtx_*,
                             extract_triage, log_parse, hash_step, media_hash, listing_check, memory,
                             vol_backend, pcap_decode, pcap_parse)
  playbooks/*.yaml           windows_disk, linux_disk, memory, pcap, log_source, evtx_logs
  pipeline/                  base (Parser protocol, StepContext, StepOutput), playbooks (load/expand),
                             runner (scheduler, workers, resume, timeouts, AV checks), avblock
  store/                     schema (DuckDB DDL), loader (deterministic single-pass load), artifacts
  export/                    03_parsed / 04_detections / 05_timeline CSVs, CASE_README
  agents/                    single lead agent: loop, tools (SQL/search/timeline/record_finding/questions)
  llm/                       backends: anthropic (caching, context editing), openai-compatible, fake, router
  team/                      agent team: roles, orchestrator, board, deliberation, votes, gates, research,
                             budget, records, skills, toolbox, config
  prompts/                   lead.md + team/*.md role prompts
  skills/                    starter skills (*/SKILL.md)
  verify/                    deterministic (citations exist) + claims (fact-level verifier)
  report/markdown.py         report.md
  console/                   server (stdlib HTTP + SSE), api, caseread, db (read-only), derive, runs, static/
tests/                       pytest suite mirroring src/ (synthetic data only)
tools/                       (gitignored) downloaded binaries: hayabusa/, eztools/, … never committed
```

---

## A6. Core data contracts (re-implement these exactly)

### A6.1 Pipeline step: the parser contract (`pipeline/base.py`)
A parser is a class registered with `@register` with a unique `name` and a method `run(item: EvidenceItem, ctx: StepContext) -> StepOutput`.
- **`StepContext`:** `case_dir`, `work_dir` (`_system/work/<EID>/<step>`), `settings`, `dep_artifacts` (artifacts of the `needs` steps), `extract_dir` (`02_extracted/<label>`), `params` (e.g. a plugin group), `timeout_s`.
- **`StepOutput`:**
  - `status`: `done` | `partial` | `failed`.
  - `rows_file` (rows.jsonl or None), `artifacts` (dict for dependants), `notes`.
  - `tool`, `tool_version`, `command` (for custody), `outputs` (OutputFile list, MD5+SHA-256).
  - `log_file`, `blocked` (files antivirus blocked).
- **Optional parser attributes:**
  - `emits_rows = False` for steps that never write rows (hash, media_hash, listing_check, extraction steps).
  - `describe(item, ctx)` returns tool/version/command, used if the step times out.
- **Rules:**
  - Write rows **incrementally** to `rows.jsonl` and flush at least once a second.
  - Count and skip a bad record instead of stopping.
  - Never raise to the runner: turn errors into notes and a status.
  - Every file written goes in `outputs`.
  - A `failed` status must carry a note.

### A6.2 Row format (`rows.jsonl`, one JSON object per line)
- **Event:** `{"kind":"event", "ts_utc":"2020-09-18T04:17:00Z", "ts_source_tz":..., "host":..., "artifact":"prefetch", "event_type":..., "user":..., "process":..., "pid":..., "parent_process":..., "src_ip":..., "dst_ip":..., "object_path":..., "action":..., "message":"human summary", "extra":{...tool-specific...}, "raw_ref":"<pointer back to the source record>", "source_file":..., "tool":..., "tool_version":...}`
- **Detection:** `{"kind":"detection", "rule_id":..., "rule_name":..., "severity":"low|medium|high|critical", "mitre":["T1055"], "event":{<event object as above>}}`. The loader inserts the event and links the detection to it.
- **Loader rules:**
  - `extra` is stored as JSON (ensure_ascii).
  - Malformed lines are skipped and counted.
  - `host` is normalised (`WS01.corp.local` → `WS01`, original kept in `extra.host_raw`; IPs untouched).
  - The `parser` column holds the **step id**.

### A6.3 Case database (`store/schema.py`, DuckDB, TimeZone=UTC)
- `events(id, ts_utc TIMESTAMPTZ, ts_source_tz, evidence_id, host, artifact, parser, event_type, user, process, pid, parent_process, src_ip, dst_ip, object_path, action, message, extra JSON, raw_ref, category, family, source_file)`
- `detections(id, rule_id, rule_name, severity, mitre VARCHAR[], event_ids BIGINT[], evidence_id, parser)`
- `entities(id, kind, value, first_seen, last_seen, sources)` + `entity_events(entity_id, event_id)`
- `artifacts(id, evidence_id, path, hashes JSON, extracted_path, recovered)`
- `hypotheses(id, text, status, evidence_for, evidence_against, round)`
- `leads(id, description, priority, assigned_agent, status)`
- `findings(id, agent, title, severity, confidence, mitre VARCHAR[], narrative, event_ids BIGINT[], entity_ids BIGINT[], status draft|verified|rejected|unreviewed, round, verify_note)`
- **Event ids are deterministic:** loads are applied in (evidence_id, step_id) order through a reorder buffer, and `id = max(id) + line ordinal`. Loading the same rows into a fresh DB gives the same ids.

### A6.4 Playbooks (`playbooks/*.yaml`)
```yaml
name: memory
steps:
  - id: hash                # unique step id
    parser: hash            # registered parser name
    needs: []               # data dependencies (their artifacts are passed in; wait for them)
    timeout_s: null         # null = never kill; default = settings.step_timeout_s
  - id: memory_info
    parser: memory_info
    needs: []
  - id: volatility          # expanded into one step per group of settings.memory_plugin_groups
    parser: volatility
    needs: [memory_info]
    expand: memory_plugin_groups
    expand_id: "volatility_{group}"
# also available: after: [ids] (ordering only, never skipped), when: <condition> (e.g. acquisition_log)
```
- **Routing** (`intake/manifest.py`):
  - kind `disk` + OS windows → `windows_disk`; OS linux/unix/proxmox/vyos → `linux_disk`;
  - `memory` → `memory`; `pcap` → `pcap`;
  - logs → `log_source` / `evtx_logs`.
  - An unrecognised kind or OS gets `unsupported`, with a reason.

### A6.5 Activity log (`logs/activity.jsonl`)
- **Fields:** `seq, action_id, run_id, ts_start, ts_end, duration_s, phase, kind, actor, action, evidence_id, tool, tool_version, command, inputs, outputs[{path, format, rows, size, md5, sha256}], status, message, error, details`.
- **Kinds include:** `run_started/run_finished`, `phase_started/phase_finished`, `step_started/step_finished`, `agent_started`, `agent_step`, `agent_tool_call`, `finding_recorded`, `artifact_written`, `custody_event`, `custody_anchor`, `output_removed`, `step_migrated`, `step_rerun`, `stale_lock_taken`, `interrupted`.
- The console reads this file live, over server-sent events (SSE).

### A6.6 Custody log (`logs/custody.log`)
- One JSON line per record. Each record holds the SHA-256 of the previous line (the hash chain) and is fsynced.
- **Actions:** hash, parse, evidence_moved, evidence_reverified, step_input_bound, custody_event.
- At the end of a run, the SHA-256 and byte length of the whole file are written as `custody_anchor` in activity.jsonl and in the report's Integrity section.
- `dfir verify-custody` checks the chain and compares the file with the last anchor.

### A6.7 Settings (`settings.py`; `config/settings.yaml` overrides only)

| Area | Settings |
|---|---|
| Workers and timeouts | `workers` (8), `step_timeout_s` (7200), `probe_timeout_s` |
| Plugins per group (one parallel step each) | `dissect_plugin_groups`, `linux_plugin_groups`, `memory_plugin_groups` |
| Volatility | `volatility_symbols_dir`, `volatility_offline`, `volatility_backend` |
| Agent limits | `sql_row_cap`, `tool_output_chars`, `agent_max_steps`, `agent_db_memory_limit`, `agent_db_threads` |
| LLM | `llm_max_retries`, `llm_context_*` (context editing) |
| Loader | `loader_memory_limit` (8GB) |
| Extraction | `triage_targets`, `linux_triage_targets`, `extract_max_bytes` |
| Archives | `archive_max_total_bytes / files / ratio` (zip-bomb limits) |
| Categories | `artifact_categories`, `category_families` (artifact → category → family; the team picks specialists by family) |
| Integrity | `media_hash`, `reverify_evidence` (auto/off) |
| Agent team | `agent_mode` (single/team), `team:` (max_rounds, max_debate_rounds, votes ≥3, cost_limit_usd, token_limit, research_policy A/B/C, skills_dir) |
| Paths | `cases_root`, `log_profiles_dir` |

`config/models.yaml` maps each role to an ordered list of providers, which is the fallback order. Example: `lead: [{provider: anthropic, model: claude-opus-5-5, effort: high}, {provider: openai_compat, model: ${DFIR_ALT_MODEL}, …}]`.

---

## A7. How to extend

| To add… | Do this | Tests to add |
|---|---|---|
| A Dissect / Volatility plugin | Add it to the right `*_plugin_groups` entry, or add a new group, in settings | Group expansion + record mapping with a fake target |
| A new parser/tool step | Write `src/dfir/parsers/<x>.py` (`@register` class implementing A6.1) and add a step to the playbook | Fake tool output → expected rows; timeout keeps partial rows; antivirus-blocked read |
| A registered external tool (after the EZ merge) | Add a YAML entry in `config/tools/` (download + sha256 or signer, run template, inputs, output mapping, agent-callable) | The registry validation tests run automatically |
| A log format | Add a YAML profile in `config/log_profiles/` (copy one from `src/dfir/logs/profile_data/`) | Sample lines → identified ≥0.80 + parsed |
| An evidence kind | Add magic/extension in `intake/identify.py`, a route in `intake/manifest.py`, and a new playbook | Identification + routing + e2e |
| An agent skill | Add `skills/<name>/SKILL.md`, or put it in a user `team.skills_dir` | Skill loader picks it up |
| A model provider | Add a backend in `src/dfir/llm/`, register it in `router.py`, and add a `models.yaml` entry | Use `llm/fake.py` patterns; never make real API calls in tests |
| A console screen | Edit `console/src/...`, then `npm run build` (output goes to `src/dfir/console/static/`). Add a server endpoint in `src/dfir/console/api.py` (read-only, case-relative paths only) | vitest + `tests/console` |

---

## A8. Engineering rules (follow these or the project's guarantees break)
1. **Evidence is read-only.** Hash it before and after the run. Never write next to it.
2. **MD5 + SHA-256 for every file the system writes**, declared through `describe_file` / `OutputFile`.
3. **A failure is a limitation, never an abort.** Every failed or partial step carries a note.
4. **Deterministic outputs.** Same input gives the same event ids. Pin every tool by version and hash/signature.
5. **Untrusted input.** Wrap evidence text given to models in `<evidence_data untrusted>`. Agent tools are allowlisted and confined to the case folder.
6. **Tests use synthetic data only.**
   - Never use real evidence values.
   - Never write credential-shaped literals: build fake passwords and tokens at runtime, e.g. `b"z" * 6`.
   - Never make real network or API calls.
7. **Never commit:**
   - evidence or case folders;
   - `tools/` binaries;
   - API keys or secrets;
   - local design notes (`docs/plans/`, `docs/design/*.md`).
8. **On Windows, edit source files with a proper editor or tool**, not shell heredocs or sed. Those have corrupted bytes on this setup. Check that files are UTF-8 with no stray control characters.
9. **Before every push:**
   - confirm no sensitive paths are tracked;
   - confirm no evidence strings or credential-shaped literals are in the diff;
   - make sure the full suite and the console tests pass.

---

## A9. Rebuild order (if re-implementing from nothing)
1. **Case folder + settings + activity log + custody chain** (A6.5, A6.6, B3).
2. **Intake:** identify → manifest/ids → hashing → probe → routing (A6.4).
3. **Store + loader:** DuckDB schema (A6.3), deterministic single-pass loader (A6.2).
4. **Runner:** playbooks, worker processes, `needs`/`after`/`when`/`expand`, timeouts with partial load, resume, process-tree kill, antivirus checks (A6.1).
5. **Parsers:** hash, Dissect Windows groups + extraction + Hayabusa, then log intelligence, then Linux, memory and pcap.
6. **Exports + report + verifiers** (deterministic first, then claim-level).
7. **Lead agent:** LLM router, tools over the DB, record_finding with the claim check.
8. **Console:** read-only server + SSE, then the UI.
9. **Agent team:** roles → board → deliberation → votes → gates → research policy.
10. **Tool platform:** registry + installer, EZ tools, YARA, capa, FLOSS.
11. **Run control (Plan F) → team integration (G2–G4) → alert-driven collection.**

Each layer above can be tested without the ones after it. Use the fake LLM backend until a real API key is available.
