# Autonomous DFIR Agent — Design

Date: 2026-12-04
Status: Draft for approval

## 1. Intent

A hackathon DFIR system that takes whatever evidence is handed over — Windows
or Linux disk images, memory dumps, loose artifacts, AWS logs, or plain logs —
and runs the full **deep-forensics** workflow on its own: identify the
evidence, extract artifacts (including deleted and historical data),
correlate across sources, analyse, and produce a cited report.

The two things that matter most:
1. **Near-zero human interaction.** The human gives the evidence and a case
   brief, then walks away. Nothing during the run needs a human.
2. **Less analyst time.** A case that would take a forensic analyst one to
   two weeks should be finished by the system with no one watching. It works
   in rounds and gets deeper over time, and it uses the 64 GB machine to parse
   in parallel.

The evidence type is not known in advance, so the system must recognise and
route anything plausible. The final goal is a strong, powerful agent rather
than a demo.

## 2. Goals, non-goals, anti-goals

**Goals**
- One command: `dfir run --case <name> --brief brief.md <evidence paths...>`.
  No prompts or clicks during the run.
- **The case brief drives the investigation.** It says what the user knows
  about the incident. The lead agent turns it into hypotheses and questions.
  When the brief is thin or vague, the agent has to work out what the
  incident actually is from the evidence.
- An optional `questions.md`: specific questions that the report must answer
  explicitly, each with evidence.
- Deep forensics, not light triage: deleted file recovery, Volume Shadow Copy
  data, $UsnJrnl/$LogFile, timestomping checks, file carving, a full
  super-timeline.
- **Long-running and resumable.** A case can run for hours or days. All state
  (parsing progress, agent hypotheses, findings, open leads) is saved to disk,
  so a crash or restart picks up where it left off. The report is updated
  after every round, so a useful report always exists.
- The user can add evidence or update the brief mid-case. It's optional and
  never required: the system just takes the new input into the next round.
- Auto-detect evidence type and route it to the right parsers.
- Normalise everything into one timeline/entity database for cross-source
  correlation.
- Hierarchical agents: a lead agent plans, specialists investigate, a
  correlation agent links findings, a verifier checks them, and a report
  agent writes the result.
- Every finding cites the exact evidence rows it relies on.
- Models are pluggable per agent role: Anthropic (Claude Opus 5.5) and any
  OpenAI-compatible API (DeepSeek, Kimi, others), configured per role.
- Collect evidence from AWS given read-only credentials. Collecting from live
  hosts is limited to ingesting KAPE/Velociraptor triage collections.

**Non-goals (for now)**
- A remote acquisition agent that runs on live endpoints.
- A polished GUI. A read-only progress and report page is a stretch goal.
- Azure, GCP, macOS/APFS and PCAP analysis: later.
- Training or fine-tuning models.

**Anti-goals (a failure even if it "works")**
- Modifying the original evidence in any way.
- Any finding without verifiable evidence references (hallucinated IOCs).
- One failing parser, or one agent crash, bringing down the whole case or
  losing earlier progress.
- Needing a human to step in mid-run to keep it going.
- LLM agents reading raw images or bulk raw logs directly.

## 3. Constraints
- Evidence type unknown in advance. Possible inputs: E01/Ex01, raw/dd/img,
  VMDK/VHD(X), bare partitions (NTFS, ext4, XFS, btrfs, FAT/exFAT), memory dumps
  (raw/lime/crash/hiberfil), loose artifacts (EVTX, registry hives, $MFT,
  prefetch, LNK, browser DBs, syslog/auth.log/journal, bash history), AWS logs
  (CloudTrail, VPC Flow, GuardDuty, S3/ELB access), and generic text/JSON logs.
- Analysis machine: a Windows cloud VM with 64 GB RAM and good internet. Evidence may
  be sent to remote model APIs.
- **No Docker for now.** Install directly on the machine.
- Models are not finalised. Candidates: Claude Opus 5.5 (with cyber
  verification), DeepSeek, Kimi, and others the user may add.
- Case length depends on the case; deep cases can take up to one to two weeks
  of analyst-equivalent work.

## 4. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | Deep tree of LLM agents down to individual tools | Most flexible; slow, costly, compounding errors, hard to debug |
| **B** | **Deterministic parsing pipeline into a normalised DB, with an agent hierarchy on top** | **Fast, repeatable, auditable; agents spend effort on judgment, not parsing** |
| C | Single agent with a large toolbox | Quickest to build; context blow-up on big cases, one model for everything |

**Chosen: B** (picked by the user).

## 5. Architecture

```
       evidence paths + case brief (+ optional questions)
                         │
  ┌──────────────────────▼───────────────────────┐
  │ L1 INTAKE  identify → hash → manifest → custody│
  └──────────────────────┬───────────────────────┘
                         │ evidence manifest (JSON)
  ┌──────────────────────▼───────────────────────┐
  │ L2 PARSING  playbooks per evidence type,      │
  │ run in parallel, fast tier first, deep tier   │
  │ after → adapters → DuckDB                     │
  └──────────────────────┬───────────────────────┘
                         │ case.duckdb + detection summary
  ┌──────────────────────▼───────────────────────┐
  │ L3 AGENTS  (in rounds, state saved to disk)   │
  │  Lead (planner) ─┬─ Windows host specialist   │
  │                  ├─ Linux host specialist     │
  │                  ├─ Cloud (AWS) specialist    │
  │                  ├─ Memory specialist         │
  │                  └─ Log/network specialist    │
  │  Correlation agent → Verifier → Report agent  │
  └──────────────────────┬───────────────────────┘
                         ▼
   report.html/md · findings.json · iocs.csv · timeline.csv · custody.log
```

### 5.1 Runtime (native install on Windows)
- Installed directly on the analysis machine, with no containers.
  **Primary target: Windows (the cloud VM's OS), running natively.** WSL2 is
  not relied on, because cloud VMs often lack the nested virtualisation it
  needs. Dissect is pure Python and reads E01, NTFS, ext4, XFS and btrfs on
  Windows without mounting anything. That is the main reason it's the core
  engine.
- An `install.ps1` bootstrap script creates a Python 3.12 venv with pinned
  dependencies and downloads free tools from their GitHub releases into
  `tools/`: Hayabusa, the Eric Zimmerman tools, YARA, the Sleuth Kit,
  bulk_extractor and the rule sets. A `dfir doctor` command checks that every
  tool is present and reports missing ones.
- **Dependencies install themselves.** Every dependency (Python packages,
  tools, rule sets, and later Java, Ghidra, .NET and the Zimmerman tools)
  is an entry in one registry, and each entry has a check and an installer.
  `dfir doctor --fix` installs anything missing, and `dfir run` does the same
  before every case, so a fresh machine needs no manual setup beyond Python.
- Tools that work badly on Windows (mainly Plaso) are optional. They run
  through WSL only if WSL is available, and are otherwise skipped with a note
  in the report.
- All paths are handled with `pathlib` and the code never assumes POSIX, so
  the same code also runs on Linux.
- Each parser reports its tool version into `custody.log`, so results stay
  reproducible without containers.
- Evidence is opened **read-only** at all times. Writes go only to the case
  directory.
- Case directory layout:
  `cases/<case-id>/{brief.md, questions.md, manifest.json, custody.log, work/,
  case.duckdb, state/, agents/, report/}`.

### 5.2 L1 — Intake
- Walks the given paths (recursing into folders and extracting zip/7z/tar
  triage collections into `work/`).
- Identifies each item using magic bytes, structure probes (EWF header,
  partition tables, filesystem superblocks, EVTX/regf signatures, memory-image
  heuristics, CloudTrail JSON shape) and the extension as a hint only.
- Hashes each item (SHA-256 by default, MD5 also recorded), using a separate
  process so parsing can start straight away. Writes `manifest.json` with the
  type, size, hashes, detected OS/filesystem and the chosen playbook.
- **Encrypted evidence** (BitLocker, LUKS, password-protected archives): keys
  can be given with `--key <evidence>=<key-or-recovery-file>`. Without a key,
  the item is marked `encrypted` and noted in the report, and the case
  continues.
- `custody.log` is append-only: every tool run is logged with its command line,
  tool version, input hash, output paths and timestamps.
- **AWS collector:** if given an AWS profile or credentials, pulls CloudTrail
  (S3 and/or LookupEvents), IAM snapshots, GuardDuty findings, and VPC Flow
  Logs where available into `work/aws/`, then feeds them through intake like
  any other evidence.
- New evidence added to an existing case goes through intake and parsing
  incrementally.

### 5.3 L2 — Parsing
- **Playbooks** are YAML files per evidence type listing parser steps and
  dependencies. The orchestrator runs them as a DAG on a process pool sized
  to the machine, and records the status of each step in `state/` so a
  restart skips finished steps.
- **Parser plugin contract:** `match(manifest_item) -> bool`,
  `run(item, workdir) -> raw outputs`, `adapt(raw) -> rows` in the common
  schema. Each parser has a timeout, and a failure is logged and the case
  continues.
- **Two tiers:**
  - **Fast tier** (minutes, runs first): Hayabusa detections, process,
    persistence and execution artifacts, auth/logon events, AWS detection
    rules. The agents start on these.
  - **Deep tier** (hours, runs after): full Dissect plugin sets, a Plaso
    super-timeline, VSS snapshots, $UsnJrnl/$LogFile, deleted file recovery,
    file carving (bulk_extractor and similar), YARA over all extracted files,
    full Volatility plugin sets. The agents are told when new data lands.
- **Engines:**
  - **Dissect** (Fox-IT): primary engine for disk images and filesystems.
    Opens E01/raw/VMDK/VHDX and NTFS/ext/XFS/btrfs/FAT directly, with no
    mounting, and has Windows and Linux artifact plugins.
  - **Hayabusa** for Sigma detections over EVTX.
  - **Volatility 3** for memory, with online symbol downloads (internet is
    available).
  - **Plaso** for the super-timeline (deep tier).
  - **Sleuth Kit + bulk_extractor** for deleted files and carving.
  - **YARA** with public rule sets.
  - **Eric Zimmerman tools** (via .NET) as a cross-check on key Windows
    artifacts.
  - **AWS log adapters** plus a detection rule set (console login without MFA,
    CreateAccessKey or AttachUserPolicy by an unusual principal, StopLogging,
    unusual regions, mass GetObject, and so on).
  - **Generic log adapter** (JSON lines, syslog, Apache/Nginx, CSV, with
    raw-text fallback).
  - **Ghidra (free, Apache 2.0) through a headless MCP server**
    (pyghidra-based, e.g. pyghidra-mcp or re-mcp-ghidra), used for binaries
    the agents flag as suspicious: decompile, list imports, strings and
    functions. This needs a Java JDK, installed through the dependency
    registry.
- **MCP client in the agent layer:** agents can use tools from any MCP
  server listed in `config/mcp.yaml`, alongside the built-in tools. Ghidra is
  the first one, and other free forensic MCP servers can be added the same way.
- **Autopsy (free):** not part of the automated pipeline. Its official MCP
  server (Autopsy 4.23+) is Windows-only and needs a case open in the
  Autopsy GUI, which conflicts with running unattended, and its analysis
  overlaps with Dissect and Sleuth Kit. It stays optional: the system can
  export its results so a human can review them in Autopsy.

### 5.4 Normalised store — DuckDB `case.duckdb`
- `events(id, ts_utc, ts_source_tz, evidence_id, host, artifact, parser,
  event_type, user, process, pid, parent_process, src_ip, dst_ip, object_path,
  action, message, extra JSON, raw_ref)`
- `entities(id, kind{host,user,ip,domain,hash,process,file,aws_principal,key},
  value, first_seen, last_seen, sources)`, plus `entity_events` links
- `detections(id, rule_id, rule_name, severity, mitre[], event_ids[], evidence_id)`
- `artifacts(id, evidence_id, path, hashes, extracted_path, recovered bool)`
- `hypotheses(id, text, status{open,supported,refuted}, evidence for/against, round)`
- `leads(id, description, priority, assigned_agent, status)`: the open work queue
- `findings(id, agent, title, severity, confidence, mitre[], narrative,
  event_ids[], entity_ids[], status{draft,verified,rejected}, round)`
- `raw_ref` points back to the source: evidence id + file path + record
  number/offset.

### 5.5 L3 — Agents
All agents use one thin loop over tool calling. Two backends: Anthropic
Messages API and OpenAI-compatible. Models with weak tool-calling get a JSON
fallback (tool requests parsed from plain output). No heavy framework.

**How a case runs: rounds**
1. The lead agent reads the brief, questions, manifest and detection summary.
   It writes hypotheses and leads to the DB.
2. Specialists take leads in parallel. They investigate, record findings,
   and add new leads.
3. The correlation agent links findings across sources and updates the
   attack timeline.
4. The verifier checks new findings.
5. The report agent rewrites the report.
6. The lead agent reviews the hypotheses: which are supported or refuted,
   what's still unknown. It plans the next round. It stops when the
   questions are answered and no high-priority leads remain, or the
   case-level budget runs out.

Agent context is rebuilt each round from the DB (hypotheses, leads,
findings), not from ever-growing chat history. That keeps long cases within
context limits and makes them resumable.

**Shared tools for agents**
- `sql(query)`: read-only DuckDB, row cap and timeout, schema in the prompt
- `search(text, filters)`: full-text search
- `timeline(around_ts, window, filters)`
- `entity(value)`
- `detections(filters)`
- `request_deep_dive(action, target)`: asks L2 for deterministic extra work
  (extract/hash/YARA a file, Volatility plugin on a PID, dump a registry key,
  parse a specific artifact, carve a range)
- `add_lead`, `update_hypothesis`, `record_finding(... event_ids required)`

**Roles**
- **Lead agent:** turns the brief into hypotheses. When the brief is thin, it
  first runs an open "what happened here?" sweep over detections and
  anomalies. It plans and dispatches rounds and decides when to stop.
- **Specialists** (Windows host, Linux host, AWS cloud, memory,
  log/network). Each has a domain prompt with a deep-forensics checklist:
  initial access, execution, persistence, privilege escalation, credential
  access, lateral movement, exfiltration, anti-forensics, timestomping and
  log clearing.
- **Correlation agent:** pivots on shared entities and time windows across
  sources. Builds the unified attack timeline and kill chain with ATT&CK
  mapping.
- **Verifier:** first a deterministic check (every cited `event_id` exists and
  supports the claimed fields). Then an LLM review on a different model from
  the author's when one is configured. Rejected findings are kept but left
  out of the report.
- **Report agent:** writes the executive summary, an answer to each brief
  question, scope and evidence list, attack timeline, detailed findings with
  citations, IOCs, ATT&CK mapping, an open-questions/limitations section,
  and remediation steps.

### 5.6 Model routing
- `config/models.yaml` maps each role to a provider and model, with fallbacks.
  Proposed default once models are chosen: Claude Opus 5.5 for the lead,
  correlation and report roles; a cheaper, faster model (e.g. DeepSeek or
  Kimi) for specialists' bulk querying; a different family from the
  author's for the verifier.
- Providers: Anthropic API and any OpenAI-compatible endpoint. Adding another
  provider is one adapter file.
- Budgets per role and per case (tokens, cost, wall-clock time) are set in the
  config. Retries with backoff and provider fallback on API errors.

### 5.7 Outputs (`cases/<id>/report/`)
- `report.html` and `report.md`, rewritten every round
- `findings.json` (verified only), `iocs.csv`, `timeline.csv`, `mitre.json`
- `custody.log`, `manifest.json`
- `agents/`: full transcripts of every agent, per round

### 5.8 Observability
- Structured progress log: stage, parsers running/finished, round number,
  agent activity, cost so far.
- `dfir status <case>` prints the current state.
- Stretch: live read-only web page with progress, findings and timeline.

## 6. Build order (milestones)
1. **Thin slice end-to-end:** install script, intake → Dissect on a Windows
   E01 plus Hayabusa → DuckDB → a single lead agent with tools → deterministic
   verifier → markdown report.
2. Agent hierarchy: rounds, hypotheses/leads, specialists, correlation agent,
   LLM verifier, model routing, resume after restart.
3. Breadth: Linux images, loose artifacts, memory (Volatility), generic logs,
   encrypted evidence handling.
4. Deep tier: Plaso, VSS, $UsnJrnl, carving, YARA, deep-dive requests,
   the MCP client layer, and a malware/binary specialist using Ghidra
   headless MCP.
5. AWS: log adapters, detection rules, collector.
6. Polish: HTML report, status command, stretch live page, optional Docker
   image later.

Test data: publicly available forensic challenge images and datasets (DFIR
CTF images, EVTX-ATTACK-SAMPLES, CloudTrail sample logs such as flaws.cloud)
used as fixtures.

## 7. Calls made by the designer (check these)
- Windows is the host OS (stated by the user), running natively. WSL is used
  only as an optional extra for Plaso. Free tools come from GitHub releases
  (allowed by the user).
- Python 3.12 venv, not the system Python.
- DuckDB as the store, Dissect as the primary image engine.
- An in-house agent loop rather than LangGraph or a similar framework.
- Agent state lives in the DB and context is rebuilt each round, rather than
  long chat histories.
- Encryption keys are supplied by CLI flag. Without a key, the item is
  skipped and reported, and the case continues.

## 8. Left to the builder
- Exact column types, indexes and full-text setup in DuckDB.
- Prompt wording and checklist content per specialist.
- Which Dissect and Volatility plugins go in each tier.
- Process-pool size and per-parser timeouts.
- Report styling.
