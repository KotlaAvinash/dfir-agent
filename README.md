# dfir — autonomous DFIR agent

`dfir` takes forensic evidence, processes it with established tools (Dissect, Hayabusa),
loads everything into a per-case DuckDB, lets an LLM lead investigator query it through a
read-only toolbox, verifies every finding against the cited events, and writes a cited report.
Evidence is only ever read.

## Analyst console (in development)

The console lets the main analyst watch an autonomous case end to end. Processing is shown as
the five classic forensic phases — **① Identification → ② Preservation → ③ Examination →
④ Analysis → ⑤ Reporting** — and clicking a phase opens it in its own tab. Evidence, Timeline,
Findings, Agents and Custody views work like a forensic tool, and everything is cross-linked.

> The screens below come from the approved design prototype
> ([docs/design/console-prototype.html](docs/design/console-prototype.html)) and use
> **illustrative data**. The pipeline, agents and report behind them are implemented; the console
> itself is being built.

### Demo (48 seconds, sped up)

How a case is started from the terminal, then followed phase by phase in the console.

![DFIR Agent walkthrough](docs/media/dfir-demo.gif)

Full-quality video: [docs/media/dfir-demo.mp4](docs/media/dfir-demo.mp4)

### How it fits together

![Architecture](docs/images/architecture.png)

Each case run is its own background process that moves through the five phases. Every action is
written to `activity.jsonl` — start and end time, tool or agent, exact command, inputs, and every
output file with its path, format, size and SHA-256 — plus a detailed log per phase. The console
reads that log live, so closing the console never stops a case. `custody.log` keeps the short
chain-of-custody record.

### Live overview

![Live overview](docs/images/console-overview.png)

The default tab. The **phase bar** at the top shows each phase's progress (a pulsing dot marks the
active ones — phases overlap, so Analysis can start while slow tools are still running). Below it:
which phase the case is in, the parallel **worker slots**, how many **agents** are active, a live
**agent feed**, and the latest **findings** with severity, MITRE technique and verification status.

### ① Identification — what evidence arrived

![Phase 1 Identification](docs/images/console-identification.png)

Every evidence item that was received: its ID, file, detected type (E01 disk image, memory dump,
triage archive…), OS and file system, size, and the **playbook** it was routed to. Items that can't
be processed yet are listed with the reason — here a BitLocker VHDX is flagged
*encrypted · key needed* instead of being silently skipped.

### ② Preservation — integrity and chain of custody

![Phase 2 Preservation](docs/images/console-preservation.png)

The SHA-256 of every evidence item, confirmation that it was opened read-only and has not changed
since intake, and the **live chain-of-custody log**: case opened, intake, each hash, each tool run
with its command recorded.

### ③ Examination — every tool, live

![Phase 3 Examination](docs/images/console-examination.png)

Every tool run across all evidence: Hayabusa, Dissect plugins, Eric Zimmerman tools, Volatility,
Plaso… with its evidence item, status (done / running / failed / queued), rows produced and elapsed
time. The cards show steps done, tools running, failures and rows loaded; **worker slots** show
which tool occupies each parallel slot.

![Phase 3 tool run detail](docs/images/console-examination-tool.png)

Clicking a tool run opens its detail panel: the **exact command line** that was executed and the
tail of the tool's own log — so every result can be reproduced.

### ④ Analysis — every AI agent

![Phase 4 Analysis](docs/images/console-analysis.png)

One card per agent — Lead, Windows specialist, Memory specialist, Correlation, Verifier — with the
model it runs on, **what it is doing right now**, and how much of its step budget it has used.
Below: the investigation **hypotheses** (open / supported / not yet tested) and the live feed of
agent actions and findings.

![Phase 4 agent reasoning trail](docs/images/console-analysis-agent.png)

Clicking an agent shows its **reasoning trail**: each thought, each tool call with its full query
(for example the SQL it ran against the case database), the result, and the finding it recorded
with the evidence IDs it cites.

### ⑤ Reporting — verified results

![Phase 5 Reporting](docs/images/console-reporting.png)

How many findings were **verified** or **rejected** by the verifier (a finding is kept only if
every evidence row it cites really exists), remaining drafts, IOC count, the **MITRE ATT&CK
techniques** covered, and the output files: `report.md`, `findings.json`, `timeline.csv`,
`iocs.csv`, `custody.log`.

### Findings with their evidence

![Finding with cited evidence](docs/images/console-finding.png)

Every finding links to the exact evidence it is based on: event ID, UTC time and `raw_ref` — the
source file and record number in the original evidence — so an analyst can check it in seconds.

### Timeline

![Merged timeline](docs/images/console-timeline.png)

All events from every source merged into one UTC timeline (event logs, prefetch, registry,
memory…), with host, user and the findings that cite each event.

## Current scope (milestone 1)

- Windows disk images only (E01/EWF, raw/dd, VMDK, VHD/VHDX): hashing, Dissect artifact
  plugins, EVTX extraction, Hayabusa (Sigma) detections, lead agent, deterministic verifier, report.
- Every other input is still identified, hashed and listed in the report, but marked
  `unsupported`: Linux disks, memory images, loose logs and AWS CloudTrail come in later milestones.
  Encrypted volumes (BitLocker, LUKS) are flagged `encrypted`.

## Install (Windows)

```powershell
.\install.ps1
```

This installs Python 3.12 via winget if missing, creates `.venv`, installs the exact versions
from `requirements.lock` (pyproject.toml holds the compatible bounds), and runs
`dfir doctor --fix`, which downloads the pinned Hayabusa release (v4.5.1) and its rules into
`tools\hayabusa\`.

The executables live in the venv: `.venv\Scripts\dfir.exe` (activate with
`.venv\Scripts\Activate.ps1` or call it by full path).

```powershell
.\.venv\Scripts\dfir.exe doctor          # check dependencies (exit 1 if a required one fails)
.\.venv\Scripts\dfir.exe doctor --fix    # install whatever is missing, then re-check
```

## Run

```powershell
# one image
.\.venv\Scripts\dfir.exe run --case ws01-intrusion D:\evidence\WS01.E01

# a directory of evidence plus an analyst brief (markdown; it drives the investigation)
.\.venv\Scripts\dfir.exe run --case ws01-intrusion --brief .\brief.md D:\evidence\

# custom locations
.\.venv\Scripts\dfir.exe run --case c1 --cases-dir E:\cases --config .\config D:\evidence\
```

- `--case-dir` — the case folder (created if missing); or `--case` + `--cases-dir` (default: `dfir-cases` next to the checkout). Without either, an interactive run asks; a non-interactive run exits 2.
- `--config` — directory with `settings.yaml` and `models.yaml`; defaults to the repo's `config\`
  (falls back to `.\config`).
- Progress goes to stderr; stdout prints the report path. Exit code 0 whenever a report was
  written, even if some processing failed (failures are listed under *Limitations*).

## Models and environment variables

`config\models.yaml` lists, per agent role, the models to try in order: the first one whose
environment variables are set and whose first request succeeds is used for the whole run; the
others are fallbacks.

```yaml
roles:
  lead:
    - {provider: anthropic, model: claude-opus-5-5, effort: high}
    - {provider: openai_compat, model: "${DFIR_ALT_MODEL}", base_url_env: DFIR_ALT_BASE_URL, api_key_env: DFIR_ALT_API_KEY, tool_mode: native}
```

| Variable | Used for |
|---|---|
| `ANTHROPIC_API_KEY` (or `ANTHROPIC_AUTH_TOKEN`) | Anthropic models |
| `DFIR_ALT_MODEL`, `DFIR_ALT_BASE_URL`, `DFIR_ALT_API_KEY` | optional OpenAI-compatible fallback model |

`config\settings.yaml` holds worker count, tool paths, the Dissect plugin list, row/output caps,
the agent step budget and the default per-step timeout (playbook steps may override it;
hashing has no timeout).

## Outputs (`cases\<case>\`)

| Path | Content |
|---|---|
| `report\report.md` | executive summary, evidence table with hashes, verified findings with cited events, detection summary, limitations |
| `report\findings.json` | verified findings with their events |
| `report\timeline.csv` | cited events in time order |
| `activity.jsonl` | **activity log** — one line per action across every run: start/end time (UTC), phase, tool or agent and version, exact command, inputs, and every output file with its path, folder, format, size, SHA-256 and row count |
| `logs\1-identification\` … `logs\5-reporting\` | **per-phase logs**: `phase.log` (readable, detailed block per action) and `phase.jsonl`; `3-examination\tools\` holds each tool's full console output, `4-analysis\agents\` each agent's step-by-step reasoning log |
| `report\activity_log.csv`, `report\activity_log.md`, `report\phase_logs.zip` | the activity log exported as a spreadsheet and a per-phase table, and all phase logs zipped for hand-over |
| `custody.log` | append-only JSON-lines chain of custody (intake, hashes, every tool run with command line, version, timestamps, outputs); each line links to its activity record (`activity_seq`) |
| `manifest.json` | evidence items: ids, kind, size, mtime, sha256/md5, status |
| `agents\lead.jsonl` | full lead-agent transcript (model turns, tool calls and results) |
| `case.duckdb` | the case store (events, detections, findings) |
| `work\`, `state\` | tool outputs and resume state |

## Re-running a case

Running `dfir run` again with the same `--case` resumes: completed steps are not repeated,
failed ones are retried. If an evidence file changed (size or modification time), its hashes
are cleared, a custody `evidence_changed` record is written and it is re-hashed and re-parsed.
Findings from earlier runs are kept and re-verified against the current data; the lead is
shown them and told not to record them again. If nothing changed since a lead run that
finished normally, the lead is skipped and its previous summary reused.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
