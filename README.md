# dfir — autonomous DFIR agent

`dfir` takes forensic evidence, processes it with established tools (Dissect, Hayabusa),
loads everything into a per-case DuckDB, lets an LLM lead investigator query it through a
read-only toolbox, verifies every finding against the cited events, and writes a cited report.
Evidence is only ever read.

## Analyst console (in development)

The console shows the run as five forensic phases — Identification, Preservation, Examination,
Analysis, Reporting — each opening in its own tab, plus Evidence, Timeline, Findings, Agents and
Custody views. Screens below are from the approved design prototype
([docs/design/console-prototype.html](docs/design/console-prototype.html)); design:
[docs/design/2026-12-04-analyst-console-design.md](docs/design/2026-12-04-analyst-console-design.md).

**Demo (48 s, sped up):** how a case runs from the terminal and what the analyst sees in the console.

![DFIR Agent walkthrough](docs/media/dfir-demo.gif)

Full-quality video: [docs/media/dfir-demo.mp4](docs/media/dfir-demo.mp4)

![Live overview](docs/images/console-overview.png)

| | |
|---|---|
| ![Examination: every tool run](docs/images/console-examination.png) | ![Tool run detail: command line and log](docs/images/console-examination-tool.png) |
| ![Analysis: every agent and the live feed](docs/images/console-analysis.png) | ![Agent reasoning trail](docs/images/console-analysis-agent.png) |
| ![Identification: evidence routing](docs/images/console-identification.png) | ![Preservation: hashes and custody](docs/images/console-preservation.png) |
| ![Reporting](docs/images/console-reporting.png) | ![Finding with cited evidence](docs/images/console-finding.png) |
| ![Merged timeline](docs/images/console-timeline.png) | ![Architecture](docs/images/architecture.png) |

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

- `--case` — case name; the case lives in `<cases-dir>\<case>\` (default `cases-dir`: `.\cases`).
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
| `custody.log` | append-only JSON-lines chain of custody (intake, hashes, every tool run with command line, version, timestamps, outputs) |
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
