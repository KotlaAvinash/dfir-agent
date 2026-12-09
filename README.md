# dfir — autonomous DFIR agent

`dfir` takes forensic evidence, processes it with established tools (Dissect, Hayabusa),
loads everything into a per-case DuckDB, lets an LLM lead investigator query it through a
read-only toolbox, verifies every finding against the cited events, and writes a cited report.
Evidence is only ever read.

![System overview](docs/images/diagrams/01-system-overview.png)

**Documentation:** [docs/project](docs/project/README.md) has a build-from-scratch guide, the complete architecture with diagrams, the status report and the handover. The same content is also available as one Word document, [DFIR-Agent-Project-Document.docx](docs/project/DFIR-Agent-Project-Document.docx).

## Analyst console (in development)

The console lets the main analyst watch an autonomous case end to end. Processing is shown as
the five classic forensic phases — **① Identification → ② Preservation → ③ Examination →
④ Analysis → ⑤ Reporting** — and clicking a phase opens it in its own tab. Evidence, Timeline,
Findings, Agents and Custody views work like a forensic tool, and everything is cross-linked.

> The screens below come from the approved design prototype
> ([docs/design/console-prototype.html](docs/design/console-prototype.html)) and use
> **illustrative data**. They show the target design, not what this version does today. The
> pipeline (intake, Dissect, Hayabusa, one lead agent, verifier, report) is implemented; the console
> front end is complete as a UI preview running on a mock case, and its real server (Plan B) is
> still being built. Captions below mark what the screens show that is **planned** rather than
> implemented: a multi-agent team, Eric Zimmerman tools, Volatility, Plaso, memory and pcap
> analysis, and an `iocs.csv` export.

### Analyst console (UI preview)

The console front end (React + TypeScript + Vite) lives in `console/`. It is complete as a
preview and runs against a built-in mock API that replays the illustrative case, including live
updates over SSE:

```
cd console
npm install
npm run dev        # mock server on http://localhost:5173
npm test           # unit and safety tests
npm run lint
npm run e2e        # Playwright smoke test (uses the installed Microsoft Edge)
```

The real console server, which serves the case data and the activity stream and hosts the
desktop window, arrives in Plan B. Until then nothing in `console/` talks to a real case.

The production bundle is committed in `src/dfir/console/static/` so that the analyst VM needs no
Node.js. It is rebuilt with `npm run build` (from `console/`) and is shipped as package data.
Everything from evidence, logs, agents or reports is rendered as plain text; ESLint rejects
`dangerouslySetInnerHTML`.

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

Every tool run across all evidence: Hayabusa and the Dissect plugin groups today (Eric Zimmerman
tools, Volatility and Plaso are **planned**; the screenshot shows them as design), with its evidence item, status (done / running / failed / queued), rows produced and elapsed
time. The cards show steps done, tools running, failures and rows loaded; **worker slots** show
which tool occupies each parallel slot.

![Phase 3 tool run detail](docs/images/console-examination-tool.png)

Clicking a tool run opens its detail panel: the **exact command line** that was executed and the
tail of the tool's own log — so every result can be reproduced.

### ④ Analysis — every AI agent

![Phase 4 Analysis](docs/images/console-analysis.png)

One card per agent. **Today there is one lead agent plus a deterministic verifier; the specialist
agents shown here (Windows, Memory, Correlation) are planned.** Each card shows the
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
every evidence row it cites really exists), remaining drafts, the **MITRE ATT&CK
techniques** covered, and the output files. Implemented today: `report.md`, `findings.json`,
`timeline.csv` (plus `activity_log.csv`, `activity_log.md`, `phase_logs.zip` and `custody.log`).
An IOC count and an `iocs.csv` export are **planned**.

### Findings with their evidence

![Finding with cited evidence](docs/images/console-finding.png)

Every finding links to the exact evidence it is based on: event ID, UTC time and `raw_ref` — the
source file and record number in the original evidence — so an analyst can check it in seconds.

### Timeline

![Merged timeline](docs/images/console-timeline.png)

All events from every source merged into one UTC timeline (event logs, prefetch, registry,
memory sources are planned), with host, user and the findings that cite each event.

## Current scope (milestone 1)

- Windows disk images (E01/EWF, raw/dd, VMDK, VHD/VHDX): hashing, Dissect artifact
  plugins, EVTX extraction, Hayabusa (Sigma) detections, lead agent, deterministic verifier, report.
- Linux disk images (detected OS linux, unix, proxmox or vyos), same containers: the `linux_disk`
  playbook runs Dissect's Linux plugins and copies key logs and configs out of the image
  (triage extraction); no Hayabusa. Disks of any other non-Windows OS are listed as `unsupported`.
- Loose logs, and logs inside zip / 7z / tar triage packages, are identified, grouped into log
  sources and parsed (see [Loose logs and log packages](#loose-logs-and-log-packages)).
- Every other input is still identified, hashed and listed in the report, but marked
  `unsupported`: a disk with another recognised non-Windows OS, memory images (planned) and pcap
  files (identified as kind `pcap`, no playbook yet, planned). Memory and network analysis,
  Eric Zimmerman tools, Volatility and Plaso do not exist yet. Encrypted volumes (BitLocker, LUKS)
  are flagged `encrypted`.
- A multi-agent team (lead, specialists, reviewer, independent votes, quality auditor) is available
  behind the `agent_mode: team` setting; the default is still the single lead agent.

## Install (Windows)

```powershell
.\install.ps1
```

This installs Python 3.12 via winget if missing, creates `.venv`, downloads the exact versions
from `requirements.lock` into `tools\.cache\pip` (pyproject.toml holds the compatible bounds),
installs them from there only and records each package (version, file, SHA-256, MD5) in the tools
lockfile. Then it runs `dfir doctor --fix`, which downloads the pinned Hayabusa release (v4.5.1,
checked against its pinned SHA-256 and kept in `tools\.cache\hayabusa`) and its rules into
`tools\hayabusa\`.

The executables live in the venv: `.venv\Scripts\dfir.exe` (activate with
`.venv\Scripts\Activate.ps1` or call it by full path).

```powershell
.\.venv\Scripts\dfir.exe doctor          # check dependencies (exit 1 if a required one fails)
.\.venv\Scripts\dfir.exe doctor --fix    # install whatever is missing, then re-check
```

`dfir doctor` also warns about missing Windows Defender exclusions (see
[Windows Defender exclusions](#windows-defender-exclusions)).

`install.ps1` (through `dfir doctor --fix`) also installs and verifies every analysis tool of the
tool registry; see [Analysis tools](#analysis-tools). Without internet, see
[Offline install](#offline-install).

### Model API key

The AI analysis stage needs credentials for a model provider (see
[Models and environment variables](#models-and-environment-variables)). Save the Anthropic key once:

```powershell
.\.venv\Scripts\dfir.exe keys set            # asks for the key (hidden input); default provider: anthropic
.\.venv\Scripts\dfir.exe keys status         # per provider: present or not, and where it comes from
.\.venv\Scripts\dfir.exe keys test           # one small real API call: does the provider accept it?
.\.venv\Scripts\dfir.exe keys delete         # remove the stored key
```

The key is stored in **Windows Credential Manager** (generic credential, service `dfir-agent`, one
entry per provider: `anthropic`, `openai_compat`). It is never written to case files, logs, the
activity log, custody records or reports, and no command prints it (not even a prefix, its length
or a hash). The console can set and delete it too (`/api/keys`).

If `dfir run` finds no key at all and is started from a terminal, it asks for one before intake
("press Enter to skip") and offers to save it in Credential Manager; answer `n` to use it for that
run only (held in memory). `--no-prompt`, or a run without a terminal (e.g. started from the
console), never asks.

**Alternative: environment variable.** `ANTHROPIC_API_KEY` (or `ANTHROPIC_AUTH_TOKEN`) still
works and takes precedence over the stored key:

```powershell
[Environment]::SetEnvironmentVariable('ANTHROPIC_API_KEY','<key>','User')   # then open a new terminal
```

On a system with no credential store (e.g. headless Linux without a keyring service), keys come
from environment variables only; `dfir doctor` and `dfir keys status` say so.

`dfir doctor` reports `model_credentials` per provider: `[OK] anthropic: credentials present
(Windows Credential Manager)` or `(environment variable)`, or a `[WARN]` when none is set. Without
credentials the pipeline still runs: `dfir run` says so before intake starts, records it in the
activity log, and skips only the AI analysis stage; the report lists "AI analysis skipped: no model
credentials". A key the provider rejects is reported as "AI analysis failed: the model provider
rejected the credentials (401)".

## Analysis tools

Every external analysis tool is an entry in the **tool registry**: the built-in entries ship in
`src/dfir/toolreg/builtin/*.yaml`, your own go in `config/tools/` (see
[Adding your own tool](#adding-your-own-tool)). `install.ps1`, `dfir doctor`, the pipeline and the
agents' `tool_run` all read it. Tools are installed under the tools root (`tools\` in the checkout,
or `tools_dir` in `config/settings.yaml`).

| Tool | What it is | Source | How it is verified |
|---|---|---|---|
| Hayabusa 4.5.1 + rules | Sigma detections on event logs | pinned GitHub release | archive SHA-256 pinned in `src/dfir/deps.py` |
| Eric Zimmerman tools: EvtxECmd, MFTECmd, PECmd, AmcacheParser, AppCompatCacheParser, RECmd, LECmd, JLECmd, SBECmd, RBCmd, SrumECmd, SQLECmd, WxTCmd, RecentFileCacheParser, bstrings, rla | artifact parsers (CSV output) | `https://download.ericzimmermanstools.com/net/<Tool>.zip` | Authenticode: every `.exe` must be `Valid` and signed by `ZimTech LLC` or `Eric R. Zimmerman` (no fixed hash: the tools are updated in place; the ETag is kept to skip unchanged downloads) |
| EZ GUIs: TimelineExplorer, RegistryExplorer, ShellBagsExplorer, JumpListExplorer, EZViewer, hasher | analyst viewers (never run by the pipeline) | same | Authenticode, as above |
| capa 10.0.0 | capabilities of an executable (ATT&CK / MBC); rules embedded | `mandiant/capa` release `capa-v10.0.0-windows.zip` | archive SHA-256 pinned in the registry |
| FLOSS 3.2.0 | decoded, stack and tight strings | `mandiant/flare-floss` release `floss-v3.2.0-windows.zip` | archive SHA-256 pinned |
| YARA Forge core rules (release 20261206) | the default `yara_scan` rule set | `YARAHQ/yara-forge` release asset `yara-forge-rules-core.zip` | archive SHA-256 pinned; each source repository's licence is inline in the rule file, and a `NOTICE.txt` is written next to it |
| YARA Forge extended rules (optional) | a larger rule set | `yara-forge-rules-extended.zip` | archive SHA-256 pinned |
| Neo23x0 signature-base (optional) | extra YARA rules | a pinned commit archive | archive SHA-256 pinned |
| yara-python 4.5.4 | the YARA engine | PyPI, pinned in `requirements.lock` | pip, exact version |

An archive that fails verification is never extracted, and the previous install is kept. Optional
entries are installed only with `--with-optional` (or when named with `--tools`).

**The lockfile.** Every installed tool is recorded in `<tools root>\tools-lock.json`: version,
source URL (or `local` for an offline archive), the archive's SHA-256 and MD5, the exe path and its
SHA-256 and MD5, how it was verified (`authenticode:<signer>` or `sha256`), the .NET runtime it
needs and whether it ran. `dfir doctor` compares the files on disk with it: an exe changed since
install shows `[HASH]`, a bad signature `[BAD-SIGNATURE]`, a missing runtime `[RUNTIME]`. A
registry tool never makes `dfir doctor` fail: the pipeline falls back to Dissect and the other
parsers, and the report records the limitation (`dfir run` prints one advisory line naming the
pipeline tools that fall back). Hayabusa has its own entry (exe SHA-256 and MD5, version, rules
fingerprint), and a `pip` section records every Python package of `requirements.lock` with its
version, file, SHA-256 and MD5 (`python -m dfir.toolreg.install --record-pip <folder>`, run by
`install.ps1`).

```text
[OK] pip: 86 packages recorded
[OK] tool:PECmd 2026.11.0.0
[MISSING] tool:WxTCmd: not installed: python -m dfir.toolreg.install --tools WxTCmd
[RUNTIME] tool:AmcacheParser 2026.11.0.0: needs .NET 10 runtime (Microsoft.NETCore.App 10.x): winget install Microsoft.DotNet.Runtime.10
[OPTIONAL] tool:yara-forge-extended 20261206: optional rule set, not installed
[WARN] dotnet: installed: Microsoft.NETCore.App 8, 9; tools need: Microsoft.NETCore.App 10 (AmcacheParser, SQLECmd, WxTCmd); missing: ...
```

### The `dfir tools` commands

```powershell
dfir tools list                                  # name, kind, version, status, agent/pipeline, origin
dfir tools update                                # install or update every tool (downloads)
dfir tools update --tools PECmd,capa             # only these (may name optional tools)
dfir tools update --with-optional --no-gui       # add the optional rule sets, skip the GUIs
dfir tools update --offline 'F:\dfir agent\tools'  # archives from a folder, never download
dfir tools update --adopt                        # record EZ tools already extracted under the tools root
dfir tools update --sync-maps                    # refresh EvtxECmd / SQLECmd / RECmd maps (--sync)
dfir tools update-ez                             # every Eric Zimmerman tool (alias of update --tools ...)
dfir tools bundle --out D:\dfir-bundle.zip       # one offline bundle (see below)
```

Each takes `--config DIR`. `dfir tools update` prints one line per tool and exits 1 only if a
requested tool ended `failed` or `rejected`.

### Offline install

```powershell
.\install.ps1 -Offline "F:\dfir agent\tools"
```

The folder holds the tool archives under their download names (`PECmd.zip`, `WxTCmd.zip`,
`capa-v10.0.0-windows.zip`, `yara-forge-rules-core.zip`, ...); other files in it are ignored. The
archives are verified exactly as downloads are. `-EzToolsZipDir` is an older name for `-Offline`;
a relative path is taken from the current folder. With `-Offline` nothing is downloaded for the
tools: a missing Hayabusa is taken only from the folder (`hayabusa-4.5.1-win-x64.zip`, or a
bundle's `hayabusa\`), checked against the same pinned SHA-256, and its rules from the folder's `rules\` or
`hayabusa\rules\` (a bundle has the latter).
Without a `wheels` folder the Python packages still come from PyPI.

**Bundles.** On a machine with internet, `dfir tools bundle --out D:\dfir-bundle.zip` writes one
zip with:

- `archives\`: the original archive of every installed tool (kept in `<tools root>\.cache\`). An EZ
  tool that was adopted rather than downloaded is zipped again from its installed folder and marked
  `rebuilt` (the installer re-checks every `.exe`'s signature). A SHA-256-pinned tool is only
  bundled from its original archive.
- `hayabusa\`: the pinned Hayabusa release zip (from `<tools root>\.cache\hayabusa`, downloaded and
  checked against its pin if it is not there yet) and `hayabusa\rules\`, the installed rules
  without `.git`.
- `wheels\`: `<tools root>\.cache\pip` when it holds every package of `requirements.lock` (what
  `install.ps1` downloaded), else `pip download -r requirements.lock --only-binary :all:` (with
  `--no-wheels`, none). A locked package with no wheel is bundled as its source archive, with
  setuptools to build it.
- `bundle-manifest.json`: SHA-256 and MD5 of every archive, the Hayabusa zip and every wheel, the
  rules fingerprint, the tool versions, what could not be bundled and why, the creation time and
  the dfir version.

`.\install.ps1 -Offline D:\dfir-bundle.zip` expands it under `tools\.bundle-<time>`, checks every
file in `wheels\` against the manifest (`python -m dfir.toolreg.bundle verify <folder>`: a file
that is not listed or whose SHA-256 differs stops the install before pip runs), then installs
everything from it with no network: Python packages, Hayabusa and its rules (copied, and checked
against the manifest's rules fingerprint) and every tool. A bundle holds only tools, rules and
wheels, never evidence or case data, and it cannot be written inside the dfir checkout (except its
untracked `tools\` folder).

### .NET runtimes

AmcacheParser, SQLECmd and WxTCmd are framework-dependent .NET 10 builds (they ship a
`.runtimeconfig.json`); the other EZ tools are self-contained. dfir never installs a runtime:
`dfir doctor` reads each installed tool's `.runtimeconfig.json`, prints a `dotnet` line (installed
runtimes, the majors the tools need, which are missing) and names the winget command.

| Runtime (framework) | winget id |
|---|---|
| .NET 10 runtime (`Microsoft.NETCore.App` 10) | `winget install Microsoft.DotNet.Runtime.10` |
| .NET desktop runtime (`Microsoft.WindowsDesktop.App` N), if a tool asks for it | `winget install Microsoft.DotNet.DesktopRuntime.N` |
| ASP.NET Core runtime (`Microsoft.AspNetCore.App` N), if a tool asks for it | `winget install Microsoft.DotNet.AspNetCore.N` |

### Which engine parses an artifact (`artifact_engine`)

`artifact_engine` in `config/settings.yaml` picks, per artifact, `ez` (the EZ tool, the default;
Dissect runs instead when the tool or its input is missing), `dissect` (Dissect only) or `both`.
The keys: `evtx`, `mft`, `usnjrnl`, `prefetch`, `amcache`, `shimcache`, `registry`, `lnk`,
`jumplist`, `shellbags`, `recyclebin`, `sru`, `browser`, `windows_timeline`, `recentfilecache`.

```yaml
artifact_engine:
  evtx: both        # EvtxECmd and Dissect
  registry: dissect
```

### KAPE

KAPE is optional and never downloaded by dfir: it needs a licence and registration. A KAPE (or
Velociraptor) triage zip is accepted as evidence as it is.

## Adding your own tool

Put a `*.yaml` file in `config/tools/` (or the folder named by `user_tools_dir`); these files are
not tracked by git. `config/tools/example-tool.yaml.disabled` is a starting point. A bad entry is
skipped and shown by `dfir doctor` as `[WARN] registry: <file>: <tool>: <reason>`; the other
entries still load. Install it with `dfir tools update --tools <name>` (or `install.ps1`).

One CSV-producing command-line tool that the pipeline runs on every case and that agents may call:

```yaml
tools:
  - name: my-csv-tool                  # unique, 1-64 of A-Z a-z 0-9 _ . -
    version: "1.0.0"                   # quote versions
    kind: cli                          # cli | gui | rules (pip is reserved for built-ins)
    description: Example parser that writes one CSV
    source:
      url: https://example.com/downloads/my-csv-tool-1.0.0.zip   # or github: {repo, tag, asset}
      sha256: "<the archive's SHA-256, 64 hex characters, in quotes>"
      # offline_name: my-csv-tool-1.0.0.zip   # file name looked up in an -Offline folder
    # authenticode: [Example Signer Ltd]  # instead of sha256, for signed cli/gui tools
    install:
      exe: my-csv-tool.exe             # a bare <name>.exe, found anywhere under the install folder
      # dir: my-csv-tool               # relative to the tools root (default: the name)
      # data_dirs: [Maps]              # folders that must exist next to the exe
    family: execution                  # eventlogs | execution | persistence | filesystem |
                                       # user_activity | browser | network | malware
    pipeline: true                     # the generic registry-tool step runs it on every case
    agent: true                        # agents may run it through tool_run
    agent_options:                     # extra options an agent may pass: int | token | text | bool
      since: {flag: --since, kind: token}
    run:
      args: ["--in", "{input}", "--csv", "{out_dir}/{name}.csv"]
      input_flag_mode: each_file       # dir | file | each_file
      inputs: ["Windows/Prefetch/*.pf"]  # globs relative to a drive root in 02_extracted
      timeout_s: 600
    output:
      format: csv                      # csv | json | jsonl | raw (keep the files only)
      glob: "*.csv"
      artifact: my_csv_tool
      ts: [Timestamp]                  # timestamp columns; the first non-empty one wins
      fields:                          # row field -> column name, a {Column} template, or null
        process: ExecutableName
        object_path: SourceFile
        message: "{ExecutableName} ran"
```

**Verification rules.** Every entry must be verifiable, or it is rejected when the registry loads:

- `source.sha256`: the archive's SHA-256, checked before anything is extracted; or
- `authenticode` (cli/gui only): the accepted signer names. Every `.exe` in the archive must have
  Authenticode status `Valid` and a signer certificate CN in the list.
- A `rules` entry (a YARA rule set, with `install.rules_glob`) always needs `sha256`: Authenticode
  covers only `.exe` files.
- Archives are extracted safely: no absolute paths, `..`, drive letters, `:` streams or device
  names; size and member-count caps.

**Placeholder rules.** `run.args` is a list: one argv item per list item, and no shell is ever
used. The only placeholders are `{input}`, `{input_dir}`, `{out_dir}`, `{out_file}`, `{name}` and
`{exe_dir}`; any other `{...}` or an unmatched brace rejects the entry, and so do the characters
`& | < > ^ % !` and backticks. `install.dir` and `install.exe` cannot contain `..`, drive letters
or path separators beyond `/` in `dir`.

**`agent: true`** lets agents call the tool through `tool_run` (allowlisted by name from the
registry). It needs `kind: cli` and a `run` block; an agent can only add the options listed in
`agent_options`, each checked against its kind. `pipeline: true` also needs an `output` block.
The `ez:` block is reserved for the built-in Eric Zimmerman entries.

## Run

```powershell
# one image, saved to a case folder of your choice
.\.venv\Scripts\dfir.exe run --case-dir D:\Cases\ws01-intrusion D:\evidence\WS01.E01

# a directory of evidence plus an analyst brief (markdown; it drives the investigation)
.\.venv\Scripts\dfir.exe run --case-dir D:\Cases\ws01-intrusion --brief .\brief.md --investigator "A. Analyst" D:\evidence\

# shorthand: <cases-dir>\<case>, with a custom config
.\.venv\Scripts\dfir.exe run --case c1 --cases-dir E:\cases --config .\config D:\evidence\
```

- `--case-dir` — the case folder itself (created if missing). **Required for unattended runs**
  (no terminal, scheduled tasks): without it a non-interactive run exits 2. `--case` +
  `--cases-dir` is a shorthand for `<cases-dir>\<case>`. `--case` without `--cases-dir` uses
  `cases_root` from settings, which defaults to `dfir-cases` next to this repository (the repo's
  parent folder), **not** `.\cases` as in earlier versions.
- In an interactive terminal, with no location given, the run asks for the case name, then
  `Where should this case be saved?` (suggested from `cases_root` in settings), then the
  investigator (optional).
- `--investigator` — recorded in `case.json` and `CASE_README.md`.
- The folder is checked before anything is written: it must not be inside (or contain) the
  evidence, should not be inside this repository, must be writable and have free space, and an
  existing non-empty folder must already be a dfir case. **Cases created with the old layout are
  refused** (exit 2); they are not migrated.
- `--config` — directory with `settings.yaml` and `models.yaml`; defaults to the repo's `config\`
  (falls back to `.\config`).
- Progress goes to stderr; stdout prints the report path. Exit code 0 whenever a report was
  written, even if some processing failed (failures are listed under *Limitations*).

## Loose logs and log packages

Log files are treated like evidence: each file is identified by content (UTF-8, UTF-16, cp1252,
gzip), scored against the YAML log profiles and grouped into a **log source**. A source keeps its
`E00n` id but gets a label starting with `L` (`L001_zscaler-nss-web-csv`); rotated files of one
feed join the same source, also when an older file turns up in a later run. Rows are parsed into
the case store and exported to `03_parsed\<label>\<category>\`.

**Supported log types** (built-in profiles): CrowdStrike FDR, detections and Event Search exports,
Zscaler NSS (CSV and JSON) and ZIA exports, Linux `auth.log`/`secure`, syslog (RFC 3164 and 5424),
Apache/nginx combined, IIS W3C, Windows Firewall, CEF, LEEF, AWS CloudTrail, Sysinternals Autoruns
CSV, FTK Imager file listings and Windows EVTX (parsed, and run through Hayabusa). Anything else
is read with a generic text, CSV or JSON-lines profile. A score of 0.80 or more is *identified*,
0.50 to 0.79 *tentative* (parsed, plus a confirmation question), below 0.50 *unknown* (parsed
generically, plus a question). Text that is not a log (a README) is listed in the register as a
`text_document` and never parsed or asked about. The host comes from the log itself, or the file
name (`autorunsc-DC01.csv`); a source without one raises a question.

**Archives.** zip, 7z, tar and tar.gz packages are unpacked into `02_extracted` (path traversal,
links, size and ratio bombs are refused) and the logs inside are identified like loose ones, so a
Velociraptor or KAPE triage zip works as is. 7z needs `7z.exe` (`tools.7z` in settings). A password
protected archive raises a question; answer it with `dfir answer`. The password is held in a
one-time file, never written to logs, and deleted after use. Note that 7-Zip receives it on its
command line, so it is visible in the process list while an archive is being unpacked.

**Hints.** Tell the tool what it cannot see, on the command line or in `config\log_hints.yaml`
(the flags win). Keys are substrings of the input-relative path (`<input folder>/<path below>`),
case-insensitive, `\` and `/` alike, longest match wins:

```powershell
.\.venv\Scripts\dfir.exe run --case-dir D:\Cases\c1 `
  --log-hint "export/zscaler=zscaler_nss_web_csv" `
  --log-tz "web01/var/log=+05:30" --log-year "web01/var/log=2020" D:\evidence\
```

`--log-hint` names a profile, `--log-tz` a timezone (`UTC`, `+HH:MM` or an IANA name) for
timestamps without one, `--log-year` the year for year-less syslog times. Hints are saved in
`case.json` and apply to later runs. Without a timezone, naive timestamps are read as UTC and the
register says `tz: assumed UTC`. A profile hint applies when a source is first identified; once a
source exists, only an *answer* changes its profile.

**Custom profiles.** Put a profile (same YAML format as `src\dfir\logs\profile_data\`) in
`config\log_profiles\` (or `log_profiles_dir` in settings); a file with a built-in's name replaces
it. Problems in a profile file are reported, never fatal.

**Questions.** Nothing blocks on a question: every source is parsed with its best guess. Open
questions (unknown or tentative log type, timezone, year, host, archive password) are written to
`QUESTIONS.md` in the case folder and listed in `CASE_README.md`:

```powershell
.\.venv\Scripts\dfir.exe answer --case-dir D:\Cases\c1 Q1 apache_combined
.\.venv\Scripts\dfir.exe answer --case-dir D:\Cases\c1 --tz Q2 -05:00
```

An answer is saved in the case, always beats re-scoring and is picked up by the next run, or by
the one in progress. The source is re-parsed once.

**Acquisition verification.** An FTK Imager or ewfacquire log next to an image is matched to it
(by the segment list or the file name), copied to `01_evidence\acquisition\<label>\` and compared
with the hash of the image *content* (decompressed EWF stream, or the raw or split `.001` image
read as one), never with the hash of the container files. The register column
`acquisition_match` is `match`, `mismatch`, `not comparable`, `pending` or `no log`; a mismatch is
a report limitation and a custody record. Reading a large image takes a while; set
`media_hash: off` in `settings.yaml` to skip it. An FTK file listing (CSV) is parsed as a log
source and compared with the files extracted from the image. A log or listing that matches no
image in the case stays in the register as `unsupported` (listings are still parsed).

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
| `ANTHROPIC_API_KEY` (or `ANTHROPIC_AUTH_TOKEN`) | Anthropic models (alternative to `dfir keys set anthropic`) |
| `DFIR_ALT_MODEL`, `DFIR_ALT_BASE_URL`, `DFIR_ALT_API_KEY` | optional OpenAI-compatible fallback model (the key can be stored instead with `dfir keys set openai_compat`) |

An API key is looked up in the environment variable first, then in Windows Credential Manager.

`config\settings.yaml` only carries overrides: worker count and tool paths are active, and every
other key is commented out with its default value (the defaults live in `src\dfir\settings.py`).
Keys include the Dissect plugin groups, row/output caps, `loader_memory_limit` (default 8GB), the
agent step budget and the default per-step timeout (playbook steps may override it; hashing has no
timeout).

## Windows Defender exclusions

Windows Defender real-time protection can quarantine or delete files that tools write during a
run, for example the Hayabusa detection CSV or parsed PowerShell logs that contain attack strings.
The step then fails or loses its output, and the report lists it as an antivirus limitation.
Exclude the folders `dfir` writes to and runs tools from. This changes a security setting, so `dfir`
never does it for you; run it yourself in an **elevated** (administrator) PowerShell, with your own
paths. The defaults are the cases root (`<repo parent>\dfir-cases`, or `cases_root` in settings)
and the tools folder (`<repo>\tools`):

```powershell
Add-MpPreference -ExclusionPath 'F:\dfir-cases', 'F:\dfir agent\tools'
```

`dfir doctor` checks this: when real-time protection is on and the cases root or tools folder is
not excluded, it prints a warning with this command filled in with your real paths. For the tools
it names the common parent folder of the configured tools (by default `<repo>\tools\hayabusa`);
excluding `<repo>\tools` covers it. Off Windows the check is skipped. It only reads
the Defender settings (reading exclusions needs an administrator PowerShell, otherwise the check
says it could not read them); it never changes them. If you keep a case folder elsewhere (`--case-dir`),
exclude that folder too.

## Outputs (the case folder)

```
<case folder>\
  CASE_README.md              index: case, status per phase, evidence list, where things are,
                              open questions; rewritten at every phase end
  case.json                   case name, created (UTC), tool version, layout 2, investigator, inputs
  00_brief\brief.md
  01_evidence\
    evidence_register.csv     id, label, host, kind, paths, size, sha256, md5, status, notes
    custody.log               append-only chain of custody; each line links to its activity record
  02_extracted\<label>\       files extracted from the image, original paths kept, with _index.csv
  03_parsed\<label>\<category>\<artifact>.csv    parsed artifacts; 03_parsed\_index.csv lists them
  04_detections\<label>\hayabusa.csv             detection-tool results
  05_timeline\super-timeline.csv, by-host\<host>.csv
  06_analysis\agents\         agent transcripts (lead.jsonl)
  07_reports\
    final\report.md, findings.json, timeline.csv,
          activity_log.csv, activity_log.md, phase_logs.zip
  logs\
    activity.jsonl            activity log: one line per action across every run (start/end UTC,
                              phase, tool or agent and version, command, inputs, every output file
                              with path, format, size, SHA-256, row count)
    1-identification\ ... 5-reporting\   per-phase logs (phase.log, phase.jsonl);
                              3-examination\tools\ holds each tool's console output,
                              4-analysis\agents\ each agent's reasoning log
  _system\case.duckdb, manifest.json, state\, work\, tmp\
                              tool scratch and resume state; state\run.lock marks a running case;
                              tmp\ is scratch (loader spill), safe to delete when no run is active
```

`03_parsed` CSVs hold the raw parsed values; the CSVs in `04_detections`, `05_timeline` and
`07_reports` escape cells that start with `=`, `+`, `-` or `@` so a spreadsheet does not run them
as formulas. Treat any such cell in `03_parsed` as text. The super-timeline leaves out events that
`04_detections` already shows. Host names are normalised to an uppercase short name (the original
is kept in the row's `extra.host_raw`). Extraction and the hashes of the extracted copies handle
paths longer than 260 characters; some tools that read those copies may still need Windows long
paths enabled (`LongPathsEnabled`).

Every evidence item gets a stable label used in folder names (`E001_<hostname>` for disk images,
then letter prefixes by kind); a label is fixed once written to the evidence register.

## Re-running a case

Running `dfir run` again with the same `--case-dir` (or `--case`) resumes: **done and partial
steps are reused (not repeated) and failed steps are retried.** A step that timed out keeps the
complete rows it had written and is `partial`; a step that finished but whose rows were not yet
loaded is loaded from its `rows.jsonl` instead of being run again (only if that file still has the
SHA-256 recorded when the step finished; otherwise the step runs again). A reused step whose
output file has gone missing or changed size since it was written (antivirus quarantine, see
[Windows Defender exclusions](#windows-defender-exclusions)) runs again, so after adding the
exclusions just run `dfir run` again. Dissect now runs as parallel
plugin-group steps (`dissect_plugin_groups` in settings); a case from before that change runs
Dissect once more, because the step ids changed from `dissect_windows` to `dissect_<group>`, and its
old rows are removed.

**One run at a time.** A running case holds `_system\state\run.lock`; a second `dfir run` on the
same case exits 2. A lock left by a dead process is taken over. A lock written by another computer
counts as stale, so a case folder on a network share used from two machines at once is **not
protected**: do not do that. Manifest saves are atomic.

**Evidence that moved.** Evidence keeps its id and label when moved (same file name and content):
the file at the new path must have the same name and size, and the same sha256 when it was hashed.
A renamed file, or one whose sha256 no longer matches, is treated as new and the old item is
marked `missing`.

If an evidence file changed (size or modification time), its hashes
are cleared, a custody `evidence_changed` record is written and it is re-hashed and re-parsed.
Findings from earlier runs are kept and re-verified against the current data; the lead is
shown them and told not to record them again. If nothing changed since a lead run that
finished normally, the lead is skipped and its previous summary reused.

At the end of a run, every evidence file is re-hashed and compared with its intake hash
(`reverify_evidence: auto`, the default; `off` skips it), and a custody anchor (a hash of the custody
log) is recorded. Check a case's custody log at any time; it is read-only and exits 1 on failure:

```powershell
.\.venv\Scripts\dfir.exe verify-custody --case-dir D:\Cases\ws01-intrusion
```

It prints `ok`, `chained`, `first_bad_line` and any `problems` (line and reason) for the hash chain,
then checks the whole file against the last anchor in `logs\activity.jsonl` (`match`, `MISMATCH` or
`TRUNCATED`; no anchor is reported for a case that predates it or whose run did not finish).

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
