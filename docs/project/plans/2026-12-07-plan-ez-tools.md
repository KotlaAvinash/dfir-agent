# EZ Tools + Tool Registry Milestone Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A single command installs every analysis tool (Python deps, Hayabusa, all Eric Zimmerman tools, YARA and the YARA Forge rules, capa, FLOSS), verifies it and records it in a lockfile. The tools are described by a declarative registry that users can extend. Specifically:
- EZ tools become the main Windows parsers, one pipeline step each, with normalised rows.
- A generic registry-tool step and a YARA scan step produce rows and detections.
- One guarded agent tool, `tool_run`, plus skills give the agents access to the tools.
- The console shows all of it.

**Architecture:**
- A **tool registry** (`src/dfir/toolreg/`) loads YAML entries: built-ins as package data in `src/dfir/toolreg/builtin/*.yaml`, and user additions from `config/tools/*.yaml`. Each entry says:
  - how to fetch and verify the tool (a pinned sha256, or Authenticode signers);
  - where to install it;
  - how to run it;
  - how to map its output to rows;
  - whether agents may call it.
- The following all read the registry:
  - the installer, the lockfile (`tools/tools-lock.json`), doctor and `install.ps1`;
  - the EZ catalog (a typed view of the EZ entries);
  - the pipeline: dedicated EZ steps, a generic `registry_tool` step and `yara_scan`;
  - `tool_run`;
  - the console.
- EZ steps run one external process each, with a Dissect fallback in-process. An engine rule keeps Dissect groups from duplicating EZ-owned artifacts.
- Raw tool outputs stay in the case for the analyst. Streamed JSONL rows go through the existing deterministic loader.

**Tech Stack:**
- Python 3.12 with stdlib, psutil, dissect.target, duckdb, and new **yara-python 4.5.4** (bundles libyara).
- PowerShell `Get-AuthenticodeSignature`.
- The React/TS console with vitest.

**Spec:** `docs/design/2026-12-07-ez-tools-design.md` (local only), plus the **Scope update** section below, which is the user's later request and binds where it differs. Read both.

**Worktree:** `<worktree>`, branch `claude/ez-tools-75894f`. Execution order: Tasks 1–9, then 12, then 10–11.

**How to test:**
- Python: `$env:PYTHONPATH="<worktree>\src"; & "<repo>\.venv\Scripts\python.exe" -m pytest -q <paths>`. The venv's editable install points at the main checkout, so PYTHONPATH is mandatory.
- Console: `cd console; npx vitest run`.
- The full suite takes about 6 minutes. Run your task's test files plus anything you touched, and run the full suite once before committing.

## Scope update (user, 2026-12-08)

1. **Paths.**
   - The user's EZ zips are now `<repo>\tools\*.zip`. The folder `<repo>\eztools\` no longer exists.
   - The extracted, verified tools are at `<repo>\tools\eztools\<Tool>\`.
   - The offline example is `install.ps1 -Offline "<repo>\tools"`.
   - Ignore the non-EZ files in that folder (plaso, volatility3, the velociraptor msi, `*.crdownload`).
2. **One-command install of every analysis tool.** `install.ps1` sets up and verifies all of these, recording each in a tools lockfile with version, sha256 and md5:
   - pip deps;
   - Hayabusa (pinned, as today);
   - all EZ tools;
   - yara-python;
   - the YARA Forge rules (pinned release + sha256, with their licence notices);
   - capa and FLOSS (pinned official Windows release zips + sha256).

   Neo23x0/signature-base is an optional extra rule set. Volatility 3 and dpkt/scapy belong to another branch: leave a registry hook (`kind: pip` entries) and do not add them.

   Support `-Offline <folder>`. `dfir tools bundle` builds one offline bundle zip of all tools, wheels and a manifest. Never commit binaries.
3. **Custom tools.** A declarative registry: built-ins plus a user folder. Each entry has name, version, download url + sha256 or an expected Authenticode signer, install path, argument template, input globs, output mapping (CSV/JSON/JSONL → common row shape, or raw only), and whether agents may call it.
   - install.ps1, doctor, the pipeline (a generic registry-tool step) and the agent tool all read it.
   - EZ tools are expressed through it.
   - The README documents how to add a tool.
4. **Analysis use.**
   - A `yara_scan` step over the files in `02_extracted`. Matches become detections, with rule name, tags and file path, cited to the file hash.
   - `ez_run` is generalised into **`tool_run`**, allowlisted from the registry. capa and FLOSS are agent-callable, for the Malware Analyst, Examiner and specialists.
   - Skills cover reading capa output (ATT&CK/MBC) and FLOSS output (decoded/stack strings).
   - The console shows YARA hits, and its tool cards include the new tools.

## Pinned facts (verified 2026-12-08)

- **EZ tools:** `https://download.ericzimmermanstools.com/net/<Tool>.zip`, with request header `User-Agent: dfir-install`. No pinned hash: verify by Authenticode, Status `Valid`, signer certificate CN exactly `ZimTech LLC` or `Eric R. Zimmerman`. Send `If-None-Match` with the stored ETag.
  - AmcacheParser, SQLECmd and WxTCmd are framework-dependent `net10.0` builds. They need the .NET 10 runtime; this machine has only 8 and 9.
- **YARA Forge:** release `20261206` of YARAHQ/yara-forge.
  - Asset `yara-forge-rules-core.zip`, sha256 `edcf7089d95c724bd878dd67f8465989ef081757ccf521e7138db6ec0fabd871`. It contains the single file `packages/core/yara-rules-core.yar` (5074 rules), with the licence of each source repository inline in comments.
  - The optional `extended` package is `yara-forge-rules-extended.zip`, sha256 `ed514270a34a3f17185de6a3df59ea53a5ea813b93b19a368996db5c1bb75c0b`.
  - URL form: `https://github.com/YARAHQ/yara-forge/releases/download/20261206/<asset>`.
- **capa:** mandiant/capa `v10.0.0`, `capa-v10.0.0-windows.zip`, sha256 `8712991044321dbb2a5b0d60f7a5327a50c9c30a295e7ddb5c1088cb17fb59df`. The standalone exe embeds its default rules.
- **FLOSS:** mandiant/flare-floss `v3.2.0`, `floss-v3.2.0-windows.zip`, sha256 `c0c73bb99d043fedd8e913038b65d1591fd6308cd938d8a91df87b733b369af5`.
- **yara-python:** 4.5.4, with a cp312 win_amd64 wheel on PyPI. Bound it as `yara-python>=4.5.4,<4.6`.
- **signature-base (optional, `optional: true`):** pin a commit archive `https://github.com/Neo23x0/signature-base/archive/<commit>.zip`. The implementer picks the current master commit with `gh api repos/Neo23x0/signature-base/commits/master --jq .sha`, downloads the archive once, and records its sha256 in the YAML.

## Global Constraints

- **HARD RULE (2026-12-08): no credential-shaped literals in source, tests, fixtures or examples.** That means no passwords, API keys or tokens, `Authorization: Basic <base64>`, PEM private keys, or connection strings with passwords. Build any fake value a test needs at runtime from low-entropy parts. Grep the branch for credential-shaped strings before the final report.

- Never commit evidence, case folders, `docs/plans/`, `docs/design/*.md`, `tools/` or `eztools/`, or any binary, zip, wheel or rule file downloaded from the internet. Never put real evidence values in tests; tests use synthetic data and fake tool executables.
- MD5 and SHA-256 for every recorded file: use `dfir.activity.describe_file` / `declare_file`, which fill both. The lockfile records both for every archive and exe.
- Edit files with the Edit/Write tools only. Shell heredocs and sed corrupt bytes on this machine.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Commit on the branch only: no push, no merge, no PR.
- Every new Python dependency needs:
  - a bounded range in `pyproject.toml`;
  - an entry in `src/dfir/deps.py` PINS and the deps registry;
  - an exact line in `requirements.lock`.

  Only `yara-python>=4.5.4,<4.6` is added.
- A failure anywhere becomes a limitation (a note, or a step status `partial`/`failed`/`skipped`), never an abort.
- Verification rule for every downloaded tool:
  - If the registry entry has `authenticode` signers, every `.exe` in it must be Status `Valid` with a signer CN in that list.
  - Otherwise the archive sha256 must equal the pinned `source.sha256`.
  - An entry with neither is invalid. User entries are rejected at load, with a problem message.
- Do not silently install system components such as the .NET runtime; print the exact command. KAPE is never downloaded; document it as optional (licence/registration).
- Parsers follow the `dfir.pipeline.base` contract:
  - picklable, registered with `@register`;
  - write only under `ctx.work_dir`, `ctx.extract_dir` and (new) `ctx.parsed_dir`;
  - write rows incrementally to `ctx.work_dir/"rows.jsonl"`, flushed at least every second;
  - provide `describe()`.
- Local real tools are only for the smoke check, never copied into git: `<repo>\tools\eztools\` and the zips in `<repo>\tools\`.

## Review Focus

1. **Paths with spaces or long components.** The worktree and case paths contain spaces (`<repo>\...`). Every argv is a list (never a shell string), every path is absolute, and the tests' fake tools live under a `tmp_path` sub-folder with a space in its name. Owners: Tasks 2, 5, 8 and 12.
2. **A tool that is present but cannot run** (missing .NET runtime, exe changed since install, archive hash mismatch). The step falls back (EZ → Dissect) or records a limitation, doctor prints the exact fix, and nothing aborts. Owners: Tasks 2, 3, 5 and 12.
3. **A tool that exits non-zero, times out or writes truncated output.** The process tree is killed, rows already produced are kept, the step is `partial` and the log tail is in the note. Owners: Tasks 5 and 12.
4. **Hostile tool output** (CSV with embedded newlines and quotes, BOM, a 1 MB field, invalid UTF-8, formula-looking values; JSON with unexpected types). Rows are produced, `raw_ref` points at the record, and raw values are not altered. Owners: Task 5 (the generic reader), the Task 6/7 mappers and Task 12.
5. **Injection** through `tool_run`, the console `open` endpoint and user registry entries: `..`, absolute paths outside the case, UNC, `\\?\`, `file:stream` ADS, values starting with `-`, NUL, junctions out of the case, and registry `args` templates containing shell metacharacters or unknown placeholders. All are rejected, and nothing is launched. Owners: Tasks 1, 8 and 10.

---

### Task 1: Tool registry, EZ catalog view, engine selection, settings

**Files:**
- Create:
  - `src/dfir/toolreg/__init__.py` and `src/dfir/toolreg/registry.py`;
  - `src/dfir/toolreg/builtin/eztools.yaml` (every EZ CLI and GUI tool), `src/dfir/toolreg/builtin/malware.yaml` (capa, floss), `src/dfir/toolreg/builtin/yara.yaml` (yara-forge-core default; yara-forge-extended and signature-base `optional: true`);
  - `src/dfir/eztools/__init__.py` and `src/dfir/eztools/catalog.py`;
  - `config/tools/README.md`, plus `config/tools/example-tool.yaml.disabled` (a commented example of a user CSV tool).
- Modify:
  - `pyproject.toml`: package data for `dfir.toolreg.builtin/*.yaml`. Follow how other package data such as prompts and skills is included.
  - `.gitignore`: add `config/tools/*.yaml` (user additions stay local; the README and the example stay tracked).
  - `src/dfir/settings.py`, `config/settings.yaml`.
- Test: `tests/toolreg/__init__.py`, `tests/toolreg/test_registry.py`, `tests/eztools/__init__.py`, `tests/eztools/test_catalog.py`, `tests/test_settings.py` (append)

**Registry YAML schema.** Each file holds `tools: [ … ]`; each item is an entry.

```yaml
- name: PECmd                     # unique, [A-Za-z0-9_.-]{1,64}
  version: "2026.11"              # informational for authenticode tools; the pinned version otherwise
  kind: cli                       # cli | gui | rules | pip
  description: Prefetch parser
  source:
    url: https://download.ericzimmermanstools.com/net/PECmd.zip     # or github: {repo, tag, asset}
    sha256: null                  # pinned archive hash; required unless authenticode is set
    offline_name: PECmd.zip       # default: basename of the URL / asset
  authenticode: [ZimTech LLC, Eric R. Zimmerman]
  install:
    dir: eztools/PECmd            # relative to the tools root; default: <name>
    exe: PECmd.exe                # found recursively, case-insensitive (cli/gui)
    data_dirs: []                 # must exist next to the exe, e.g. [Maps]
    rules_glob: null              # kind rules: e.g. "**/*.yar"
  optional: false                 # installed only with --with-optional
  family: execution               # console grouping (eventlogs|execution|persistence|filesystem|user_activity|browser|network|malware)
  pipeline: false                 # true: the generic registry_tool step runs it (needs run + output)
  agent: true                     # tool_run may call it
  agent_options:                  # option name -> {flag, kind}; kind int|token|text|bool|batch
    {}
  run:                            # how to run it (pipeline and tool_run)
    args: ["-d", "{input_dir}", "--csv", "{out_dir}", "--csvf", "{name}.csv", "-q"]
    input_flag_mode: dir          # dir | file | each_file: what {input}/{input_dir} receive
    inputs: ["Windows/Prefetch/*.pf"]   # globs relative to a drive root in 02_extracted
    stdout: null                  # file name in {out_dir} that receives stdout (capa: capa.json)
    timeout_s: null
  output:                         # how rows are made (generic step); omit = raw only
    format: csv                   # csv | json | jsonl | raw
    glob: "*.csv"
    records: null                 # json: dotted path to the record list
    artifact: example             # artifact name of the rows
    ts: [LastRun]                 # candidate timestamp columns, first non-empty wins
    fields: {process: ExecutableName, object_path: SourceFilename, user: null, message: "{ExecutableName} ran"}
  ez:                             # EZ extension (EZ entries only)
    step: ez_pecmd
    engine_keys: {prefetch: {dissect_prefixes: [prefetch], fallback: [prefetch]}}
    gui_opens: []                 # gui only: lower-case file-name patterns it may open
  package: null                   # kind pip: requirement (e.g. "volatility3>=2.26,<3"); hook for other branches
  module: null                    # kind pip: import name checked by doctor
```

**Placeholders in `run.args`:**
- Allowed: `{input}`, `{input_dir}`, `{out_dir}`, `{out_file}`, `{name}`, `{exe_dir}`.
- Each placeholder is only ever substituted into its own argv item. Literal text around it inside one item is allowed (e.g. `{name}.csv`, `--out={out_dir}`).
- Loading rejects: any other `{…}`; NUL; any of the characters `&|<>^%!` and backticks (`` ` ``); args not all strings.

**Interfaces — Produces:**

```python
# toolreg/registry.py
@dataclass(frozen=True)
class ToolEntry:   # fields exactly as the YAML keys above (nested mappings as frozen dataclasses
                   # Source, Install, RunSpec, OutputSpec; ez kept as a read-only dict); plus origin: str
                   # ("builtin:eztools.yaml" | "user:<file>")
    ...
    def archive_url(self) -> str | None      # url, or https://github.com/<repo>/releases/download/<tag>/<asset>
@dataclass
class Registry:
    entries: dict[str, ToolEntry]     # insertion order: built-in files sorted by name, then user files
    problems: list[str]               # rejected user entries/files with the reason
    def get(self, name: str) -> ToolEntry | None
    def of_kind(self, *kinds: str) -> list[ToolEntry]
    def pipeline_tools(self) -> list[ToolEntry]
    def agent_tools(self) -> list[ToolEntry]
def load_registry(settings=None, *, builtin_dir: Path | None = None, user_dir: Path | None = None) -> Registry
    # built-in problems raise ValueError (a bug in the package); user problems are collected, entry skipped.
    # A user entry whose name equals a built-in is rejected ("name already used by a built-in tool").
    # Cached by (dirs, file names, mtimes).
def tools_root(settings) -> Path      # settings.tools_dir, else <repo root>/tools (dfir.case_folder.repo_root), else cwd/tools
def check_entry(raw: dict, origin: str) -> ToolEntry   # raises ValueError("<origin>: <name>: <reason>")

# eztools/catalog.py  (typed view; values come from the registry's EZ entries)
@dataclass(frozen=True)
class EzTool:
    name: str; exe: str; kind: str; step: str | None; engine_keys: tuple[str, ...]; family: str | None
    inputs: tuple[str, ...]; data_dirs: tuple[str, ...]; gui_opens: tuple[str, ...]; install_dir: str
TOOLS: dict[str, EzTool]                      # built-in EZ entries (ez block present or install.dir under eztools/)
def cli_tools() -> list[EzTool]; def gui_tools() -> list[EzTool]
def tool_for_step(step_id: str) -> EzTool | None
ENGINE_KEYS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]]   # key -> (tool name, dissect prefixes, fallback plugins)
DEFAULT_ARTIFACT_ENGINE: dict[str, str]; ENGINES = ("ez", "dissect", "both")
def check_artifact_engine(value) -> dict[str, str]
def engine_for(key: str, settings) -> str
def engine_key_for_plugin(plugin: str) -> str | None     # exact match or plugin.startswith(prefix + ".")
def family_for_key(key: str) -> str
```

**EZ entries.** Encode this table in `eztools.yaml`. Confirm each fallback plugin name against dissect 3.22 in the venv (`<repo>\.venv\Lib\site-packages\dissect\target\plugins\`); drop names that do not exist and say so in the commit message.

| Tool | step | engine keys | family | inputs | dissect prefixes | fallback plugins |
|---|---|---|---|---|---|---|
| EvtxECmd (data_dirs Maps) | ez_evtxecmd | evtx | eventlogs | Windows/System32/winevt/Logs/*.evtx | evtx (exact) | evtx |
| MFTECmd | ez_mftecmd | mft, usnjrnl | filesystem | $MFT ; $Extend/$J | mft ; usnjrnl | mft.records ; usnjrnl |
| PECmd | ez_pecmd | prefetch | execution | Windows/Prefetch/*.pf | prefetch | prefetch |
| AmcacheParser | ez_amcacheparser | amcache | execution | Windows/AppCompat/Programs/Amcache.hve | amcache | amcache.applications, amcache.application_files |
| AppCompatCacheParser | ez_appcompatcacheparser | shimcache | execution | Windows/System32/config/SYSTEM | shimcache | shimcache |
| RECmd (data_dirs BatchExamples) | ez_recmd | registry | persistence | Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}, Users/*/NTUSER.DAT, Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat | runkeys, services, userassist, bam, mru | runkeys, services, userassist, bam |
| LECmd | ez_lecmd | lnk | user_activity | **/*.lnk | lnk | lnk |
| JLECmd | ez_jlecmd | jumplist | user_activity | Users/*/AppData/Roaming/Microsoft/Windows/Recent/{AutomaticDestinations,CustomDestinations}/* | jumplist | (none) |
| SBECmd | ez_sbecmd | shellbags | user_activity | Users/*/NTUSER.DAT, Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat | shellbags | shellbags |
| RBCmd | ez_rbcmd | recyclebin | filesystem | $Recycle.Bin/*/$I* | recyclebin | recyclebin |
| SrumECmd | ez_srumecmd | sru | network | Windows/System32/sru/SRUDB.dat | sru | sru.application, sru.network_data, sru.network_connectivity |
| SQLECmd (data_dirs Maps) | ez_sqlecmd | browser | browser | Users/*/AppData/Local/Google/Chrome/User Data/*/History, Users/*/AppData/Local/Microsoft/Edge/User Data/*/History, Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite | browser | browser.history |
| WxTCmd | ez_wxtcmd | windows_timeline | user_activity | Users/*/AppData/Local/ConnectedDevicesPlatform/*/ActivitiesCache.db | activitiescache | activitiescache |
| RecentFileCacheParser | ez_recentfilecacheparser | recentfilecache | execution | Windows/AppCompat/Programs/RecentFileCache.bcf | recentfilecache | recentfilecache |

**Agent-callable tools without a step:**
- bstrings (cli, `agent: true`), with agent_options `min_length -m int`, `string --ls text`, `regex --lr token`, `quiet -q bool`. run args: `-f {input} -o {out_dir}/bstrings.txt`.
- rla (cli, `agent: true`). run args: `-f {input} --out {out_dir}`.

**EZ tools with `agent: true` and their agent_options:**
- every step tool above;
- RECmd: `key --kn text`, `value --vn text`, `batch --bn batch`, `recover --recover bool`;
- EvtxECmd: `include_ids --inc token`, `exclude_ids --exc token`.

**GUIs** (kind gui, `agent: false`): `hasher` (no gui_opens), plus:
- TimelineExplorer: `*.csv`, `*.tsv`, `*.xlsx`;
- RegistryExplorer: `system`, `software`, `sam`, `security`, `default`, `ntuser.dat`, `usrclass.dat`, `amcache.hve`, `*.hve`;
- ShellBagsExplorer: `ntuser.dat`, `usrclass.dat`;
- JumpListExplorer: `*.automaticdestinations-ms`, `*.customdestinations-ms`;
- EZViewer: `*.txt`, `*.csv`, `*.log`, `*.json`, `*.md`, `*.pdf`, `*.docx`, `*.xlsx`.

**`malware.yaml`** (both `agent: true`, `family: malware`):
- **capa:**
  - github `{repo: mandiant/capa, tag: v10.0.0, asset: capa-v10.0.0-windows.zip}`, sha256 as in Pinned facts, exe `capa.exe`;
  - run args `["-j", "{input}"]` with `stdout: capa.json`, input_flag_mode file;
  - agent_options `verbose -v bool`, `format_auto` omitted (YAGNI); `output.format: raw`.
- **floss:** same pattern; exe `floss.exe`; args `["-j", "-o", "{out_dir}/floss.json", "{input}"]`; agent_options `min_length -n int`, `only --only token`.

**`yara.yaml`** (kind rules, `agent: false`):
- `yara-forge-core`: github YARAHQ/yara-forge tag `20261206`, asset `yara-forge-rules-core.zip`, sha256 pinned, `rules_glob: "**/*.yar"`.
- `yara-forge-extended`: `optional: true`.
- `signature-base`: `optional: true`; pinned commit archive (see Pinned facts), `rules_glob: "**/yara/*.yar"`.

**New `Settings` fields** (appended after `team`):
- `tools_dir: Path | None = None`. Relative values resolve against the repo root, like `tools`.
- `user_tools_dir: Path | None = None`. None means `<settings dir>/tools`; `load_settings` sets it like `log_profiles_dir`.
- `artifact_engine: dict[str, str]`, default `DEFAULT_ARTIFACT_ENGINE` copy, validated in `__post_init__`.
- `ez_recmd_batch: str = "DFIRBatch.reb"`. Must be a bare file name; reject otherwise.
- `tool_run_timeout_s: int = 600`.
- `yara_rule_sets: list[str]`, default `["yara-forge-core"]`. Names of registry `rules` entries.
- `yara_max_file_bytes: int = 268435456`.

Also add these to `DEFAULT_ARTIFACT_CATEGORIES`, only if absent and without reordering existing lines (another branch edits this dict):
- `"windows_timeline": "execution"`, `"sqlite": "browser"`, `"recentfilecache": "execution"`, `"shellbags": "filesystem"`, `"sru": "execution"`, `"yara": "edr"`, `"capa": "edr"`.

Another branch adds the Dissect plugin names `mft.records`, `usnjrnl`, `shellbags`, `userassist`, `bam`, `recentfilecache`, `mru.*` and `sru.*`, so `engine_key_for_plugin` must already map them.

- [ ] **Step 1: Write failing tests.**
  - `tests/toolreg/test_registry.py`:
    - `test_builtins_load_and_cover_scope`: the registry has every EZ tool in the table plus bstrings, rla, the five GUIs, hasher, capa, floss, yara-forge-core (not optional) and yara-forge-extended/signature-base (optional). Every non-pip entry has a sha256 or authenticode signers, and capa/floss/yara sha256 values equal the Pinned facts.
    - `test_user_entry_added_and_problems_collected`: a valid user CSV tool loads with `origin` `user:<file>`. Each of these is rejected with a problem and the others still load: a duplicate of a built-in name, no sha256 and no authenticode, an `args` item containing `&`, an unknown placeholder `{evil}`, and a non-string arg.
    - `test_archive_url_github`.
    - `test_tools_root_relative`.
  - `tests/eztools/test_catalog.py`:
    - `test_every_cli_step_tool_has_unique_step_and_keys`.
    - `test_engine_key_for_plugin`: `"mft.records"`→`"mft"`, `"evtx"`→`"evtx"`, `"defender.evtx"`→`None`, `"mru.opensave"`→`"registry"`, `"tasks"`→`None`, `"users"`→`None`.
    - `test_check_artifact_engine_rejects_unknown`.
    - `test_family_for_key`.
  - `tests/test_settings.py`:
    - `test_tool_settings_defaults_and_relative_dir`.
    - `test_ez_recmd_batch_must_be_bare_name`.
    - `test_yara_rule_sets_must_name_rules_entries`.
- [ ] **Step 2: Run them; expect import/attribute failures.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests above plus `tests/test_settings.py tests/pipeline/test_runner.py -q`; expect PASS.**
- [ ] **Step 5: Commit** `feat: declarative tool registry (EZ, capa, FLOSS, YARA rules), EZ catalog view, artifact_engine settings (task 1)`

---

### Task 2: Generic installer, verification, lockfile and tool status

**Files:**
- Create: `src/dfir/toolreg/install.py`, `src/dfir/toolreg/status.py`, `src/dfir/toolreg/proc.py`
- Test: `tests/toolreg/test_install.py`, `tests/toolreg/test_status.py`, `tests/toolreg/test_proc.py`, `tests/toolreg/fakes.py` (builders: fake tool zips, a fake registry dir, a lockfile writer, fake `.cmd` tool launchers)

**Interfaces — Consumes:** Task 1 `load_registry`, `ToolEntry`, `tools_root`.

**Interfaces — Produces:**

```python
# proc.py
@dataclass
class ToolRun:
    returncode: int | None; timed_out: bool; duration_s: float; error: str | None
def run_tool(argv: list[str], *, cwd: Path, log_path: Path, timeout_s: float | None,
             stdout_path: Path | None = None) -> ToolRun
    # Popen(argv, shell=False, stdin=DEVNULL, stdout -> stdout_path or log_path, stderr -> log_path (append),
    # creationflags CREATE_NEW_PROCESS_GROUP|CREATE_NO_WINDOW on Windows); on timeout kill the whole tree with
    # psutil (children(recursive=True), then the process), wait; never raises.

# status.py
LOCK_NAME = "tools-lock.json"
@dataclass
class ToolStatus:
    name: str; available: bool
    reason: str     # ok|missing|not_installed|bad_signature|hash_mismatch|changed|runtime_missing|not_windows|optional_absent
    detail: str     # e.g. "needs .NET 10 runtime (Microsoft.NETCore.App 10.x): winget install Microsoft.DotNet.Runtime.10"
    exe: Path | None; version: str; exe_sha256: str
    data_fingerprint: str     # sha256 over sorted (relpath, size, mtime_ns) of data_dirs / rules files ("" if none)
    path: Path | None         # install dir (rules entries: the rules folder)
def load_lock(root: Path) -> dict        # {} when absent/unreadable; schema {"schema": 1, "tools": {name: entry}}
def find_exe(tool_dir: Path, exe: str) -> Path | None    # recursive, case-insensitive, shortest path wins
def dotnet_runtimes() -> dict[str, list[str]]           # cached; {} if dotnet is absent
def runtime_need(exe: Path) -> tuple[str, int] | None    # from <stem>.runtimeconfig.json next to the exe
def runtime_ok(exe: Path, runtimes: dict | None = None) -> tuple[bool, str]
def tool_status(name: str, settings) -> ToolStatus       # cached per (path, mtime_ns, size)
def rule_files(name: str, settings) -> list[Path]        # kind rules: installed rule files (rules_glob), sorted

# install.py
@dataclass
class Signature:
    status: str; signer_cn: str; version: str
def authenticode(path: Path) -> Signature     # one PowerShell call per file; the path passed as an argument, never interpolated
@dataclass
class InstallResult:
    name: str; ok: bool
    action: str     # installed|updated|unchanged|rejected|failed|adopted|skipped
    detail: str
def install_tool(entry, root: Path, *, offline_dir: Path | None = None, opener=urllib.request.urlopen,
                 verifier=authenticode, prober=None) -> InstallResult
def install_all(settings, *, offline_dir: Path | None = None, names: list[str] | None = None,
                with_optional: bool = False, include_gui: bool = True, opener=..., verifier=authenticode,
                prober=None) -> list[InstallResult]
def adopt_existing(settings, *, names=None, verifier=authenticode) -> list[InstallResult]
def record_hayabusa(settings) -> InstallResult   # lock entry for the deps-installed hayabusa (exe sha256/md5, version, rules fingerprint)
def sync_maps(settings, *, runner=run_tool) -> list[InstallResult]   # EvtxECmd / SQLECmd / RECmd: "<exe> --sync"
def main(argv: list[str] | None = None) -> int
    # python -m dfir.toolreg.install [--offline D] [--tools a,b] [--with-optional] [--no-gui] [--adopt] [--sync-maps] [--config DIR]
```

**Behaviour of `install_tool`.** It never raises: any exception becomes `failed`.
1. **Fetch the archive.**
   - Offline: look `source.offline_name` up case-insensitively in `offline_dir`. If it is missing: `failed` "archive <name> not in <dir>".
   - Online: download `archive_url()` with `User-Agent: dfir-install`, sending `If-None-Match` from the lock's stored `etag` for authenticode tools. HTTP 304 → `unchanged`.
   - Downloads go to `root/.cache/<name>/<offline_name>`, which the bundle reuses. Compute sha256 + md5.
2. **Pinned hash.** When `source.sha256` is set and differs: delete the archive, `rejected` "sha256 mismatch".
3. **Extract** to `root/.staging/<name>/`, zip-slip safe. Reject absolute members, `..`, drive letters and `:`. Caps: 2 GiB total uncompressed, 20000 members.
4. **Authenticode.** When `authenticode` is set, every `*.exe` in the staging tree must be `Valid` with a signer CN in the list, and the entry's `exe` must exist. Otherwise delete staging, `rejected` (which file, why), and keep the old install.
5. **Data.** `data_dirs` must exist next to the exe. A `rules` entry must yield ≥1 file for `rules_glob`.
6. **Probe the runtime** (cli/gui exes) with `prober(exe) -> (runs, detail)`. The default runs `<exe> --help` with a 60 s timeout. The tool "runs" unless the output contains `You must install or update .NET` or the exit code is not 0/1.
7. **Swap atomically** into `root/<install.dir>`: rename the old folder to `.old-<name>-<stamp>`, move staging in, then delete the old one (best effort).
8. **Lock entry**, written atomically (`.tmp` then `os.replace`). Fields:
   - `name`, `kind`, `version` (the exe FileVersion for authenticode tools, else the registry version);
   - `source` (`url`|`local`|`adopted`), `url`, `etag`;
   - `archive`, `archive_sha256`, `archive_md5`;
   - `path` (`/` separated, relative to root), `exe`, `exe_sha256`, `exe_md5`;
   - `verified_by` (`authenticode:<CN>` | `sha256`), `signature`;
   - `runtime`, `runs`, `runs_detail`;
   - `rules_files` (count, for rules), `installed_utc`.
9. **License notices.** For `rules` entries, also write `root/<install.dir>/NOTICE.txt`, stating:
   - the source URL, release and archive sha256;
   - "rule licences are listed per source repository inside the rule file comments";
   - and copy any `LICENSE*` files found in the archive.

`tool_status`:
- not Windows (cli/gui) → `not_windows`;
- optional and not installed → `optional_absent`;
- install folder or exe missing → `missing` / `not_installed` (no lock entry);
- authenticode entry whose lock signature is not Valid → `bad_signature`;
- exe sha256 differs from the lock → `changed` (hash only when the cache misses);
- `runtime_ok` False, or lock `runs == False` without a runtimeconfig → `runtime_missing`, with the exact winget id: `Microsoft.DotNet.Runtime.<major>`, or `Microsoft.DotNet.DesktopRuntime.<major>` for `Microsoft.WindowsDesktop.App`;
- `rules` entries: available when the lock entry exists and the rule files exist;
- `pip` entries: available when `importlib.util.find_spec(module)`.

- [ ] **Step 1: Write failing tests.**
  - `test_install_authenticode_tool_from_offline_folder_records_lock`: a fake zip with `PECmd.exe`; the verifier returns `("Valid","ZimTech LLC","2026.11.0.0")`. Lock hashes equal hashlib, and `verified_by == "authenticode:ZimTech LLC"`.
  - `test_install_rejects_bad_signer_and_keeps_old`.
  - `test_install_pinned_sha_mismatch_rejected`: a capa-like entry whose zip bytes differ from the pin.
  - `test_install_pinned_sha_ok_no_authenticode`.
  - `test_install_rejects_zip_slip`.
  - `test_install_requires_data_dirs`.
  - `test_install_rules_writes_notice_and_counts`.
  - `test_download_url_headers_and_etag`: a fake opener records the request URLs: EZ `https://download.ericzimmermanstools.com/net/PECmd.zip`; capa `https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-windows.zip`. User-Agent is `dfir-install`, and a 304 gives `unchanged`.
  - `test_optional_skipped_unless_requested`.
  - `test_adopt_existing`.
  - `test_status_reasons`: missing, not_installed, changed, runtime_missing (runtimeconfig net10.0 with runtimes 8/9), ok, rules, pip.
  - `test_runtime_detail_names_winget_command`.
  - `test_run_tool_timeout_kills_tree`.
  - `test_run_tool_stdout_to_file`.
  - `test_run_tool_path_with_spaces`.
- [ ] **Step 2: Run; FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests; PASS.** Then a manual real check, not a test:

  ```
  python -m dfir.toolreg.install --adopt --config <scratch config with tools_dir: <repo>/tools>
  ```

  It lists the adopted EZ tools with their versions. Never run this against the real folder from automated tests.
- [ ] **Step 5: Commit** `feat: registry-driven installer with Authenticode/sha256 verification, tools lockfile, tool status (task 2)`

---

### Task 3: Doctor, `dfir tools` commands, bundle, install.ps1, yara-python dependency, README

**Files:**
- Modify:
  - `src/dfir/deps.py`: PINS `yara-python>=4.5.4,<4.6`; register `yara` (module `yara`); register one `Dependency` per registry entry (`required=False`, check through `tool_status`, installer through `install_tool`); and `dotnet` (`required=False`).
  - `pyproject.toml`, `requirements.lock` (`yara-python==4.5.4`).
  - `src/dfir/doctor.py`: a registry section, plus pass-through of `--offline`.
  - `src/dfir/cli.py`: a `tools` typer sub-app.
  - `install.ps1`, `README.md`.
- Create: `src/dfir/toolreg/bundle.py`
- Test: `tests/test_doctor_tools.py`, `tests/test_cli_tools.py`, `tests/toolreg/test_bundle.py`, `tests/test_deps.py` (append)

**Behaviour:**
- **Doctor** prints one line per registry entry. Optional ones not installed are shown as `[OPTIONAL]`. Example lines:
  - `[OK] tool:PECmd 2026.11.0.0`
  - `[MISSING] tool:WxTCmd …`
  - `[BAD-SIGNATURE] …`
  - `[HASH] …`
  - `[RUNTIME] tool:AmcacheParser 2026.11.0.0: needs .NET 10 runtime …: winget install Microsoft.DotNet.Runtime.10`

  Also a `dotnet` line listing the installed runtimes, the majors that tools need and which are missing.
  - Registry user-entry problems print as `[WARN] registry: <problem>`.
  - Registry tools never make doctor exit 1; Dissect and other parsers are the fallback. `yara` (pip) stays required like the other packages.
- **`doctor --fix [--offline D]`** runs `install_all` (with offline_dir when given) and `record_hayabusa` after the hayabusa install.
- **`dfir tools` sub-app:**
  - `dfir tools update [--offline D] [--tools a,b] [--with-optional] [--no-gui] [--adopt] [--sync-maps] [--config DIR]`: prints one line per result; exit 1 only if a requested tool ended `failed`/`rejected`.
  - `dfir tools list [--config DIR]`: name, kind, version, status, agent/pipeline flags, origin.
  - `dfir tools bundle --out <file.zip> [--with-optional] [--no-wheels] [--config DIR]`: see below.
  - `dfir tools update-ez`: an alias of `update --tools <all EZ names>`.
- **`bundle.build_bundle(settings, out: Path, *, with_optional=False, wheels=True, runner=subprocess.run) -> Path`.** One zip containing:
  - `archives/<offline_name>` for every installed entry: the cached original archive from `root/.cache/<name>/`. When there is none (an adopted tool), it zips the installed folder as `archives/<offline_name>` and marks it `rebuilt: true`. That is allowed only for authenticode entries; a sha256-pinned entry without its original archive is listed under `missing`.
  - `wheels/`: `pip download -r requirements.lock --only-binary :all: -d …`, unless `--no-wheels`.
  - `bundle-manifest.json`: per archive name, sha256, md5, version, `rebuilt`; per wheel, sha256 and md5; plus `created_utc` and the dfir version.

  The bundle never includes evidence or case data. The output path must not be inside the repo, except under `tools/` (gitignored).
- **`install.ps1`:**
  - `param([string]$Offline = '', [string]$EzToolsZipDir = '')`. `-EzToolsZipDir` is an alias that sets `$Offline` when `$Offline` is empty.
  - With `-Offline`, when `<folder>/wheels` exists: `pip install --no-index --find-links <folder>/wheels -r requirements.lock`. When `<folder>` is a `.zip`, expand it to `tools/.bundle-<stamp>` first.
  - After the venv: check for `dotnet` and print the guidance; do not install it.
  - Run `& $py -m dfir.doctor --fix`, plus `--offline $Offline` when given.
  - Keep `$ErrorActionPreference='Stop'` semantics and the exit code.
  - Never download KAPE.
- **README:** a section "Analysis tools" covering:
  - the table of tools and how each is verified;
  - the lockfile;
  - the offline example `install.ps1 -Offline "<repo>\tools"` (the folder holding the zips);
  - bundles;
  - `dfir tools …`;
  - the .NET runtimes with their winget ids;
  - `artifact_engine`;
  - KAPE as optional and never downloaded.

  Plus a section **"Adding your own tool"**: the YAML schema with one CSV-tool example, where to put it (`config/tools/`), the verification rules, the placeholder rules, and `agent: true`.

- [ ] **Step 1: Write failing tests.**
  - `test_doctor_lists_every_registry_tool`.
  - `test_doctor_exit_zero_when_only_tools_fail`.
  - `test_doctor_fix_passes_offline`.
  - `test_cli_tools_update_and_alias`.
  - `test_cli_tools_list_shows_user_tool_origin`.
  - `test_bundle_contains_archives_wheels_manifest`: the wheels runner is faked. Assert the archive hashes in the manifest and `rebuilt` for an adopted authenticode tool.
  - `test_bundle_refuses_out_path_inside_repo`.
  - `test_install_ps1_offline_param_and_alias`: text checks. `-Offline` and `-EzToolsZipDir` exist, `--offline` is forwarded, the `--no-index --find-links` wheels branch exists, and there is no `kape`.
  - `test_yara_python_pinned_everywhere`: `pyproject.toml`, `deps.PINS` and `requirements.lock` agree, using the existing pin tests' pattern.
- [ ] **Step 2: Run; FAIL.**
- [ ] **Step 3: Implement.** Install `yara-python==4.5.4` into `<repo>\.venv` with pip so the tests import it. That is an environment change, not a repo change.
- [ ] **Step 4: Run these plus `tests/test_doctor.py tests/test_deps.py tests/test_cli_e2e.py`; PASS.**
- [ ] **Step 5: Commit** `feat: doctor and dfir tools commands for the registry, offline bundle, install.ps1 -Offline, yara-python (task 3)`

---

### Task 4: Triage targets for EZ inputs, including `$J`

**Files:**
- Modify:
  - `src/dfir/settings.py`: `DEFAULT_TRIAGE_TARGETS`; the `extract_max_bytes` default gains `"$J": 4294967296`.
  - `config/settings.yaml`: the commented list.
  - `src/dfir/parsers/extract_triage.py`: a minimal hook so patterns containing `:` go to the stream helper; remove `_NOTE_USN`.
- Create: `src/dfir/parsers/ntfs_streams.py`
- Test: `tests/parsers/test_extract_triage.py` (append), `tests/parsers/test_ntfs_streams.py`

**New default targets.** Keep the existing order and make these changes:
- Replace the hive line with `Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}{,.LOG1,.LOG2}`.
- Replace the Amcache line with `Windows/AppCompat/Programs/{Amcache.hve,Amcache.hve.LOG1,Amcache.hve.LOG2,RecentFileCache.bcf}`.
- Replace the NTUSER line with `Users/*/{NTUSER.DAT,NTUSER.DAT.LOG1,NTUSER.DAT.LOG2}`.
- Replace the UsrClass line with `Users/*/AppData/Local/Microsoft/Windows/{UsrClass.dat,UsrClass.dat.LOG1,UsrClass.dat.LOG2}`.
- Replace the SRUDB line with `Windows/System32/sru/*`.
- Add `$LogFile`.
- Add `$Extend/$UsnJrnl:$J`.
- Add `$Recycle.Bin/*/$I*`.
- Add `Users/*/AppData/Local/ConnectedDevicesPlatform/*/{ActivitiesCache.db,ActivitiesCache.db-wal}`.

**Interfaces — Produces:**

```python
# ntfs_streams.py
def open_named_stream(target, drive_root, rel: list[str], stream: str)   # -> binary file-like; raises on failure
    # the NTFS record of rel under the drive's filesystem, then record.open(stream) (dissect.ntfs MftRecord.open(name)
    # opens a named $DATA stream; reach it from the dissect.target NtfsFilesystem — verify against dissect 3.22)
def copy_sparse_hashed(src, dest: Path, cap_bytes: int | None, chunk: int = 1 << 20) -> tuple[str, int, str, int]
    # (sha256 of all logical bytes, logical size, md5, bytes written); all-zero chunks are hashed but not written
    # (file flagged sparse first via `fsutil sparse setflag <dest>`; if that fails, write the zeros);
    # raises CapExceeded (deleting dest) when bytes written > cap_bytes.
class CapExceeded(Exception): ...
```

- The destination for `$Extend/$UsnJrnl:$J` is `<extract_dir>/<drive>/$Extend/$J`, which is MFTECmd's `$Extend/$J` input.
- Its `_index.csv` row has `path_in_image` `C:/$Extend/$UsnJrnl:$J` and the usual columns, including md5.
- The cap key is `$J`, and the output is declared `binary`.
- A stream that cannot be opened gives a `failed` index row with the reason, and the extraction goes on.

- [ ] **Step 1: Write failing tests.**
  - `test_copy_sparse_hashed_hashes_zero_chunks`.
  - `test_copy_sparse_cap`.
  - `test_default_targets_cover_ez_inputs`: every catalog CLI tool's `inputs`, except `$Extend/$J` and the evtx line, is matched by an expanded default target.
  - `test_extract_usnjrnl_stream`: extend the existing fake target so a record's `$J` stream opens. The file is written, the index row is present, `_NOTE_USN` is gone, and a failing stream gives a `failed` row.
- [ ] **Step 2: Run; FAIL.**
- [ ] **Step 3: Implement** with a small diff in `extract_triage.py`, because a parallel branch refactors this class.
- [ ] **Step 4: Run `tests/parsers -q`; PASS.**
- [ ] **Step 5: Commit** `feat: triage targets for EZ inputs, $UsnJrnl:$J sparse extraction (task 4)`

---

### Task 5: EZ step framework, runner hooks, Dissect composition, PECmd end to end

**Files:**
- Create: `src/dfir/parsers/ez_step.py` (framework + `EzPECmd`), `src/dfir/toolreg/csvrows.py` (generic CSV streaming + row helpers; Task 12 reuses them)
- Modify:
  - `src/dfir/pipeline/base.py`: add `StepContext.parsed_dir: Path | None = None`.
  - `src/dfir/pipeline/runner.py`: pass `parsed_dir=case.parsed_dir / (item.label or item.evidence_id)`; `_resume_key` asks the parser class.
  - `src/dfir/parsers/__init__.py`.
  - `src/dfir/parsers/dissect_windows.py`: skip EZ-owned plugins.
  - `src/dfir/export/parsed.py`: `prune_stale_exports` never touches `03_parsed/<label>/ez/**` or `03_parsed/<label>/tools/**`.
  - `src/dfir/playbooks/windows_disk.yaml`.
- Test: `tests/toolreg/test_csvrows.py`, `tests/parsers/test_ez_step.py`, `tests/eztools/fake_ez.py`, `tests/pipeline/test_runner.py` (append), `tests/parsers/test_dissect_windows.py` (append), `tests/export/test_parsed.py` (append)

**Interfaces — Consumes:** Task 1 catalog and `engine_for`; Task 2 `tool_status`, `run_tool`, `ToolStatus`.

**Interfaces — Produces:**

```python
# toolreg/csvrows.py
class CsvReader:   # iterable of (first physical line of the record, 1-based, header = line 1; dict col -> str)
    def __init__(self, path: Path): ...   # utf-8-sig, errors="replace", newline="", field_size_limit(1<<28)
    bad: int; rows: int                   # malformed records skipped / records yielded
def parse_ts(value: str) -> str | None
    # "2026-01-02 03:04:05.1234567", "2026-01-02 03:04:05", ISO with/without Z -> UTC ISO-8601 (values are UTC);
    # 7-digit fractions truncated to microseconds; "" / unparsable -> None
def make_row(*, evidence_id: str, host: str, tool: str, artifact: str, csv_rel: str, line: int, rec: dict,
             ts: str | None, event_type: str | None = None, message: str | None = None, user: str | None = None,
             process: str | None = None, object_path: str | None = None, action: str | None = None,
             src_ip: str | None = None, dst_ip: str | None = None, pid=None, source_file: str | None = None,
             ref_prefix: str = "ez") -> dict
    # the row shape of dissect_windows.record_to_row: kind "event", ts_utc, ts_source_tz "UTC" when ts,
    # extra = {"tool": tool, "csv": csv_rel, "line": line, **non-empty columns},
    # raw_ref = f"{evidence_id}:{ref_prefix}:{tool}:{csv_rel}#L{line}",
    # message default f"{artifact}: " + first 8 non-empty "k=v"

# parsers/ez_step.py
@dataclass
class Invocation:
    argv: list[str]; csv_dir: Path; label: str
class EzStep:                # base; subclasses @register-ed, one per catalog tool with a step; name = step id
    tool: str = ""
    def inputs(self, ctx: StepContext, roots: list[Path]) -> list[Path]
    def invocations(self, exe: Path, inputs: list[Path], out_dir: Path, ctx: StepContext) -> list[Invocation]
    def map_csv(self, csv_path: Path, csv_rel: str, evidence_id: str, host: str) -> Iterator[dict]
    def describe(self, item, ctx) -> dict
    def resume_key(self, item, settings) -> str
        # available: f"ez:{tool}:{version}:{exe_sha256[:16]}:{data_fingerprint[:16]}:{engines}:{extra_key}"
        # unavailable: f"ez:{tool}:unavailable:{reason}:{engines}"   (engines = "k=v,…" for the tool's keys)
    def extra_key(self, settings) -> str      # default ""; RECmd returns the batch name
    def run(self, item, ctx) -> StepOutput
```

**`EzStep.run` algorithm:**
1. **Engine.** `wanted` is the tool's keys whose engine is `ez`/`both`. If none: `StepOutput("done", None, notes=["artifact_engine is dissect for <keys>: parsed by the dissect_<group> steps"])`.
2. **Host.** `item.host or ""`.
3. **Inputs.** `status = tool_status(tool, ctx.settings)`. The drive roots are the single-letter child folders of `ctx.extract_dir`; `inputs = self.inputs(ctx, roots)`.
4. **Tool available and inputs present.**
   - Raw dir `ctx.parsed_dir / "ez" / tool`. Remove the CSVs a previous run of this step wrote there.
   - Log `ctx.work_dir / f"{tool.lower()}.log"`.
   - Each invocation gets `run_tool(cwd=exe.parent, timeout_s=max(60, (ctx.timeout_s or settings.step_timeout_s) - 60) / len(invocations))`.
   - After each invocation, map every new `*.csv` in its `csv_dir` (sorted) into `rows.jsonl`, flushing at least every second.
   - Status:
     - `done` when every invocation returned 0 and produced CSVs;
     - `partial` when one timed out or exited non-zero but rows exist. The note gives the exit code or timeout and an 8-line log tail with ANSI stripped; copy hayabusa's regex, do not import a private name;
     - `failed` when there are no rows and the tool failed;
     - `done` with "no data: <tool> found no records" otherwise.
5. **Tool unavailable or no inputs: Dissect fallback in-process.**
   - Open with `dissect_windows._open_windows` and run each fallback plugin of the wanted keys through `dissect_windows._run_plugin` into the same rows file.
   - Note `"<tool> unavailable (<reason>: <detail>); parsed with Dissect plugins <list> instead"`, or `"no <tool> input in 02_extracted; …"`.
   - `tool="dissect.target"`, version `_version()`.
   - A key with no fallback (jumplist) gives the note `"<tool> unavailable and Dissect has no <key> plugin: jump lists not parsed"`, status `done`, no rows.
6. **Outputs.**
   - `declare_file(rows, "jsonl", rows=n)`, each raw CSV `declare_file(csv, "csv", rows=<records>)`, and the log `declare_file(log, "text")` with `log_file=log`.
   - `command` is the first invocation's argv, with a note giving the count when there are several.
   - `artifacts = {"host": host, "raw_dir": str(raw_dir), "engine": "ez"|"dissect-fallback"}`.

**Runner.** In `_resume_key`, before the `params` branch:
- `cls = base._REGISTRY.get(st.parser)`. If it has `resume_key`, return `cls().resume_key(item, settings)`, or `""` on error.
- For expanded `dissect_windows` steps, append `"|engine:" + json.dumps({k: engine_for(k, settings) …}, sort_keys=True)` when any plugin of the group has a key.

**`DissectWindows._run`** drops plugins whose key's engine is `ez`. The note is `"<plugins> parsed by step <tool step> (artifact_engine <key>: ez)"`, and the log line is `status=owned_by_ez`. A group left with no plugins → `done` with no rows and that note.

**Playbook:**

```yaml
  # Eric Zimmerman tools: one step per tool on the files extract_triage copied (ordering only:
  # a failed extraction still lets the step fall back to Dissect).
  - id: ez_pecmd
    parser: ez_pecmd
    needs: []
    after: [extract_triage]
```

**`EzPECmd`:**
- One invocation per drive Prefetch folder holding `.pf`: `[exe, "-d", <dir>, "--csv", out/<drive>, "--csvf", "pecmd.csv", "-q"]`. Verify the flags with `<repo>\tools\eztools\PECmd\PECmd.exe --help`.
- **`*_Timeline.csv`:** artifact `prefetch.run`, ts `RunTime`, process `ExecutableName`, message `"prefetch.run: <ExecutableName> ran"`, event_type `execution`.
- **Main CSV:** artifact `prefetch`, ts `LastRun`, process `ExecutableName`, object_path `SourceFilename`, event_type `prefetch`, message `"prefetch: <ExecutableName> run_count=<RunCount> last_run=<LastRun>"`. `FilesLoaded`/`Directories` are truncated to 4000 chars with `…[truncated]`.

**Fake tool (`tests/eztools/fake_ez.py`):**
- It is launched through a per-test `.cmd`:

  ```
  @echo off
  "<sys.executable>" "<fake_ez.py>" %*
  ```

- The test lockfile points `exe` at the `.cmd`, with signature Valid and the `.cmd`'s real sha256.
- `FAKE_EZ_MODE` selects the behaviour: `ok`, `exit2_partial`, `sleep` (half the CSV, then sleep 600 s), `nocsv`, `hostile` or `dirty`.
- The canned synthetic CSVs live in `tests/fixtures/ez/<tool>/`.

- [ ] **Step 1: Write failing tests.**
  - csvrows:
    - `test_iter_csv_line_numbers_with_embedded_newlines`;
    - `test_iter_csv_invalid_utf8_and_big_field`;
    - `test_parse_ts_variants`;
    - `test_make_row_shape`, which also checks that the formula value `=cmd|' /C calc'!A0` is kept verbatim.
  - ez_step, all under `tmp_path / "case dir"`:
    - `test_pecmd_ok_rows_and_outputs`;
    - `test_pecmd_nonzero_exit_partial`;
    - `test_pecmd_timeout_partial`;
    - `test_pecmd_unavailable_falls_back_to_dissect`;
    - `test_pecmd_engine_dissect_skips`;
    - `test_pecmd_no_inputs_notes_and_falls_back`.
  - runner:
    - `test_ez_resume_key_changes_with_tool_version`;
    - `test_dissect_group_resume_key_includes_engine`.
  - dissect:
    - `test_group_skips_ez_owned_plugins`;
    - `test_group_runs_plugins_when_engine_both`.
  - export:
    - `test_prune_keeps_raw_tool_outputs`.
- [ ] **Step 2: Run; FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run `tests/toolreg tests/eztools tests/parsers tests/pipeline tests/export -q`; PASS.**
- [ ] **Step 5: Commit** `feat: EZ step framework with Dissect fallback and engine composition; PECmd step (task 5)`

---

### Task 6: Tool steps A — EvtxECmd, MFTECmd, AmcacheParser, AppCompatCacheParser, RECmd

**Files:**
- Modify: `src/dfir/parsers/ez_step.py`, or create `src/dfir/parsers/ez_tools_a.py` if ez_step.py would pass about 500 lines (then import it from `parsers/__init__.py`); `src/dfir/playbooks/windows_disk.yaml`
- Create: `tests/fixtures/ez/<Tool>/*.csv`. These are synthetic, with the real column headers of the current tool versions. Take the headers from the tool's documentation or source on GitHub, never from evidence output.
- Test: `tests/parsers/test_ez_tools_a.py`

**Interfaces — Consumes:** Task 5 `EzStep`, `Invocation`, `make_row`, `parse_ts`, `CsvReader`.

**Per tool.** Extra always keeps all non-empty columns.
- **EvtxECmd** (`ez_evtxecmd`, `after: [dissect_evtx_extract]`)
  - Input: `<extract_dir>/C/Windows/System32/winevt/Logs` when it holds `.evtx`.
  - argv: `-d <dir> --csv <out> --csvf evtxecmd.csv`.
  - Row: artifact `evtx`, ts `TimeCreated`, event_type `<Channel>:<EventId>`, host `Computer`, user `UserName`, process `ExecutableInfo`, object_path `SourceFile`.
  - message: `"<Channel> <EventId>: <MapDescription> | <PayloadData1> | … <PayloadData6>"`, skipping empty parts.
  - `Payload` is truncated to 8000 chars.
- **MFTECmd** (`ez_mftecmd`), two invocations, each only when its key is wanted, per drive:
  - `-f <$MFT> --csv <out>/mft --csvf mft.csv` → artifact `mft`, ts `Created0x10` (else `LastModified0x10`), object_path `ParentPath\FileName`. message `"mft: <path> created=<Created0x10> modified=<LastModified0x10> size=<FileSize> in_use=<InUse>"`.
  - `-f <$Extend/$J> -m <$MFT> --csv <out>/usn --csvf usnjrnl.csv` (no `-m` when $MFT is absent) → artifact `usnjrnl`, ts `UpdateTimestamp`, object_path `ParentPath\Name`, action `UpdateReasons`, message `"usnjrnl: <Name> <UpdateReasons>"`.
- **AmcacheParser** (`ez_amcacheparser`)
  - argv: `-f <Amcache.hve> --csv <out> --csvf amcache.csv -i`. It writes several `amcache_<Kind>.csv`.
  - Row: artifact `amcache.<kind snake>`; ts `FileKeyLastWriteTimestamp`, else `KeyLastWriteTimestamp`, else `LinkDate`; object_path `FullPath`; process `Name`.
  - message: `"amcache.<kind>: <FullPath or Name> sha1=<SHA1>"`.
- **AppCompatCacheParser** (`ez_appcompatcacheparser`)
  - argv: `-f <SYSTEM> --csv <out> --csvf shimcache.csv`. Check `--help` and keep the replay-transaction-logs behaviour.
  - Row: artifact `shimcache`, ts `LastModifiedTimeUTC`, object_path `Path`.
  - message: `"shimcache: <Path> position=<CacheEntryPosition> executed=<Executed>"`.
- **RECmd** (`ez_recmd`)
  - argv: `-d <extract_dir> --bn <exe dir>/BatchExamples/<settings.ez_recmd_batch> --csv <out> --csvf recmd.csv`.
  - A missing batch gives `failed` with "RECmd batch <name> not found in BatchExamples".
  - Row: artifact `registry.<Category snake>` (`registry.other` when empty), ts `LastWriteTimestamp`, object_path `HivePath\KeyPath`, user from `Users/<name>/` in `HivePath`.
  - message: `"registry: <Description> <KeyPath> <ValueName>=<ValueData≤500>"`.
  - `extra_key` returns the batch name.

- [ ] **Step 1: Write failing tests.** For each tool:
  - `test_<tool>_argv`;
  - `test_<tool>_maps_rows`;
  - `test_<tool>_end_to_end_fake`.

  Plus:
  - `test_mftecmd_runs_only_wanted_keys`;
  - `test_recmd_missing_batch_fails_cleanly`;
  - `test_playbook_ez_steps_subset`.
- [ ] **Step 2: Run; FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run `tests/parsers tests/pipeline/test_runner.py -q`; PASS.**
- [ ] **Step 5: Commit** `feat: EvtxECmd, MFTECmd, AmcacheParser, AppCompatCacheParser, RECmd steps (task 6)`

---

### Task 7: Tool steps B — LECmd, JLECmd, SBECmd, RBCmd, SrumECmd, SQLECmd, WxTCmd, RecentFileCacheParser

**Files:** same pattern as Task 6 (`src/dfir/parsers/ez_tools_b.py` if needed); `tests/parsers/test_ez_tools_b.py`; fixtures.

**Per tool:**
- **LECmd** (`ez_lecmd`)
  - argv: `-d <extract_dir> --csv <out> --csvf lecmd.csv -q`.
  - Row: artifact `lnk`, ts `SourceModified` (else `SourceCreated`), object_path `LocalPath`, else `TargetIDAbsolutePath`, else `NetworkPath`; user from `SourceFile`.
  - message: `"lnk: <name> -> <target> created=<SourceCreated> modified=<SourceModified>"`.
- **JLECmd** (`ez_jlecmd`)
  - argv: `-d <extract_dir> --csv <out> --csvf jlecmd.csv -q`.
  - Row: artifact `jumplist.auto` or `jumplist.custom`, ts `LastModified` (else `SourceModified`), object_path `Path`, process `AppIdDescription`.
  - message: `"jumplist: <AppIdDescription> opened <Path>"`.
- **SBECmd** (`ez_sbecmd`)
  - argv: `-d <extract_dir> --csv <out>`. Map every CSV.
  - Row: artifact `shellbags`, ts `LastInteracted`, else `LastWriteTime`, else `FirstInteracted`; object_path `AbsolutePath`.
  - message: `"shellbags: <AbsolutePath> last_interacted=<…>"`.
- **RBCmd** (`ez_rbcmd`)
  - argv: per drive, `-d <drive>/$Recycle.Bin --csv <out>/<drive> --csvf rbcmd.csv -q`.
  - Row: artifact `recyclebin`, ts `DeletedOn`, object_path `FileName`, `extra.sid` from `SourceName`.
  - message: `"recyclebin: <FileName> deleted=<DeletedOn> size=<FileSize>"`.
- **SrumECmd** (`ez_srumecmd`)
  - argv: `-f <SRUDB.dat> -r <SOFTWARE> --csv <out>` (no `-r` without SOFTWARE).
  - On a dirty database, copy the sru folder to `ctx.work_dir/sru_copy`, run `esentutl /r sru /i` there, and retry once on the copy. Never modify `02_extracted`; otherwise record a limitation note.
  - Row: artifact `sru.<kind snake>`, ts `Timestamp`, process `ExeInfo`, user `UserName` (else `Sid`).
  - message: `"sru.<kind>: <ExeInfo> <key counters>"`.
- **SQLECmd** (`ez_sqlecmd`)
  - argv: `-d <extract_dir> --hunt --csv <out>`.
  - Row: artifact `browser.<map slug>` for Chrome/Edge/Firefox maps, else `sqlite.<map slug>`.
  - ts: the first non-empty column matching `(?i)(last.?visit|visit.?time|date|time|created|modified)`.
  - object_path: `URL`/`Url`, else `SourceFile`.
  - message: `"<artifact>: <Title or URL>"`.
- **WxTCmd** (`ez_wxtcmd`)
  - argv: per db, `-f <db> --csv <out>/<n>`.
  - `*_Activity.csv` rows: artifact `windows_timeline.activity`, ts `StartTime`, process `Executable`, object_path `DisplayText`/`ContentInfo`.
  - `*_ActivityPackageId.csv` rows: artifact `windows_timeline.package`, ts `Expires`.
  - message: `"windows_timeline: <Executable> <DisplayText> start=<StartTime> end=<EndTime>"`.
- **RecentFileCacheParser** (`ez_recentfilecacheparser`)
  - argv: `-f <bcf> --csv <out> --csvf recentfilecache.csv`.
  - Row: artifact `recentfilecache`, ts None, object_path the path column.
  - message: `"recentfilecache: <path>"`.

`test_playbook_has_one_step_per_cli_step_tool`: the playbook's `ez_*` ids equal `{t.step for t in cli_tools() if t.step}`. Each is `after: [extract_triage]`, except EvtxECmd.

- [ ] **Step 1: Write failing tests** with the same three per tool, plus:
  - `test_srum_dirty_db_repairs_a_copy_not_the_extract`;
  - `test_sqlecmd_ts_column_choice`;
  - `test_jlecmd_without_tool_notes_limitation`.
- [ ] **Step 2: Run; FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run `tests/parsers tests/pipeline -q`; PASS.**
- [ ] **Step 5: Commit** `feat: LECmd, JLECmd, SBECmd, RBCmd, SrumECmd, SQLECmd, WxTCmd, RecentFileCacheParser steps (task 7)`

---

### Task 8: `tool_run` agent tool (registry-allowlisted), wired into the lead and team toolboxes

**Files:**
- Create: `src/dfir/agents/tool_run.py`
- Modify:
  - `src/dfir/agents/tools.py`: `ToolBox.__init__(…, case=None)`. When `case` is not None and at least one agent tool is available, add the spec and handler `tool_run`.
  - `src/dfir/agents/lead.py`: pass `case=case`.
  - `src/dfir/team/env.py`: pass `case=self.case`.
  - `src/dfir/team/toolbox.py`: forward `case`.
  - `src/dfir/team/roles.py`: add `"tool_run"` to `examiner`, `malware_analyst` and `_SPECIALIST_TOOLS`.
  - `src/dfir/prompts/lead.md` and those roles' team prompts: one short paragraph each.
- Test: `tests/agents/test_tool_run.py`, `tests/team/test_roles.py` (append)

**Interfaces — Consumes:** Task 1 `load_registry().agent_tools()`; Task 2 `tool_status`, `run_tool`; Task 5 `CsvReader`; `dfir.activity.describe_file`.

**Interfaces — Produces:**

```python
TOOL_RUN_ROOTS = ("01_evidence", "02_extracted", "03_parsed", "06_analysis/tool_run")
OPEN_ROOTS_EXCLUDED = ("_system", "logs")       # used by the console open-in (Task 10)
def resolve_case_input(case_dir: Path, value: str, allowed: tuple[str, ...] | None = TOOL_RUN_ROOTS,
                       excluded: tuple[str, ...] = ()) -> Path   # raises ValueError(short reason); allowed=None: any but excluded
def build_argv(entry, exe: Path, input_path: Path, out_dir: Path, options: dict | None, *, batch_dir: Path | None) -> list[str]
    # fills run.args placeholders; appends validated agent_options flags; raises ValueError
def tool_run(case_dir: Path, settings, tool: str, input_path: str, options: dict | None, *,
             agent: str, activity=None) -> str
```

**`resolve_case_input` rejects:**
- empty input, NUL or control characters, a leading `-`;
- UNC (`\\`/`//` at the start), `\\?\` and `\\.\`;
- a drive path outside the case;
- `:` in any component after the drive (ADS);
- `..` escaping the case (resolve, then `relative_to(case_dir.resolve())`);
- any symlink or junction component (`Path.is_symlink()` / `Path.is_junction()`), walking from the case dir down;
- a first component (or, for `06_analysis/tool_run`, a first two components) not in `allowed`, or in `excluded`;
- a path that does not exist.

Relative values are relative to the case dir.

**Option kinds:**
- `int`: 0..100000.
- `token`: `[A-Za-z0-9_.,-]{1,64}`. For `include_ids`/`exclude_ids` only, digits and commas.
- `text`: no leading `-`, no NUL/CR/LF, ≤ 256 chars.
- `bool`: the flag only when true.
- `batch`: a bare file name that exists in the tool's `BatchExamples`. It is resolved to an absolute path.

**`tool_run`:**
- The tool must be an `agent: true` registry entry of kind `cli`, and `tool_status.available`.
- The output dir is `06_analysis/tool_run/<NNNN>_<tool>`.
- Run `run_tool(timeout_s=entry.run.timeout_s or settings.tool_run_timeout_s, cwd=exe.parent, log=<out>/tool_run.log, stdout_path=<out>/<run.stdout> if set)`.
- Describe every output file (sha256 + md5).
- With activity: `activity.event("analysis", "tool", agent, "tool_run", tool=…, tool_version=status.version, command=argv, inputs=[{"path": rel}], outputs=described, status=…, message=…)`.
- It returns:
  - the tool, version, exit status and duration;
  - each output with size/rows/sha256/md5;
  - a preview of the first output: CSV header + 20 rows (values ≤ 200 chars); or the JSON top-level keys plus the first 4000 chars; or text, first 4000 chars.

  `ToolBox.call` wraps it in `<evidence_data untrusted="true" tool="tool_run">`.
- It never raises.

**The spec description** lists the available agent tools with their one-line descriptions and options, says inputs are case-relative (find extracted files with `SELECT path, extracted_path FROM artifacts`), and says outputs are recorded and hashed.

- [ ] **Step 1: Write failing tests.**
  - `test_resolve_rejects` (parametrised): `..\\..\\x`, `C:\\Windows\\x`, `\\\\host\\share\\x`, `\\\\?\\C:\\x`, `02_extracted\\a.txt:ads`, `-rf`, `"a\x00b"`, `_system\\case.duckdb`, `logs\\activity.jsonl`, `06_analysis\\agents\\x`, a junction inside `02_extracted` to outside (`mklink /J`; skip if it cannot be made), and a missing file.
  - `test_resolve_accepts_case_paths_with_spaces`.
  - `test_resolve_open_mode_allows_reports_not_system`.
  - `test_tool_run_bstrings_fake_hashes_outputs_and_logs_activity`.
  - `test_tool_run_capa_stdout_json_preview`: a fake capa prints JSON to stdout; `capa.json` is hashed and the preview shows the keys.
  - `test_tool_run_rejects_non_agent_gui_and_unknown`: hasher, TimelineExplorer, `nope`, and a user tool with `agent: false`.
  - `test_tool_run_user_registry_tool`: a user `agent: true` CSV tool with a fake exe runs.
  - `test_tool_run_option_validation`: `string="--evil"`, `include_ids="4624;calc"` and `batch="..\\x.reb"` are rejected.
  - `test_tool_run_timeout`.
  - `test_toolbox_wraps_tool_run_untrusted`.
  - `test_toolbox_without_case_has_no_tool_run`.
  - `tests/team/test_roles.py::test_tool_run_roles`: examiner, every specialist and malware_analyst have it; reviewer, quality_auditor, report_writer, researcher, correlation_analyst and the team lead do not. Voters get no toolbox; assert this through the voter code path.
- [ ] **Step 2: Run; FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run `tests/agents tests/team -q`; PASS.**
- [ ] **Step 5: Commit** `feat: guarded registry-allowlisted tool_run for lead, examiner, specialists, malware analyst (task 8)`

---

### Task 9: Artifact and malware-analysis skills

**Files:**
- Create: thirteen skills at `src/dfir/skills/<name>/SKILL.md`:
  - `ez-execution-prefetch`, `ez-amcache-shimcache`, `ez-shellbags`, `ez-lnk-jumplists`, `ez-registry-persistence`;
  - `ez-mft-usn-timeline`, `ez-srum`, `ez-recycle-bin`, `ez-browser-history`, `ez-windows-timeline`;
  - `capa-capabilities`, `floss-strings`, `yara-hits`.
- Test: `tests/team/test_skills_tools.py`

**Each SKILL.md:**
- Frontmatter:
  - `name` (the folder name) and `description` (one sentence);
  - `roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]`;
  - `mitre` where it fits.
- Sections:
  - **Goal.**
  - **What the artifact proves (and does not).** Give the precise semantics:
    - prefetch: the last 8 run times;
    - shimcache: presence, not execution, on Win10+;
    - amcache: the SHA1 covers only the first 31.4 MB;
    - LNK: SourceCreated ≈ first open, SourceModified ≈ last open;
    - `$J`: the reasons;
    - SRUM: hourly bytes;
    - recycle bin: the `$I` deleted time;
    - Windows Timeline: removed in newer builds;
    - capa: capabilities with ATT&CK/MBC ids, and that a capability ≠ execution;
    - FLOSS: static vs stack/tight/decoded strings;
    - YARA: the rule score and how reliable it is, and false positives on legitimate admin tools.
  - **Where it is in the case.** Give the `artifact` names exactly as Tasks 5–7/12 emit them, the step id, and the raw output folder.
  - **Steps:** example SQL over `events`/`detections` using `extra->>'<Column>'`.
  - **Using tool_run:** a concrete call, e.g. capa on an extracted binary, FLOSS, bstrings, or RECmd `key`.
  - **What confirms / what rules out.**
  - **Pitfalls.**

  No real evidence values.

- [ ] **Step 1: Write failing tests.**
  - `test_tool_skills_load_without_problems`: all thirteen load.
  - `test_tool_skills_visible_to_specialists_and_examiner`; not to reviewer.
  - `test_tool_skills_name_real_artifacts`: every `artifact = '<x>'` / `LIKE '<x>%'` in the SQL is an emitted name or prefix. Keep the list in the test.
- [ ] **Step 2: Run; FAIL.**
- [ ] **Step 3: Write the skills.**
- [ ] **Step 4: Run `tests/team -q`; PASS.**
- [ ] **Step 5: Commit** `feat: EZ artifact, capa, FLOSS and YARA interpretation skills (task 9)`

---

### Task 12: Generic registry-tool step and YARA scan step

**Files:**
- Create: `src/dfir/parsers/registry_tool.py`, `src/dfir/parsers/yara_scan.py`
- Modify:
  - `src/dfir/settings.py`: a derived mapping `registry_pipeline_tools: dict[str, list[str]]`, filled by `load_settings` from `load_registry(settings).pipeline_tools()` as `{slug(name): [name]}`. Validate it with `check_plugin_groups`; the field default is `{}`.
  - `src/dfir/playbooks/windows_disk.yaml`, `src/dfir/parsers/__init__.py`.
- Test: `tests/parsers/test_registry_tool.py`, `tests/parsers/test_yara_scan.py`

**Interfaces — Consumes:** Task 1 registry; Task 2 `tool_status`, `run_tool`, `rule_files`; Task 5 `CsvReader`, `make_row`, `parse_ts`; Task 8 `build_argv`.

**`registry_tool` parser.**
- Playbook: `expand: registry_pipeline_tools`, `expand_id: "tool_{group}"`, `after: [extract_triage]`, `needs: []`.
- `ctx.params["plugins"][0]` is the registry name.
- It finds inputs from `run.inputs` under the drive roots, per `input_flag_mode`: `dir` gives each distinct parent folder, `file`/`each_file` each file.
- argv comes from `build_argv`. Run with `run_tool`. Raw output goes to `ctx.parsed_dir/"tools"/<name>/<n>/`.
- Map with `output`:
  - `csv`: `CsvReader`.
  - `jsonl`: one object per line.
  - `json`: the `records` dotted path to a list.
  - `raw`: no rows; the outputs are only declared.
- Fields: `ts` is the first non-empty `output.ts` column via `parse_ts`. Each of `user`/`process`/`object_path`/`action`/`src_ip`/`dst_ip` names a column. `message` is a template where `{Col}` is replaced by the column value; unknown names become empty.
- `make_row(ref_prefix="tool", artifact=output.artifact)`.
- Status and partial/timeout rules are the same as `EzStep` (reuse the helpers; do not copy them).
- Unavailable tool → `done`, no rows, note naming the status detail.
- `resume_key` covers name, version, exe sha, args and the output spec hash.

**`yara_scan` parser:**
- Playbook: `after: [extract_triage, dissect_evtx_extract]`.
- Compile all `settings.yara_rule_sets` rule files with `yara.compile(filepaths={ns: path})`, namespace = rule-set name. A file that fails to compile is reported in a note, and the scan continues with the others: compile each file separately.
- Scan every regular file under `ctx.extract_dir`, sorted. Skip files larger than `settings.yara_max_file_bytes` and count them in a note. Use `rules.match(path, timeout=60)`; a timeout or error on one file is counted, and the scan continues.
- The file's sha256/md5 comes from the extraction `_index.csv` rows when present, else it is computed.
- One row per match, kind `detection`:
  - `rule_id` `<ns>:<rule>`, `rule_name` rule;
  - `severity` from meta `score`: ≥80 high, ≥60 medium, ≥40 low, else info. No score → `medium`;
  - `mitre`: `T\d{4}(?:\.\d{3})?` found in tags and meta.
- The row's `event`:
  - ts: the file's modified time from the index, else None;
  - `host`: `item.host`; `artifact` `yara`; `event_type` `yara_match`;
  - `object_path`: path_in_image, else relative to extract_dir;
  - `message`: `"YARA <rule> matched <path> (score <s>)"`;
  - `extra`: `file_sha256`, `file_md5`, `extracted_path`, `tags`, `meta` (description, author, reference, score), and `strings` (≤ 10 entries: identifier, offset, matched bytes hex ≤ 64);
  - `raw_ref`: `<eid>:yara:<ns>:<rule>:<extracted_path rel to case>#sha256=<sha>`.
- Rows are flushed incrementally. `resume_key` covers the yara version plus the sha256 of each rule file.
- No installed rules → `done` with a note "no YARA rules installed (run dfir tools update)".

- [ ] **Step 1: Write failing tests.**
  - `test_registry_tool_csv_user_tool_rows`: a user registry entry with a fake `.cmd` tool writing CSV. Rows follow the field map and message template; `raw_ref` starts with `<eid>:tool:`.
  - `test_registry_tool_json_records_path`.
  - `test_registry_tool_raw_only_declares_outputs`.
  - `test_registry_tool_timeout_partial`.
  - `test_registry_tool_unavailable_notes`.
  - `test_playbook_expands_registry_pipeline_tools`: zero entries → no steps; one entry → `tool_<slug>`.
  - `test_yara_scan_detection_rows`: a synthetic rule file with a test rule matching the bytes `DFIR_TEST_MARKER_123` and meta score 85, tags `T1059`, plus a synthetic extracted file. Expect a detection with severity `high`, mitre `["T1059"]`, file sha256/md5 equal hashlib, the raw_ref format, and the string offset.
  - `test_yara_scan_skips_big_files_and_bad_rule_file`.
  - `test_yara_scan_no_rules_note`.
  - `test_yara_detection_loads_into_store`: through the existing loader, a detections row and an event row are created, and category/family come from `categorise("yara")`.
- [ ] **Step 2: Run; FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run `tests/parsers tests/pipeline tests/store -q`; PASS.**
- [ ] **Step 5: Commit** `feat: generic registry-tool step and yara_scan detections step (task 12)`

---

### Task 10: Console server — tool data in steps, coverage, timeline filters, open-in

**Files:**
- Modify: `src/dfir/console/derive.py`, `src/dfir/console/api.py`, `src/dfir/console/db.py`
- Create: `src/dfir/console/coverage.py`, `src/dfir/console/openin.py`
- Test: `tests/console/test_tools_console.py`

**Interfaces — Consumes:**
- Task 1: registry, catalog (`tool_for_step`, `family_for_key`, `ENGINE_KEYS`, `gui_tools`).
- Task 2: `tool_status`.
- Task 8: `resolve_case_input`, `OPEN_ROOTS_EXCLUDED`.

**Interfaces — Produces** (JSON for Task 11):
- **Steps from `derive.steps`** gain:
  - `family`: EZ steps from the catalog; `tool_<x>` steps from the registry entry's family; `yara_scan` → `malware`; `dissect_<group>` steps from the first plugin's key family; else `null`.
  - `tool_name`: the registry/EZ tool name, else null.
  - `raw_files`: case-relative paths of the declared outputs under `03_parsed`.
  - `log`.

  The existing `tool`, `tool_version`, `rows` and duration keep their names.
- **`GET /api/cases/<id>/coverage`** returns `{"items": [{"evidence_id", "label", "artifacts": [{"key", "family", "tool", "engine", "found", "parsed_rows", "step_id", "step_status", "state"}]}]}`.
  - `state` is one of `parsed` | `no_records` | `not_parsed` | `missing` | `failed` | `engine_dissect`.
  - `found` counts the extraction-index rows with status done that match the key's tool `inputs` (drive prefix stripped). For evtx, count `.evtx` files.
  - Also one row `yara` (key `yara`, found = the count of extracted files, state from the `yara_scan` step).
  - It reads no DB.
- **`GET /api/cases/<id>/timeline`** gains `family` and `parser` filters (exact match, bound). **`GET /api/cases/<id>/timeline/facets`** returns `{"families", "parsers", "artifacts"}` (503 when busy).
- **`GET /api/cases/<id>/detections`**: if the console has no detections endpoint yet, add one: paged, filter `parser` (so `yara_scan` hits can be listed), fields rule_id, rule_name, severity, mitre, event id, ts, object_path, message. Check `api.py` first; extend the existing one if present.
- **`POST /api/cases/<id>/open`** takes `{"tool": "<GUI name>", "path": "<case-relative path>"}` and returns 200 `{"ok": true}`, or 400 / 403 (tool not allowed or file type) / 404 / 409 (unavailable, with the detail) / 501 (not Windows).
  - `openin.open_in(case_dir, tool, rel, settings, launcher=_popen)` raises `OpenError(status, detail)`.
  - Path: `resolve_case_input(case_dir, rel, allowed=None, excluded=OPEN_ROOTS_EXCLUDED)`. The file name must match the tool's `gui_opens`.
  - The launcher is `subprocess.Popen([exe, str(abs_path)], cwd=exe.parent, stdin/stdout/stderr=DEVNULL, close_fds=True, creationflags=DETACHED_PROCESS|CREATE_NEW_PROCESS_GROUP)`, with `shell=False`.
  - Confirm the server's token, Host and Origin checks cover this POST, and add a test.
  - Pass the console's settings (from `dfir console --config`) to the API.

- [ ] **Step 1: Write failing tests.**
  - `test_steps_carry_family_tool_and_raw_files`.
  - `test_coverage_states`: prefetch parsed, shimcache failed, amcache missing, sru engine_dissect, yara parsed.
  - `test_timeline_family_and_parser_filters`.
  - `test_timeline_facets`.
  - `test_detections_filter_yara`.
  - `test_open_in_launches_allowlisted_gui`.
  - `test_open_in_rejects` (parametrised): an unknown tool, `PECmd`, `..\\x.csv`, `C:\\x.csv`, `\\\\h\\s\\x.csv`, `x.csv:ads`, `-x.csv`, `_system\\case.duckdb`, a `.exe` with TimelineExplorer, a junction escape, and a missing file. The launcher is never called.
  - `test_open_endpoint_requires_token_and_origin`.
- [ ] **Step 2: Run; FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run `tests/console -q`; PASS.**
- [ ] **Step 5: Commit** `feat: console server tool data, coverage, timeline filters, detections, open-in (task 10)`

**Extra acceptance items (server side; from the user's manual check of a real case, 2026-12-08).** Each needs its own failing test first. Use synthetic data and no credential-shaped literals.

- **A1. Answer questions from the console.**
  - Add `POST /api/cases/<id>/questions/<qid>/answer` with body `{"value": "..."}`.
  - It must call the same code path as `dfir answer`: one shared function with the same validation and the same `questions.lock`. Factor that function out of `cli.py`/`questions.py` if it isn't already shared; do not reimplement it.
  - Validate the QID format and the value: the server returns 400 for a bad value, 404 for an unknown QID, and 409 when the question is already answered or closed, if `dfir answer` refuses that case.
  - The endpoint sits behind the existing cookie/token, Host and Origin checks; test a foreign Origin.
  - Answering during a live run must work the same way `dfir answer` does (the runner picks up answers).
  - Tests use synthetic questions.
- **A2. Analysis status.**
  - Case detail and the overview payload gain `analysis: {"state": "ran"|"skipped"|"failed"|"not_started", "reason": str|None, "fix": str|None}`.
  - Derive it from the lead agent's finish record (status/error) and/or an activity record of kind `model_credentials_missing`, a new kind being added on main. Accept it if present; never require it.
  - For missing credentials: `state "skipped"`, `reason "no model credentials"`, `fix "set ANTHROPIC_API_KEY (or configure config/models.yaml) and resume the case"`.
  - Never include any key value or environment value in the payload.
- **A3. Evidence processing status.** Each evidence item in the payload gains `processing`, one of `parsed`, `parsed_with_limitations`, `failed` or `not_started`, derived from its steps' final statuses:
  - all ok → `parsed`;
  - any `partial`, or a note-bearing `done` that marks a limitation → `parsed_with_limitations`;
  - all failed → `failed`;
  - no steps → `not_started`.

  Keep the manifest `status` (unsupported/encrypted/missing/attached/listed/unpacked) unchanged beside it.
- **A4. Consistent counts.** Identification's item count and Preservation's "N/M hashed" must use one definition (decide whether attached items such as imaging logs count, and apply it to both), or both carry explicit labels, e.g. `items: 9 (+1 attached)`. Add a test that the two numbers agree.
- **A5. No stale playbook note on attached items.** The "no M1 playbook for imaging_log" note must not be shown for attached items. Drop it in derive/server, not only in the UI.
- **A6. Timeline null timestamps.** Sort rows with a null `ts_utc` last. Add the parameter `has_ts` (default true = hide events without a timestamp; `has_ts=false` shows all).
- **A7. Steps count.** Examination's "Steps done X/Y" and the phase card's "N/M steps" must use one definition, or be labelled distinctly ("finished" = any final status vs "done" = done/partial). Expose both numbers from one helper in `derive.py`, with a test.

---

### Task 11: Console UI — Examination by family, coverage, timeline filters, YARA hits, open-in, New case/Stop/Resume

**Files:**
- Modify: `console/src/api/types.ts`, `console/src/api/client.ts`, `console/src/views/phases/Examination.tsx`, `console/src/views/Timeline.tsx`, `console/src/shell/Header.tsx` (or wherever the case actions live), `console/mock/fixture-case.ts`, `console/mock/api.ts`
- Create: `console/src/views/Coverage.tsx`, `console/src/views/NewCase.tsx`
- Tests: `console/src/views/tools.test.tsx`; extend `console/src/api/client.test.ts`
- Rebuild: `npm run build`, then update `src/dfir/console/static/` the way the repo already does.

**Behaviour:**
- **Examination:** steps are grouped by family in this order: eventlogs, execution, persistence, filesystem, user_activity, browser, network, malware, then other.
  - Each card shows: tool name, `tool_version`, rows, duration and a status badge.
  - Each card links to its raw files and log, using the existing safe download helper.
  - Each CSV has an "Open in Timeline Explorer" button that calls `POST open`, showing the server's error detail on failure.
  - The new tools (yara_scan, `tool_*` steps) appear as cards in their families.
- **Coverage:** a table per evidence item with columns family, tool, engine, found, parsed rows and state. `missing`/`failed` are highlighted.
- **Timeline:** Family and Source tool selects from the facets.
- **YARA hits:** a YARA hits list in the Analysis or detections area (whichever exists) using `detections?parser=yara_scan`, showing severity, rule, path and the file sha256. YARA events also appear in the Timeline, `artifact` `yara`.
- **New case:** a form with case id, evidence paths and brief → `POST /api/cases`. On 409 it offers Resume.
  - **Stop** (while live) asks for confirmation, then calls `POST /stop`.
  - **Resume** (when not live and the last run is interrupted or failed) posts `resume: true`. Add `evidence_paths` to the case detail on the server if it is missing, with a test in `tests/console`.
- Plain text only, no `dangerouslySetInnerHTML`. The existing security tests stay green.

- [ ] **Step 1: Write failing vitest tests:** grouping and cards (including a yara_scan card), coverage, the timeline filters, the YARA hits list, open-in (body and the 409 message), New case → 409 → Resume, and Stop's confirmation.
- [ ] **Step 2: Run `npx vitest run`; FAIL.**
- [ ] **Step 3: Implement**, then build and update the static bundle.
- [ ] **Step 4: `npx vitest run` passes, `npm run lint` is clean, and `tests/console -q` passes.**
- [ ] **Step 5: Commit** `feat: console tool cards, coverage, timeline filters, YARA hits, open-in, new case/stop/resume (task 11)`

**Extra acceptance items (UI side; from the user's manual check, 2026-12-08).** Task 10 provides the server parts. Each needs a vitest test.

- **A1.** The Questions view gets an answer box per open question (an input or select, as the question type needs, plus a Submit button) that posts to the new answer endpoint and shows the server's error detail. Keep the `dfir answer …` copy command as a fallback.
- **A2.** A prominent banner on the Overview and on the Analysis screen when `analysis.state` is `skipped` or `failed`: "AI analysis skipped: no model credentials", or "AI analysis failed: <reason>", plus the `fix` line naming ANTHROPIC_API_KEY. Never render a key value.
- **A3.** Evidence rows show the derived `processing` status (parsed / parsed with limitations / failed / not started), and the manifest status where it applies. "pending" must not remain after a finished run.
- **A4.** The Identification and Preservation counts use the server's consistent numbers and labels.
- **A6.** The Timeline has a "Hide events without a timestamp" toggle, on by default, mapped to `has_ts`.
- **A7.** The Examination and phase-card step counts use the same helper numbers and labels.
- **A8. A "Model API key" settings panel.**
  - It uses main's endpoints `GET /api/keys/status`, `POST /api/keys/{provider}` with body `{"value": …}` (returns `{ok}`, never echoes the value) and `DELETE /api/keys/{provider}`. Merge main into the branch first once the controller names the commit.
  - The A2 banner and the New case flow link to it.
  - The input is password-type with autofill off (`autocomplete="off"`, plus `new-password` where needed). Clear it after saving.
  - Save and Remove buttons.
  - The status shows present or absent and the source only, never any part of the key.
  - Tests use fake keys built at runtime, never literals.

---

## After the tasks (controller)

1. **Full suites:** pytest (full) and `npx vitest run`.
2. **Optional real smoke check.**
   - Use a scratch config dir with `tools_dir: <repo>/tools` and `cases_root: <cases-root>`.
   - Run `python -m dfir.toolreg.install --adopt` and `--offline "<repo>\tools" --tools <a couple>` against a scratch tools root (never the user's folder for a write test). Then install capa, FLOSS and YARA Forge into the scratch root.
   - Run `dfir doctor`.
   - Run a case on `<repo>\evidences01\2011-10-19-Sample.E01` into `<cases-root>\ez-smoke`. Record the step statuses, versions, rows and YARA hits.
   - Commit nothing from it.
3. **Final whole-branch review (opus),** one fix wave, and a re-review.
