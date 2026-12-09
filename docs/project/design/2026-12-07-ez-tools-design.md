# EZ tools milestone: design note (local only, never committed)

Branch `claude/ez-tools-75894f`, base `int-trial` (H2 + Plan B console + G1 team).

## 1. Facts found before designing (2026-12-07)

- **The official source has moved.**
  - Eric Zimmerman's `Get-ZimmermanTools.ps1` (master) says the .NET 9 builds are no longer published.
  - The current .NET builds are at `https://download.ericzimmermanstools.com/net/<Tool>.zip`. The script maps `-NetVersion 9` to 10.
  - There is no published hash index. The script tracks the `ETag` and sends `User-Agent: Get-ZimmermanTools`.
  - Maps (EvtxECmd, SQLECmd) and RECmd BatchExamples are bundled in the zips. `<exe> --sync` refreshes them.
- **Local tools** are at `<repo>\tools\eztools\<Tool>\`: versions 2026.10–2026.11, signer `CN=ZimTech LLC`.
  - Some exes are nested: `EvtxECmd\EvtxeCmd\EvtxECmd.exe`, `RECmd\RECmd\RECmd.exe`, `SQLECmd\SQLECmd\SQLECmd.exe`, and the GUIs at `<Tool>\<Tool>\<Tool>.exe`. Exe lookup must be recursive and case-insensitive.
  - AmcacheParser, SQLECmd and WxTCmd are framework-dependent `net10.0` builds (they ship `*.runtimeconfig.json`). They fail on this machine, which has only .NET 8 and 9, with "You must install or update .NET".
  - The single-file tools (PECmd, LECmd, …) run.
- **The runtime check is therefore per tool, not a blanket ".NET 9 check".**
  - Doctor names the exact runtime that is missing (`winget install Microsoft.DotNet.Runtime.10`, or Desktop Runtime for the GUIs). It never installs it.
  - A tool whose runtime is missing counts as unavailable, and its artifact falls back to Dissect.
- The user's zip folder `<repo>\eztools\` is no longer on disk.
  - Offline mode is tested with synthetic zips.
  - The smoke check uses "adopt" (see decision 2).

## 2. Decisions

1. **Catalog** (`src/dfir/eztools/catalog.py`): the single table of tools.
   - It records name, exe, cli/gui, pipeline step id, artifact-engine keys, family, input globs and data dirs.
   - The installer, doctor, steps, `ez_run`, the console and the coverage view all read it.
2. **Install is Python, driven by install.ps1.**
   - `dfir.eztools.install` downloads the zips (or reads local zips) and extracts them zip-slip-safe into a staging folder.
   - It verifies every `.exe` with Authenticode. It accepts status Valid with signer CN `ZimTech LLC` or `Eric R. Zimmerman`, deletes anything else and keeps the old install.
   - It probes the runtime and swaps the new folder in atomically.
   - It records `tools/eztools/ez-manifest.json`: zip and exe sha256 + md5, file version, signer, ETag/URL or local zip, runtime, and whether the tool runs.
   - `--adopt` builds manifest entries for tools already extracted and verified, with null zip hashes.
   - install.ps1 gains `-EzToolsZipDir`.
   - `dfir tools update-ez` refreshes the tools with a conditional GET by ETag, and the maps with `--sync-maps`.
   - KAPE is never downloaded.
3. **Availability** (`dfir.eztools.status.tool_status`): a tool is available only when all of these hold:
   - the manifest has an entry for it, with signature Valid;
   - the exe exists and its sha256 matches the manifest (cached by path + mtime + size);
   - the runtime is OK.

   Otherwise it is unavailable with a reason code: `missing`, `bad_signature`, `changed`, `runtime_missing` or `no_manifest`.
4. **Engine selection.** Each EZ step owns its artifact families. The setting `artifact_engine: {key: ez|dissect|both}` (default `ez`) decides per key:
   - **`ez`:** the EZ step parses the key. If the tool is unavailable or its input is missing, the step runs the Dissect fallback plugins itself, in-process, so there is one owner and never duplicates. The `dissect_<group>` steps skip plugins whose key is `ez`, with a note naming the owning step.
   - **`dissect`:** the EZ step does nothing for that key (skipped note), and the Dissect groups run the plugins.
   - **`both`:** both run, deliberately.
   - Plugin→key matching is the exact name or `<prefix>.` (so `mft` matches `mft.records`). This way the quick-wins groups (mft, usnjrnl, registry_activity, sru) compose without duplicates.
5. **Steps.**
   - Each tool is one registered parser (`ez_pecmd`, …) in `windows_disk.yaml`, with `after: [extract_triage]`. That is ordering only, so a failed extraction still allows the Dissect fallback.
   - EvtxECmd runs with `after: [dissect_evtx_extract]`.
   - The tool's timeout is the step timeout − 60 s; on timeout its process tree is killed (psutil). Stdout and stderr go to `<tool>.log` in the work dir.
   - Raw CSVs go to `03_parsed/<label>/ez/<Tool>/`, per evidence label because several items can share a case. They are excluded from `prune_stale_exports`.
   - CSV → `rows.jsonl` is streamed and flushed, so it survives a runner timeout.
   - `raw_ref = <eid>:ez:<Tool>:<csv path rel. to case>#L<first physical line of the record>`.
   - The resume key is tool version + exe sha256 + maps fingerprint + engine choice. An unavailable tool keys on its reason, so installing it reruns the step.
6. **Triage targets** add:
   - hive transaction logs, `$LogFile` and `$Extend/$UsnJrnl:$J`;
   - `$Recycle.Bin/*/$I*`, RecentFileCache.bcf and ActivitiesCache.db (plus -wal);
   - the whole `sru` folder.

   `$J` is an alternate data stream, read through dissect's NTFS record. It is copied sparse-aware: all-zero 1 MiB chunks are hashed but not written, and the file is flagged sparse. Its cap counts the bytes actually written. `_NOTE_USN` is removed.
7. **`ez_run` agent tool.**
   - It runs allowlisted CLI tools only, with structured options per tool, never free argv.
   - Inputs must resolve inside the case under `02_extracted`, `03_parsed`, `01_evidence` or `06_analysis/ez_run`. Outputs go to `06_analysis/ez_run/<NNNN>_<tool>/`.
   - The timeout is `ez_run_timeout_s`, with a process-tree kill.
   - Every output is hashed (sha256 + md5) and recorded as an activity event.
   - The result is a summary plus a CSV preview, wrapped in `<evidence_data untrusted>`.
   - Who gets it: the single lead, the Examiner, the specialists and the Malware Analyst. Not the Reviewer, Quality Auditor, Report Writer, Researcher or voters.
8. **Skills:** ten new `src/dfir/skills/ez-*/SKILL.md` files, for examiner, specialist, malware_analyst, correlation_analyst and lead.
9. **Console.**
   - Server: steps gain `family`, `tool`, `tool_version`, `raw_files` and `log`.
   - Server: a new `GET coverage` endpoint, plus `family` and `parser` filters on the timeline and `GET timeline/facets`.
   - Server: a new `POST open` endpoint launches an allowlisted installed GUI on a case-relative file, with path-injection checks.
   - UI: the Examination screen is grouped by family, with tool cards.
   - UI: new views and controls: a Coverage view, Timeline filters, "Open in …" buttons, and New case / Stop / Resume.

## 3. Out of scope / gaps accepted

- EvtxECmd is not added to the loose-EVTX playbook, which already uses evtx_parse.
- `bstrings`, `rla` and `hasher` are not pipeline steps. bstrings and rla are reachable through `ez_run`; hasher is a GUI.
- `$LogFile` is extracted but not parsed.
- There is no Dissect fallback for jump lists; their absence is reported as a limitation.
