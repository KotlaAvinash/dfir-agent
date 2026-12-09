# Plan D — Case folder (layout 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The investigator chooses (or is asked for) the case folder, and every case is written in the numbered, self-explaining layout 2: evidence register, mirrored extracted files, parsed CSVs per category, timelines, a `CASE_README.md`, with tool scratch hidden in `_system\`.

**Architecture:** `Case` owns every path (one place). The CLI resolves and checks the case folder before anything else. Intake gains a short Dissect probe (host/OS) and stable labels. A new `extract_triage` pipeline step copies triage files out of Windows images into `02_extracted\<label>\` (EVTX extraction moves there too, Hayabusa reads from it). After the pipeline, an exporter streams the case DB into `03_parsed\` and `05_timeline\`. Phase ends refresh `CASE_README.md` and `evidence_register.csv`.

**Tech Stack:** Python 3.12 (`.venv`), typer, dissect.target, DuckDB 2.0.1, pytest.

**Spec:** `docs/design/2026-12-04-case-structure-and-log-intelligence-design.md` §3, §4, §11 (items 1, 2, 4, 5, 7). Activity-log rules: `docs/design/2026-12-04-analyst-console-design.md` §5.1/§5.1a.

## Global Constraints

- Python 3.12 venv only: run tests with `.\.venv\Scripts\python.exe -m pytest -q` (never the system Python 3.14).
- Evidence is only ever read; nothing is written next to or inside an evidence input path.
- Never commit or push evidence, case folders, `docs/plans/`, `docs/design/*.md`, `tools/`.
- Layout version is the integer `2`, stored in `case.json` as `"layout": 2`.
- Folder names exactly: `00_brief`, `01_evidence`, `02_extracted`, `03_parsed`, `04_detections`, `05_timeline`, `06_analysis`, `07_reports`, `logs`, `_system`; files `CASE_README.md`, `case.json`.
- Label = `<prefix><nnn>_<name>`, prefix by kind: disk kinds (`ewf`, `raw_disk`, `vmdk`, `vhd`, `vhdx`) `E`, `memory` `M`, `pcap`/network `N`, logs (`evtx`, `text_log`, `cloudtrail_json`, `registry_hive`) `L`, everything else `X`; `nnn` = the number in `evidence_id` (`E007` → `007`). Name sanitised to `[A-Za-z0-9._-]` (others → `-`, runs collapsed, trimmed of `-._`), max 40 chars, fallback `item`. Labels unique case-insensitively (suffix `-2`, `-3`…). A label never changes once saved.
- `evidence_id` stays `E001…` for every kind; labels are display/folder names only.
- Parsed/timeline CSVs: UTF-8 with BOM (`utf-8-sig`), `ts_utc` first column, `raw_ref` then `source_file` last; cells beginning with `=`, `+`, `-`, `@` get a leading `'` (same rule as `report/markdown.py::_csv_safe`, reuse it).
- Every file the tool writes is declared in the activity log (Plan A); `_log_inventory` must report 0 undeclared files in the e2e test.
- Logging never raises into a run; a failed export/extract/README write is a limitation, never an abort.
- Non-interactive run with no case location → exit code 2, message `error: no case folder given — pass --case-dir`.

## Review Focus

1. **Re-running on the same case** (resume, and evidence changed): extracted files are read-only — re-extraction must clear the flag first and must not duplicate files or `_index.csv` rows. Test in Task 4.
2. **Windows path limits / odd names in images**: a mirrored path over 260 chars, or a name with `:`/`*`/trailing dot, is skipped and recorded in `_index.csv` with `status=skipped` and the reason — never a crash. Test in Task 4.
3. **Two images with the same hostname, or no hostname** → distinct labels (`E001_WS01`, `E002_WS01-2`; no host → file stem). Test in Task 3.
4. **Interrupted or failing export** never leaves a complete-looking CSV: write `<name>.csv.tmp` then `os.replace`. Test in Task 5.
5. **Folder selected that contains an evidence input, or sits inside one** (e.g. case dir = `D:\evidence\case`) is refused even when paths differ in case or use `..`. Test in Task 2.

---

### Task 1: Layout-2 paths in `Case`, moved consumers

**Files:**
- Modify: `src/dfir/case.py`, `src/dfir/activity.py:252` (master path), `src/dfir/activity_export.py` (`read_activity`, `zip_phase_logs`, `_excluded`, `inventory_undeclared`), `src/dfir/cli.py` (`_write_activity_exports`, `_log_inventory` users of paths), `src/dfir/agents/lead.py:141`, `src/dfir/pipeline/runner.py:308`, `src/dfir/report/markdown.py:198`
- Test: `tests/test_case.py`, plus every test that hard-codes an old path (≈50 references: grep `report_dir|agents_dir|activity.jsonl|"report"|"work"` in `tests/`)

**Interfaces:**
- Produces on `Case` (all `Path`, absolute):
  `brief_dir=00_brief`, `brief_path=00_brief/brief.md`, `evidence_dir=01_evidence`, `register_path=01_evidence/evidence_register.csv`, `custody_path=01_evidence/custody.log`, `extracted_dir=02_extracted`, `parsed_dir=03_parsed`, `detections_dir=04_detections`, `timeline_dir=05_timeline`, `analysis_dir=06_analysis`, `agents_dir=06_analysis/agents`, `reports_dir=07_reports`, `interim_dir=07_reports/interim`, `report_dir=07_reports/final`, `logs_dir=logs`, `activity_path=logs/activity.jsonl`, `system_dir=_system`, `db_path=_system/case.duckdb`, `manifest_path=_system/manifest.json`, `state_dir=_system/state`, `work_dir=_system/work`, `readme_path=CASE_README.md`, `meta_path=case.json`.
- `Case.at(path: Path) -> Case` — opens/creates layout 2 at an absolute folder (creates all dirs above); `Case.open(root, case_id)` keeps working as `Case.at(validate_id(root, case_id))`.
- `Case.meta() -> dict` / `Case.write_meta(meta: dict) -> None` (atomic, like `save_state`).
- `LayoutError(ValueError)` raised by `Case.at` when the folder has a `case.json` with `layout != 2`, or has `manifest.json`/`case.duckdb` at its top level (layout 1).
- `ActivityLog(case_dir, …)` writes to `case_dir/logs/activity.jsonl`; `read_activity(case_dir)` reads the same.

- [ ] **Step 1: Write failing tests** in `tests/test_case.py`:
  `test_layout2_dirs_created` (every directory listed above exists after `Case.at(tmp)`),
  `test_paths_are_layout2` (spot-check `db_path`, `custody_path`, `report_dir`, `activity_path` exact relative parts),
  `test_layout1_folder_refused` (tmp with `manifest.json` at top → `LayoutError`),
  `test_case_json_other_layout_refused` (`{"layout": 1}` → `LayoutError`),
  `test_meta_roundtrip`.
- [ ] **Step 2: Run** `.\.venv\Scripts\python.exe -m pytest tests/test_case.py -q` — expect FAIL.
- [ ] **Step 3: Implement** the properties, `at`, meta, `LayoutError`; switch every consumer listed under Files to the `Case`/activity properties (no string paths left: `grep -rn '"activity.jsonl"\|/ "report"\|/ "work"' src/` returns only `case.py`/`activity.py` definitions).
- [ ] **Step 4: Update old-path tests** to use the properties; run the full suite — expect all pass (377+ new).
- [ ] **Step 5: Commit** `refactor: case layout 2 paths in one place`.

### Task 2: Choosing and checking the case folder

**Files:**
- Create: `src/dfir/case_folder.py`
- Modify: `src/dfir/cli.py` (`run` options and start), `src/dfir/settings.py` (+`cases_root: Path | None = None`), `config/settings.yaml`
- Test: `tests/test_case_folder.py`, `tests/test_cli_e2e.py`

**Interfaces:**
- `@dataclass FolderCheck: ok: bool; errors: list[str]; warnings: list[str]; resume: bool`
- `check_case_folder(folder: Path, evidence: list[Path], repo_root: Path | None, evidence_bytes: int) -> FolderCheck` — pure rules from design §3: (1) folder inside an evidence input or an evidence input inside folder → error; (2) inside `repo_root` → warning; (3) not writable → error (probe create/delete `.dfir-write-test`); (4) free space `< 1 GiB` → error, `< evidence_bytes` → warning; (5) `case.json` present → `resume=True`; non-empty without `case.json` → error `not a dfir case folder`. Paths compared with `Path.resolve()` and `os.path.normcase`.
- `repo_root() -> Path | None` — the tool's checkout if `Path(dfir.__file__).parents[2] / ".git"` exists.
- `default_case_folder(settings, case_name) -> Path` — `settings.cases_root / case_name`; when `cases_root` is None: `repo_root().parent / "dfir-cases" / case_name` (outside the repo; deviation from design's `<repo>\cases`, which rule 2 would warn on), else `Path.home() / "dfir-cases" / case_name`.
- CLI `run` options: `--case-dir PATH` (new), `--case NAME` (now optional), `--cases-dir PATH` (default None), `--investigator TEXT` (optional).
  Resolution: `--case-dir` wins; else `--case` + `--cases-dir` (or `--case` + default root, still "given"); else interactive (`sys.stdin.isatty()`): `typer.prompt("Case name", default=<first evidence stem>)`, then `typer.prompt("Where should this case be saved?", default=str(default_case_folder(...)))`, then `typer.prompt("Investigator (optional)", default="")`; else exit 2 with the exact Global Constraints message.
  Errors → print each, exit 2. Warnings → interactive: `typer.confirm(..., default=False)` (no → exit 2); non-interactive: print and continue, except the repo-inside warning which is an error when non-interactive.
- New case: `case.json` = `{"layout": 2, "case": name, "created_utc", "tool_version", "investigator", "evidence_inputs": [abs paths]}`, declared in the activity log (`system`, `case_opened` outputs). Resume: inputs merged (union) and rewritten.

- [ ] **Step 1: Failing tests** `tests/test_case_folder.py`: one per rule — `test_inside_evidence_refused`, `test_contains_evidence_refused`, `test_case_and_dotdot_variants_refused` (Review Focus 5: `D:\Ev\..\Ev\case`, different letter case), `test_inside_repo_warns`, `test_unwritable_refused` (monkeypatch the probe to raise `PermissionError`), `test_low_space_refused_and_warned` (monkeypatch `shutil.disk_usage`), `test_foreign_nonempty_refused`, `test_existing_case_resumes`, `test_empty_folder_ok`, `test_default_folder_outside_repo`.
- [ ] **Step 2: Failing CLI tests** in `tests/test_cli_e2e.py`: `test_no_location_non_tty_exit_2` (message exact), `test_case_dir_option_creates_layout2_and_case_json`, `test_interactive_prompts_used` (monkeypatch `sys.stdin.isatty` → True and feed input via `CliRunner.invoke(input="c1\n<dir>\n\n")`), `test_case_dir_inside_evidence_exit_2`, `test_layout1_case_exit_2`. Existing tests switch from `--case` + cwd to `--case-dir`.
- [ ] **Step 3: Run** — FAIL. **Step 4: Implement.** **Step 5: Run full suite** — PASS.
- [ ] **Step 6: Commit** `feat: case folder selection, checks and case.json`.

### Task 3: Identification probe, labels and the evidence register

**Files:**
- Create: `src/dfir/intake/probe.py`, `src/dfir/intake/labels.py`, `src/dfir/intake/register.py`
- Modify: `src/dfir/intake/manifest.py` (`EvidenceItem` + `label: str | None = None`, `host: str | None = None`, `os: str | None = None`, `filesystems: list[str]`), `src/dfir/cli.py` (`intake` stage), `src/dfir/settings.py` (+`probe_timeout_s: int = 120`)
- Test: `tests/intake/test_probe.py`, `tests/intake/test_labels.py`, `tests/intake/test_register.py`

**Interfaces:**
- `@dataclass ProbeResult: host: str | None; os: str | None; filesystems: list[str]; error: str | None`
- `probe_disk(item: EvidenceItem, timeout_s: int) -> ProbeResult` — opens the image with `dissect.target.Target.open` in a spawned child process (same pattern as `pipeline/runner._child`: module-level function, result over a `Pipe`), kills it after `timeout_s`; any failure → `ProbeResult(None, None, [], "<reason>")`, never raises. Uses the same guarded close as `parsers/dissect_windows._close_all`.
- `make_label(item: EvidenceItem, taken: set[str]) -> str` — rules in Global Constraints; name = `item.host` for disk kinds when known, else `item.path.stem` (for EWF use the first segment's stem); adds the result lower-cased to `taken`.
- `assign_labels(manifest: Manifest) -> None` — labels only items with `label is None`, in `evidence_id` order, `taken` seeded from existing labels.
- `REGISTER_COLUMNS = ["evidence_id", "label", "host", "os", "kind", "log_type", "original_path", "segments", "size_bytes", "sha256", "md5", "acquisition_sha256", "acquisition_match", "status", "notes"]` (`log_type`, `acquisition_*` empty until Plan E).
- `write_register(case: Case, manifest: Manifest) -> OutputFile` — `.tmp` + `os.replace`, `utf-8-sig`, `segments` joined with `; `.
- CLI intake: after `build_manifest`, probe disk items that have no `host` yet (skip encrypted/unsupported), `assign_labels`, save manifest, `write_register`; one activity record per probe (`identification`, tool `dissect.target`, details host/os/error) and one `artifact_written` for the register. Register rewritten again after hashing (`preservation`) and at the end of the run.

- [ ] **Step 1: Failing tests** — labels: `test_disk_label_uses_host`, `test_same_host_gets_suffix` (Review Focus 3), `test_no_host_uses_stem`, `test_sanitise_and_truncate` (`"WS 01/évil:*"` → `WS-01-vil` style, ≤40), `test_prefix_by_kind` (one per prefix), `test_existing_label_never_changes`. Probe: `test_probe_returns_host_and_os` (monkeypatch a fake module-level target opener), `test_probe_timeout_returns_error` (child sleeps > timeout), `test_probe_exception_returns_error`. Register: `test_register_columns_and_bom`, `test_register_atomic` (no `.tmp` left).
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Run full suite** — PASS (cli e2e: register exists, labels in manifest).
- [ ] **Step 5: Commit** `feat: identification probe, evidence labels and register`.

### Task 4: Triage extraction into `02_extracted`

**Files:**
- Create: `src/dfir/parsers/extract_triage.py`, `src/dfir/store/artifacts.py`
- Modify: `src/dfir/pipeline/base.py` (`StepContext` + `extract_dir: Path | None = None`), `src/dfir/pipeline/runner.py` (set `extract_dir = case.extracted_dir / item.label` (fallback `evidence_id`); after a done step whose artifacts hold `extracted_index`, call `load_artifact_index`), `src/dfir/parsers/dissect_windows.py` (`DissectEvtxExtract` writes into `extract_dir/C/Windows/System32/winevt/Logs/` and returns that as `evtx_dir`; it also appends its rows to the same `_index.csv`), `src/dfir/playbooks/windows_disk.yaml` (+ step `extract_triage`, `needs: []`, `tier: fast`), `src/dfir/settings.py` + `config/settings.yaml` (`triage_targets`, `extract_max_bytes`)
- Test: `tests/parsers/test_extract_triage.py`, `tests/store/test_artifacts.py`, `tests/parsers/test_dissect_windows.py`

**Interfaces:**
- Settings: `triage_targets: list[str]` (globs relative to the system volume, `/` separators), default:
  `Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}`, `Windows/AppCompat/Programs/Amcache.hve`, `Users/*/NTUSER.DAT`, `Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat`, `Windows/Prefetch/*.pf`, `Windows/System32/sru/SRUDB.dat`, `$MFT`, `Users/*/AppData/Roaming/Microsoft/Windows/Recent/*.lnk`, `Users/*/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/*`, `Users/*/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/*`, `Windows/System32/Tasks/**`, `Users/*/AppData/Local/Google/Chrome/User Data/*/{History,Cookies,Web Data,Login Data}`, `Users/*/AppData/Local/Microsoft/Edge/User Data/*/{History,Cookies,Web Data}`, `Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite`, `Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt`, `Windows/System32/wbem/Repository/*`
  (brace sets are expanded by the parser itself). `$UsnJrnl:$J` is out of scope for Plan D (noted in the Examination limitations by the step).
- `extract_max_bytes: dict[str, int]` default `{"$MFT": 4294967296, "*": 2147483648}`; over cap → skipped with reason.
- `ExtractTriage.run(item, ctx) -> StepOutput` — opens like `_open_windows`; system volume `sysvol` mirrored under drive folder `C` (other mounted volumes keep their dissect name upper-cased); each file copied to `ctx.extract_dir/C/<original path>`, sha256 while copying, set read-only (`os.chmod(p, stat.S_IREAD)`); before writing, an existing file has its read-only flag cleared and is overwritten (Review Focus 1). Paths whose full Windows path would exceed 259 chars or contain `<>:"|?*` or end in `.`/space → `status=skipped`, reason (Review Focus 2). Returns `artifacts={"extracted_index": str(index), "count": n, "skipped": k}`, `outputs` = every extracted file (format by extension: `evtx`, `registry_hive`, `prefetch`, `sqlite`, `lnk`, `binary`).
- `_index.csv` columns: `path_in_image, extracted_path, size_bytes, sha256, mtime_utc, atime_utc, ctime_utc, btime_utc, status, reason, step`. Rewritten whole per step run for that step's rows (rows of the other step kept), so reruns never duplicate.
- `load_artifact_index(con, index_csv: Path, evidence_id: str) -> int` — replaces that evidence's rows in `artifacts` (`path`, `hashes` JSON `{"sha256"}`, `extracted_path`, `recovered=false`) for `status=done` rows; `delete_evidence_rows` also clears `artifacts` for the evidence.
- Hayabusa unchanged in code: it keeps reading `evtx_dir` from its dependency, which now points into `02_extracted`.

- [ ] **Step 1: Failing tests** with a fake Dissect target (extend `tests/fixtures` style; a fake `fs.path()` tree over a temp dir): `test_mirrors_original_paths`, `test_index_has_hash_and_times`, `test_files_read_only`, `test_rerun_overwrites_read_only_without_duplicates` (RF1), `test_long_or_illegal_path_skipped_with_reason` (RF2), `test_size_cap_skipped`, `test_brace_and_star_globs_expand`, `test_one_unreadable_file_does_not_stop_others`; `test_evtx_extract_writes_into_extract_dir` (dissect_windows); `test_load_artifact_index_replaces_rows`, `test_delete_evidence_rows_clears_artifacts`; runner: `test_extract_dir_set_from_label`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: triage extraction into 02_extracted with hashed index`.

### Task 5: Event categories and the parsed / timeline exports

**Files:**
- Create: `src/dfir/export/__init__.py`, `src/dfir/export/parsed.py`
- Modify: `src/dfir/store/schema.py` (`events` + `category VARCHAR, family VARCHAR, source_file VARCHAR`; `ALTER TABLE events ADD COLUMN IF NOT EXISTS` for each, so the DDL is idempotent), `src/dfir/store/loader.py` (accept `source_file` row field; set `category`/`family` via `categorise(artifact)`), `src/dfir/parsers/dissect_windows.py::record_to_row` (+`"source_file": src or None`), `src/dfir/parsers/hayabusa.py` (detection events: `source_file` = the EVTX file name Hayabusa reports), `src/dfir/settings.py` + `config/settings.yaml` (`artifact_categories`, `category_families`), `src/dfir/cli.py` (call exporter at the end of examination)
- Test: `tests/store/test_loader.py` (extend), `tests/export/test_parsed.py`

**Interfaces:**
- Settings `artifact_categories: dict[str, str]` — artifact name or prefix (prefix match on `.`-separated name, longest wins) → category; default from design §4.3 table: `evtx→eventlogs`, `prefetch|amcache|shimcache|bam→execution`, `services|runkeys|tasks|autoruns→persistence`, `users|sam→accounts`, `mft|usnjrnl|lnk|jumplist|recyclebin→filesystem`, `browser→browser`, `registry→registry`, `hayabusa→eventlogs`; unknown → `other`.
- Settings `category_families: dict[str, str]` — design §11.1: `eventlogs→eventlogs`, `execution|persistence|registry|accounts→execution_persistence`, `filesystem→filesystem`, `browser→browser`, `edr→edr`, `proxy→proxy`, `syslog|auth→linux_logs`, `web→web`, `cloud→cloud`, `other→other`.
- `categorise(artifact: str, settings: Settings) -> tuple[str, str]` (category, family) in `export/parsed.py`, imported by the loader (loader gets `settings` passed from the runner; default maps used when `None`).
- `export_parsed(con, case: Case, manifest: Manifest, settings: Settings) -> list[OutputFile]` — for each (evidence, category, artifact) with rows: `03_parsed/<label>/<category>/<artifact>.csv`; `evtx` split per channel (`extra->>'Channel'`, file `evtx_<Channel sanitised>.csv`, missing channel → `evtx_unknown.csv`). Columns: `ts_utc, host, user, event_type, process, pid, parent_process, src_ip, dst_ip, object_path, action, message`, then the artifact's `extra` keys (union in first-seen order, max 200; remainder in an `extra` JSON column), then `raw_ref, source_file`. Rows ordered by `ts_utc NULLS LAST, id`. Streams with `fetchmany(10_000)`; writes `.csv.tmp` then `os.replace` (Review Focus 4). Detections (Hayabusa) → `04_detections/<label>/hayabusa.csv` (rule, severity, mitre, ts, host, message, raw_ref).
- `export_timeline(con, case, manifest) -> list[OutputFile]` — `05_timeline/super-timeline.csv` (all events with a timestamp, columns: `ts_utc, label, host, category, artifact, event_type, user, process, message, raw_ref, source_file`) and `05_timeline/by-host/<host sanitised>.csv`.
- `write_parsed_index(case, files: list[OutputFile]) -> OutputFile` — `03_parsed/_index.csv`: `evidence_id, label, category, artifact, path, rows, sha256, tool`.
- CLI: after the pipeline stage, a new stage `export` (phase `examination`) runs the three with the loader-type connection (`open_store`, external access on), each file declared via the activity log; failure → limitation.

- [ ] **Step 1: Failing tests**: `test_categorise_prefix_longest_wins`, `test_categorise_unknown_is_other`, loader `test_category_family_source_file_set`; exporter (in-memory DB seeded with events): `test_one_csv_per_artifact_under_label_and_category`, `test_evtx_split_by_channel`, `test_extra_keys_flattened_and_capped_at_200`, `test_bom_and_column_order` (`ts_utc` first, `raw_ref, source_file` last), `test_formula_cells_escaped`, `test_rows_in_csv_equal_rows_in_db`, `test_failure_leaves_no_partial_csv` (RF4: make the writer raise after the first batch; no `.csv`, no `.tmp` left), `test_timeline_sorted_and_by_host`, `test_parsed_index_lists_every_file`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: parsed, detection and timeline exports by category`.

### Task 6: `CASE_README.md`, end-to-end and docs

**Files:**
- Create: `src/dfir/export/readme.py`
- Modify: `src/dfir/cli.py` (refresh README + register at each phase end and at the end of the run), `README.md` (Run / Outputs sections), local `docs/design/2026-12-04-analyst-console-design.md` (paths → layout 2; not committed)
- Test: `tests/export/test_readme.py`, `tests/test_cli_e2e.py`

**Interfaces:**
- `write_case_readme(case: Case, manifest: Manifest, phase_status: dict[str, str]) -> OutputFile` — sections: case name/investigator/created (from `case.json`), phase status table (5 phases: done/running/failed/not started), evidence table (label, kind, host, status, sha256 short), "Where things are" (one line per top-level folder, fixed text), "Open questions" (reads `_system/state/questions.json` if present; else "None"). Atomic write. Never raises (returns `None` and reports via activity on failure).
- CLI keeps `phase_status` updated in `begin`/`end` and calls the writer after each `end`, plus once before `run_finished`.

- [ ] **Step 1: Failing tests**: `test_readme_sections_present`, `test_readme_phase_status_reflects_run`, `test_readme_lists_open_questions`; e2e `test_layout2_full_run` (fake parsers + fake model as in `test_e2e_with_fake_parsers_and_model`, with `--case-dir`): asserts every top folder exists, `07_reports/final/report.md`, `01_evidence/evidence_register.csv`, `03_parsed/_index.csv`, `05_timeline/super-timeline.csv`, `CASE_README.md`, `logs/activity.jsonl`, and **no undeclared files** (inventory record absent).
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Real smoke run** (not a test): `.\.venv\Scripts\dfir.exe run --case-dir <cases-root>\smoke-d <repo>\evidences01` (no API key needed; lead fails gracefully) — check the tree by eye, then delete `<cases-root>\smoke-d`.
- [ ] **Step 6: Update `README.md`**: `--case-dir`, the prompt, the layout-2 tree (as in design §4) replacing the Outputs table; mention old-layout cases are refused.
- [ ] **Step 7: Commit** `feat: CASE_README and layout-2 docs` (README only; never `docs/design/*.md`).
