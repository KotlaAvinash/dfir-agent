# Plan E — Log intelligence Implementation Plan (rev 2, after gap review)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Loose logs — including logs inside zip triage packages — are identified like evidence (CrowdStrike, Zscaler, syslog, IIS, Autoruns…), grouped into stable log sources, parsed into the case store and `03_parsed`, with non-blocking questions to the analyst for anything unknown; FTK/ewfacquire acquisition logs and FTK file listings are matched to their images and verified.

**Architecture:** A `dfir.logs` package (encoding-aware streaming reader, time parsing, declarative YAML profiles, scoring with a cached single-pass sample) is used by intake to identify files and group them into log sources. A log source is an `EvidenceItem` (`evidence_id` stays `E00n`; only its label starts with `L`) with `members` and a stable `source_key`. A profile-driven `log_parse` step writes the standard `rows.jsonl`; categories come from the profile. Unknown/ambiguous sources, naive timestamps, inferred years and host-less sources raise questions in `QUESTIONS.md`; answers (`dfir answer`) persist on the item, always beat re-scoring, and are picked up even during a running case. Zip archives are unpacked safely into `02_extracted`. Acquisition logs are compared against a hash of the image *content* (`media_hash`).

**Tech Stack:** Python 3.12 (`.venv`), PyYAML, zipfile/gzip (stdlib), optional `7z.exe` (from the tools list), dissect.evidence (EWF stream), DuckDB, typer, pytest.

**Spec:** `docs/design/2026-12-04-case-structure-and-log-intelligence-design.md` §4, §5, §11 (1–3, 5). Plan D (layout 2) conventions hold: labels never change, changed evidence is forgotten and re-parsed, every written file is declared, extracted files are read-only.

## Global Constraints

- Python 3.12 venv only: `.\.venv\Scripts\python.exe -m pytest -q`.
- Evidence is only ever read (open `rb`, stream; never write next to evidence). Never commit evidence, case folders, `docs/plans/`, `docs/design/*.md`, `tools/`.
- Test fixtures are synthetic lines written by tests or small hand-written files under `tests/fixtures/logs/` — never real customer data, never copies of the public benchmark case files.
- Scoring formula exactly: `score = 0.7 × structure_match_rate + 0.2 × timestamp_parse_rate + 0.1 × path_hint` (path_hint ∈ {0,1}); sample = first 200 records + 50 from the middle (fewer if shorter). Records with an empty timestamp field are excluded from the timestamp-rate denominator (sparse time columns must not demote a correct profile).
- Thresholds exactly: `≥ 0.80` identified; `0.50–0.79` tentative (parsed with that profile + confirm question); `< 0.50` for every specific profile → unknown (generic fallback + question).
- `evidence_id` stays `E00n` for log sources (design §11.2); the label prefix is `L`; label name = winning profile at first intake, else the source folder name; labels never change.
- An answered question is persisted on the item and **always beats re-scoring** on later runs.
- Naive timestamps are UTC unless the source has a timezone (answer or hint); register shows `tz: assumed UTC`; one timezone question per source.
- Hint matching (profiles, timezones, years): case-insensitive, path separators normalised to `/`, matched against the input-relative path, longest match wins.
- Every file written is declared in the activity log (identification scores — winner, score, runner-up — are logged per source); logging never raises; failures become limitations.
- Edit files with the Edit/Write tools (shell heredocs corrupted backslashes in Plan D).

## Review Focus

1. **Stable sources across runs:** an older rotated file arriving later, a changed winning profile, or a Plan D case with per-file items must never create a second item for the same source or duplicate events. Tests in Task 5.
2. **Huge inputs:** multi-GB logs stream with flat memory; thousands of files identify within a time budget; scores are cached. Tests in Tasks 2 and 3.
3. **Garbage inside logs** (binary lines, broken JSON, wrong column count, undecodable bytes) → counted as skipped, never a crash. Test in Task 6.
4. **Answers:** applied once, persist across runs, and are picked up during a running case. Tests in Task 7.
5. **Container vs media hash and split images:** acquisition hashes are only compared with media-content hashes; split raw images (`.001`…) are hashed as one stream. Tests in Task 8.

---

### Task 1: Encoding-aware text detection and new kinds

**Files:** Modify `src/dfir/intake/identify.py`. Test `tests/intake/test_identify.py`.

**Interfaces:**
- `detect_encoding(head: bytes) -> str | None` — `utf-8-sig` (BOM), `utf-16-le`/`utf-16-be` (BOM, or ≥ 30 % NULs at alternating offsets in the first 4 KiB), `utf-8` if the sniff decodes, `cp1252` if ≥ 95 % printable under cp1252, else `None`.
- Text files → `kind="text_log"` with note `encoding:<enc>`; gzip whose decompressed sniff is text (and not CloudTrail) → `text_log` + notes `gzip`, `encoding:<enc>`.
- New kinds, checked before `text_log`: `imaging_log` (first 2 KiB contains `Created By AccessData` + `FTK` + `Imager`, or `ewfacquire`); `ftk_listing` (CSV header containing `Filename`, `Full Path`, `Size` and at least one of `Created`/`Modified`/`Accessed`, any encoding); `text_document` (text in which < 50 % of the first 200 non-empty lines contain a recognisable date/time, and file name not ending `.log`/`.csv`/`.json`/`.jsonl`) — listed in the register, never parsed or questioned.
- Raw split images: `.001`, `.002`… where `.001` is identified as `raw_disk` → following parts `kind="raw_segment"`.

- [ ] **Step 1: Failing tests**: `test_utf16le_bom_csv_is_text_log`, `test_utf16le_without_bom_is_text_log`, `test_utf8_bom_is_text_log`, `test_gzip_text_is_text_log_with_gzip_note`, `test_gzip_binary_still_archive`, `test_ftk_imager_log_is_imaging_log` (UTF-8 BOM, `®`), `test_ewfacquire_log_is_imaging_log`, `test_ftk_listing_csv_detected` (UTF-16 and UTF-8 variants), `test_readme_is_text_document`, `test_dated_text_is_text_log`, `test_raw_split_segments`.
- [ ] **Step 2: Run** `.\.venv\Scripts\python.exe -m pytest tests/intake/test_identify.py -q` — FAIL.
- [ ] **Step 3: Implement.** **Step 4: Full suite** — PASS (new kinds are `unsupported` until later tasks; raw segments are grouped like EWF segments in `build_manifest`).
- [ ] **Step 5: Commit** `feat: utf-16/gzip text detection, imaging logs, ftk listings, text documents, raw splits`.

### Task 2: Streaming log reader and timestamp parsing

**Files:** Create `src/dfir/logs/__init__.py`, `src/dfir/logs/reader.py`, `src/dfir/logs/timeparse.py`. Modify `src/dfir/settings.py`, `config/settings.yaml` (+`log_json_array_max_bytes: 268435456`). Test `tests/logs/test_reader.py`, `tests/logs/test_timeparse.py`.

**Interfaces:**
- `Record(fields: dict[str,str], line_no: int, raw: str)` (raw ≤ 2000 chars); `Skip(line_no: int, reason: str)`; `LogTooLarge(Exception)`.
- `iter_records(path, fmt, *, encoding=None, gz=False, delimiter=None, header_regex=None, line_regex=None, continuation_regex=None, max_json_array_bytes) -> Iterator[Record | Skip]`. Formats: `jsonl` (nested objects flattened with `.`), `json_array` (array or `{"Records":[…]}`; above the cap raises `LogTooLarge`), `csv`/`tsv` (`delimiter=None` → sniffed among `,` `;` `\t` `|` from the first 20 lines; quoted newlines), `w3c` (`#Fields:`), `syslog` (RFC 3164 / 5424 → `timestamp, host, program, pid, message`), `regex` (named groups), `cef`, `leef`, `text` (`message`). `continuation_regex` (lines matching it are appended to the previous record, e.g. `^\s` or `^\tat `). Opens `rb` (+ `gzip.open`), decodes with `errors="replace"`; unparseable records yield `Skip`.
- `read_sample(path, fmt, **kw) -> list[Record]` — first 200 + 50 from the middle (seek to `size//2`, resync to the next newline; for gz/json_array records 200–249).
- `parse_ts(value, spec, *, tz=None, year=None, year_hint=None) -> TsResult(iso_utc: str|None, naive: bool, year_inferred: bool)`. Specs: `epoch_auto`, `iso8601`, `rfc3164` (year = `year` if given, else `year_hint` from file mtime with roll-back if in the future; `year_inferred=True` in that case), `w3c`, `strptime:<fmt>|<fmt>…`. `tz`: `UTC`, `±HH:MM`, or IANA (`zoneinfo`).

- [ ] **Step 1: Failing tests** — one per format; `test_semicolon_csv_sniffed`, `test_pipe_delimited_sniffed`, `test_multiline_continuation_joined`, `test_garbage_line_is_skip_not_crash`, `test_gz_stream`, `test_json_array_over_cap_raises`, `test_large_jsonl_streams_flat_memory` (200k lines, `tracemalloc` peak < 50 MB), `test_sample_head_and_middle`, `test_utf16_csv_fields`; timeparse: `test_epoch_magnitudes`, `test_iso_offset_to_utc`, `test_rfc3164_explicit_year_wins`, `test_rfc3164_year_inferred_flag_and_rollover`, `test_w3c`, `test_strptime_multi_format`, `test_naive_with_offset`, `test_iana_tz`, `test_unparseable_none`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: streaming log reader and timestamp parsing`.

### Task 3: Log profiles, scoring and score cache

**Files:** Create `src/dfir/logs/profiles.py`, `src/dfir/logs/score.py`, `src/dfir/logs/profiles/*.yaml`, `tests/fixtures/logs/*`. Modify `pyproject.toml` (package data). Test `tests/logs/test_profiles.py`, `tests/logs/test_score.py`.

**Interfaces:**
- `Profile(name, title, family, category, format, delimiter, required_keys, any_keys, header_regex, line_regex, continuation_regex, path_hints, fields: dict[str, FieldMap], ts_spec, naive_ts: bool, group: "per_folder"|"per_file", host_from_filename: str|None, generic: bool, content_hash: str)`; `FieldMap(sources: list[str], parse: str|None)`. `content_hash` = sha256 of the profile's YAML text.
- `load_profiles(user_dir=None) -> Profiles` (`.by_name: dict`, `.errors: list[str]`) — built-ins, then `config/log_profiles/*.yaml` overriding by name; invalid files reported, not fatal.
- `score_file(path, enc, gz, profiles, path_text) -> list[ScoreResult]` — reads **one sample per distinct format** (not per profile) and scores every profile of that format against it; `ScoreResult(profile, score, structure, ts, hint)`; ties broken by specificity (more match rules wins).
- `identify_log(path, enc, gz, profiles, path_text, hints) -> LogId(profile, score, status, runner_up, runner_up_score, from_hint: bool)`; a matching hint forces the profile (`identified`, score 1.0, `from_hint`). Unknown → best generic fallback.
- Score cache: `LogId` stored on the manifest per file, keyed by (size, mtime_ns, profiles fingerprint = hash of all profile `content_hash`es); reused when unchanged.
- Built-ins: `crowdstrike_fdr`, `crowdstrike_event_search_csv`, `crowdstrike_detections_json`, `zscaler_nss_web_csv`, `zscaler_nss_web_json`, `zscaler_zia_export_csv`, `syslog_rfc3164`, `syslog_rfc5424`, `linux_auth` (category `auth`), `windows_firewall` (category `network`), `iis_w3c`, `apache_combined` (path hints include `nginx`, `apache`, `httpd`), `aws_cloudtrail` (category `cloud`), `sysinternals_autoruns_csv` (category `persistence`, `naive_ts: true`, `group: per_file`, `host_from_filename: "autorunsc?-(?P<host>[^.]+)\\.csv$"`, `strptime:%m/%d/%Y %I:%M %p|%m/%d/%Y %H:%M`), `ftk_listing` (category `filesystem`, `group: per_file`), `cef`, `leef`, generics `generic_jsonl`, `generic_csv`, `generic_text`. Field maps are the implementer's, each verified by its fixture.

- [ ] **Step 1: Failing tests**: `test_all_builtin_profiles_load`, `test_user_profile_overrides_builtin`, `test_invalid_user_profile_reported`; `test_<profile>_fixture_identified` for each built-in; `test_plain_csv_not_zscaler`, `test_auth_log_prefers_linux_auth`, `test_autoruns_utf16_identified_with_sparse_times` (blank time cells don't demote it below 0.80), `test_path_hint_point_one`, `test_tentative_band`, `test_hint_forces_profile`, `test_score_formula_exact`, `test_one_sample_read_per_format` (spy on `read_sample`), `test_5000_files_within_budget` (5,000 small synthetic files identified in < 60 s on this machine; second pass uses the cache in < 5 s).
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: declarative log profiles, scoring and score cache`.

### Task 4: Safe archive unpacking (zip triage packages)

**Files:** Create `src/dfir/intake/archives.py`. Modify `src/dfir/intake/manifest.py`, `src/dfir/cli.py` (intake), `src/dfir/settings.py` (+`archive_max_total_bytes: 21474836480`, `archive_max_files: 200000`, `archive_max_ratio: 200`). Test `tests/intake/test_archives.py`.

**Interfaces:**
- `unpack_archive(item, dest: Path, settings) -> UnpackResult(files: list[Path], skipped: list[tuple[str,str]], error: str|None)` — `zip` via `zipfile`; `7z` via `settings.tools["7z"]` if present (`7z x -o<dest> -y`), else `error="7-Zip not installed"`; `.tar`/`.tar.gz` via `tarfile`. Destination `02_extracted/<label>/` (label from the archive item, prefix `X`). Blocks absolute paths, `..`, drive letters, symlinks/links, Windows-illegal or reserved names (Plan D rules); stops at the size, count and compression-ratio caps (zip-bomb guard) with a limitation; password-protected → `error="password required"`. Extracted files are hashed into the Plan D `_index.csv` (step `unpack`) and set read-only.
- Intake: archive items are unpacked once (resume-aware: skipped when the index for that archive already exists and the archive is unchanged); the unpacked tree is then walked like an input, every file identified, and items derived from it carry `parent_evidence: str` (the archive's `evidence_id`). KAPE/Velociraptor layouts (`C/…`, `uploads/auto/C%3A/…`) keep their relative paths, which feed `path_text` for hints and scoring.
- Errors (no 7-Zip, password, caps) → the archive stays `unsupported` with the reason, a limitation, and (Task 7) a question.

- [ ] **Step 1: Failing tests**: `test_zip_unpacked_and_contents_identified`, `test_zip_slip_blocked`, `test_zip_bomb_ratio_stops`, `test_file_count_cap`, `test_password_zip_reported`, `test_7z_missing_tool_reported`, `test_unpack_resume_skips_unchanged`, `test_child_items_have_parent_evidence`, `test_unpacked_files_read_only_and_indexed`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: safe unpacking of zip/7z/tar triage packages`.

### Task 5: Stable log sources in intake (grouping, migration, hints, register)

**Files:** Create `src/dfir/intake/log_sources.py`, `src/dfir/playbooks/log_source.yaml`, `src/dfir/playbooks/evtx_logs.yaml`. Modify `src/dfir/intake/manifest.py`, `src/dfir/intake/labels.py`, `src/dfir/intake/register.py`, `src/dfir/parsers/hash_step.py`, `src/dfir/cli.py` (`--log-hint SUBSTRING=PROFILE`, `--log-tz SUBSTRING=TZ`, `--log-year SUBSTRING=YYYY`, all repeatable; `config/log_hints.yaml` `{profiles:{…}, timezones:{…}, years:{…}}`). Test `tests/intake/test_log_sources.py`, `tests/intake/test_manifest.py`, `tests/test_cli_e2e.py`.

**Interfaces:**
- `EvidenceItem` + `members: list[Path]`, `source_key: str | None`, `log_type`, `log_status` (`identified|tentative|unknown`), `log_score`, `log_runner_up`, `log_tz`, `log_year: int | None`, `title`, `answered: dict[str,str]` (persisted answers by question kind), `parent_evidence: str | None`, `duplicates: dict[str,str]` (member path → path of the identical member parsed instead).
- `group_log_sources(...) -> list[LogSource]`. Group key: identified/tentative files → (winning profile, input-relative top-level folder) for `per_folder` profiles, (profile, file) for `per_file`; **unknown** files → (generic profile, the folder they sit in, header signature = first line's field names or first 40 chars shape). Loose `evtx` → profile `windows_evtx` per top-level folder.
- `source_key` = `"<input-relative group folder or file>|<first-intake profile>"`. Previous sources are matched **by `source_key`, never by path** (Review Focus 1); the profile stored at first intake (or from an answer) stays on the item even if re-scoring would pick another. A member added later (older rotated file) joins the same item and marks it changed.
- Migration: a Plan D-era item (one per file) whose path is now a member of a source → `status="merged"`, note `merged into <source label>`, rows deleted via `delete_evidence_rows` (Plan D) so the source re-parse is the only copy.
- Duplicates: members with an identical sha256 (computed by the hash step) are recorded in `duplicates` and skipped by `log_parse` with a note.
- Host: `host` from `host_from_filename` when the profile has one; else from the parsed `host` field later; a source with no host anywhere → `host` question (Task 7).
- `log_source.yaml`: `hash` (timeout null), `log_parse` (needs `hash`). `evtx_logs.yaml`: `hash`, `evtx_parse`, `hayabusa` — Hayabusa runs with `-d` on the source's group folder (no copy of loose EVTX; they are already on disk).
- Hash step for log sources: per-member hashes to `<work_dir>/member_hashes.csv`; item sha256/md5 over members in sorted path order. Register: `log_type` = `profile (status, score)`, `01_evidence/log_sources/<label>_files.csv` (path, size, sha256, md5, duplicate_of).

- [ ] **Step 1: Failing tests**: `test_rotated_files_one_source`; `test_older_member_added_later_same_item_no_duplicates` (RF1); `test_profile_change_keeps_item_and_label` (RF1); `test_plan_d_per_file_items_merged` (load a Plan D-style manifest; RF1); `test_mixed_folder_separate_sources`; `test_unknown_grouped_by_real_folder_and_header`; `test_autoruns_two_hosts_two_sources_with_hosts` (per_file + host_from_filename); `test_duplicate_members_detected`; `test_hints_profile_tz_year_matching_rules` (case-insensitive, `\`→`/`, longest wins); `test_register_log_type_and_member_list`; `test_loose_evtx_source_hayabusa_on_folder`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: stable log sources with hints, migration and duplicates`.

### Task 6: Parsing log sources into the case store

**Files:** Create `src/dfir/parsers/log_parse.py`, `src/dfir/parsers/evtx_files.py`. Modify `src/dfir/parsers/__init__.py`, `src/dfir/pipeline/runner.py` (resume key of `log_parse` includes the profile `content_hash`, the item's `log_tz` and `log_year`; a change re-runs the step), `src/dfir/export/parsed.py::categorise` (profile category when the settings map has no match), `src/dfir/settings.py` (+`network: other` in `category_families`). Test `tests/parsers/test_log_parse.py`, `tests/parsers/test_evtx_files.py`, `tests/export/test_parsed.py`.

**Interfaces:**
- `LogParse.run(item, ctx)` — per non-duplicate member: `iter_records` with the profile; standard event row (`ts_utc`, `ts_source_tz` = tz | `assumed UTC`, `host` (record → item.host → empty), `user`, `process`, `pid`, `parent_process`, `src_ip`, `dst_ip`, `object_path`, `action`, `event_type`, `message`), `artifact` = profile name, `extra` = **all original fields**, `source_file`, `raw_ref = "<evidence_id>:<profile>:<file name>#<line_no>"`. Streams `rows.jsonl`. Notes per member: records, skipped (first 5 reasons), ts_unparsed, year_inferred. Status `done`/`partial`/`failed` as Plan D conventions.
- `EvtxFiles.run` (`evtx_parse`): `dissect.eventlog.evtx` over each member → rows shaped by `dissect_windows.record_to_row(..., plugin="evtx")`.
- Rows with no timestamp are loaded (null `ts_utc`), exported in `03_parsed`, and excluded from `05_timeline`; `CASE_README.md` "Where things are" says so in one line.

- [ ] **Step 1: Failing tests**: `test_fdr_rows_mapped_extra_kept`, `test_garbage_lines_skipped_counted` (RF3), `test_naive_ts_assumed_utc`, `test_tz_applied`, `test_year_applied_and_inferred_note`, `test_raw_ref_source_file`, `test_duplicate_member_skipped`, `test_category_from_profile` (`crowdstrike_fdr`→`edr`/`edr`, `zscaler_nss_web_csv`→`proxy`/`proxy`, autoruns→`persistence`/`execution_persistence`, `ftk_listing`→`filesystem`/`filesystem`), `test_null_ts_rows_in_parsed_not_timeline`, `test_profile_edit_reparses` (change `content_hash` → step re-runs), `test_evtx_files_rows_match_dissect_shape` (fake reader records if a real tiny EVTX can't be produced — document which), runner-level `test_log_source_end_to_end_into_events`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: profile-driven log parsing and loose EVTX parsing`.

### Task 7: Analyst questions, `dfir answer`, live pickup

**Files:** Create `src/dfir/questions.py`. Modify `src/dfir/cli.py` (raise after identification; `answer` command), `src/dfir/pipeline/runner.py` (answer check hook), `src/dfir/export/readme.py`, `src/dfir/case.py` (+`questions_path` = `QUESTIONS.md`; state `_system/state/questions.json`), `src/dfir/settings.py` (+`max_open_questions: 10`). Test `tests/test_questions.py`, `tests/test_cli_e2e.py`.

**Interfaces:**
- State: `{"questions":[{"id","kind","evidence_id","label","text","samples":[≤5 × ≤200 chars],"guesses":[{"profile","score"}],"status":"open|answered","answer","answered_utc","applied":bool}]}`; kinds `log_type`, `confirm_log_type`, `timezone`, `year`, `host`, `archive` (password / missing 7-Zip). Ids stable, never reused.
- `raise_questions(case, manifest, settings)` — rules: unknown → `log_type`; tentative → `confirm_log_type`; `naive_ts` without tz → `timezone`; `year_inferred` → `year`; no host → `host`; failed archive → `archive`. No duplicate per (evidence_id, kind). Above `max_open_questions`, the rest roll up into one `summary` entry listing them (each still answerable by id).
- `write_questions_md(case)` — design §5.4 format; removed when none open; declared.
- `dfir answer --case-dir PATH QID VALUE` (and `--tz QID VALUE` as an alias for timezone questions): validation per kind (`log_type`: exact profile name, or free text; `confirm_log_type`: `yes` | profile | free text; `timezone`: `UTC` | `±HH:MM` | IANA; `year`: 1990–2100; `host`: text; `archive`: password text is **never stored** in questions.json — stored only in memory for the next run via a one-time `_system/state/secrets/<id>` file deleted after use, and redacted in every log). Exit 2 on unknown id, bad value or bad folder. Activity event (actor `analyst`).
- Applying: answers are written to `item.answered` and persist; on every run they override scoring (`log_type`, `log_tz`, `log_year`, `host`, `title`). Free text for `log_type`: re-score the source with the text added to `path_text`; an identified winner is applied, else keep the generic profile and set `title`. An applied answer marks the item changed once (forget + delete rows) → re-parsed once; `applied: true`.
- Live pickup: the runner checks `questions.json` (mtime) before starting each `log_parse`/`evtx_parse` step and between scheduling waves; a newly answered question for a pending or finished source invalidates that source's steps and re-queues them within the same run.

- [ ] **Step 1: Failing tests**: one per raise rule; `test_no_duplicate_questions_on_rerun`; `test_question_cap_rolls_up`; `test_questions_md_written_and_removed`; `test_answer_profile_reparsed_once_and_persists_three_runs` (RF4: event count stable across runs 2 and 3; label unchanged); `test_answer_free_text_rescored_as_path_hint` (answer `/var/log/nginx` → `apache_combined`); `test_answer_tz_alias`; `test_bad_values_exit_2`; `test_unknown_id_exit_2`; `test_password_never_written_to_logs` (grep activity/custody/questions.json); `test_live_answer_picked_up_mid_run` (answer written by a hook between waves → re-parse in the same run); `test_readme_lists_open_questions`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: analyst questions, dfir answer and live pickup`.

### Task 8: Acquisition logs, FTK file listings and media-hash verification

**Files:** Create `src/dfir/intake/acquisition.py`, `src/dfir/parsers/media_hash.py`. Modify `src/dfir/intake/manifest.py` (+`acquisition_log`, `acquisition_listing`, `acquisition_hashes: dict`, `media_md5`, `media_sha1`, `media_sha256`, `acquisition_match`), `src/dfir/intake/register.py` (column `acquisition_sha256` → `acquisition_hashes` = `md5:…; sha1:…`; `acquisition_match` ∈ `match|mismatch|no log|not comparable|pending`), `src/dfir/pipeline/playbooks.py` + `runner.py` (new optional step key `when: <item attribute>`; a false condition → status `skipped` with note), `src/dfir/playbooks/windows_disk.yaml` (+`media_hash`, `when: acquisition_log`, `needs: [dissect_windows, extract_triage]`, `timeout_s: null`), `src/dfir/settings.py` (+`media_hash: auto|off`), `src/dfir/cli.py`. Test `tests/intake/test_acquisition.py`, `tests/parsers/test_media_hash.py`, `tests/pipeline/test_runner.py`.

**Interfaces:**
- `parse_imaging_log(path) -> ImagingLog | None` (`tool`, `image_names`, `computed: {"md5","sha1"}`, `verified: {alg: bool}`) — FTK `[Computed Hashes]`, `Segment list:`, `Image Verification Results`; ewfacquire `MD5/SHA1 hash calculated over data:`.
- `attach_acquisition(manifest, logs, listings)` — imaging logs and FTK listings attach to the image by name (`<image>.txt`, `<image>.E01.txt`, `<image>.E01.csv`) or by segment-list file name; attached files are copied into `01_evidence/acquisition/` (declared) and are not separate items; unmatched ones stay items, status `unsupported`, note `acquisition file for an image not in this case`.
- FTK listing: also loaded as a `per_file` log source of profile `ftk_listing` (Task 3/6) with `parent_evidence` = the image; after extraction, `compare_listing(case, item)` checks each `02_extracted` file's size (and MD5/SHA1 when the listing has them) against the listing row with the same full path → mismatches and "listed but not extracted" counts go to the step notes and a limitation if any mismatch.
- `MediaHash.run` — streams image content: EWF via `dissect.evidence.ewf.EWF`; raw/dd including split `.001…` segments in order; MD5+SHA1+SHA256; artifacts `media_*`; tool `dfir-media-hash`; duration noted.
- Compare only media hashes with acquisition hashes (RF5): all common algorithms equal → `match`; any differs → `mismatch` (+ limitation + custody `acquisition_verified` with both values); none common → `not comparable`; `media_hash: off` → `pending` with note.

- [ ] **Step 1: Failing tests**: `test_parse_ftk_log`, `test_parse_ewfacquire_log`, `test_attach_by_name_and_segment_list`, `test_unmatched_acquisition_file_stays_item`, `test_ftk_listing_attached_and_parsed`, `test_listing_compare_reports_mismatch`, `test_media_hash_raw`, `test_media_hash_split_raw_one_stream`, `test_media_hash_ewf_content_not_container` (fake EWF opener), `test_compare_states`, `test_mismatch_limitation_and_custody`, `test_when_key_skips_step` (runner), `test_register_acquisition_columns`, `test_acquisition_files_copied_declared`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: acquisition logs, FTK listings and media hash verification`.

### Task 9: End-to-end, real-data smoke and docs

**Files:** Modify `README.md`, `tests/test_cli_e2e.py`.

- [ ] **Step 1: Failing e2e test** `test_logs_full_run` (fake model): evidence = synthetic CrowdStrike FDR, three rotated Zscaler CSVs, `auth.log`, an unknown CSV, two Autoruns UTF-16 CSVs for two hosts, a README.txt, a zip containing a Velociraptor-style `uploads/auto/C%3A/Windows/System32/winevt/Logs/` tree with one tiny EVTX (or a fake-reader fallback), a tiny raw image with an FTK-style `.txt` log and listing CSV. Asserts: sources/labels; `03_parsed/L00x_*/<category>/*.csv`; README.txt listed as `text_document` without a question; `QUESTIONS.md` has the unknown CSV + two timezone questions; register `log_type`s and `acquisition_match=match`; no undeclared files. Then `dfir answer` both timezones, re-run: Autoruns re-parsed once each, event totals stable on a third run.
- [ ] **Step 2: Run** — FAIL. **Step 3: Make it pass** (glue only). **Step 4: Full suite** — PASS.
- [ ] **Step 5: Real smoke (not a test)**: `.\.venv\Scripts\dfir.exe run --case-dir <cases-root>\smoke-e "<repo>\<benchmark-evidence>\autoruns-WORKSTATION-01.csv" "<repo>\<benchmark-evidence>\autorunsc-DC-01.csv" "<repo>\<benchmark-evidence>\20200918_0417_WORKSTATION-01.E01.txt"` — report: profiles + scores, hosts from file names, rows parsed, questions raised, the unmatched FTK log handled. Leave the folder for the user to delete.
- [ ] **Step 6: README**: supported log types, archives, hints (`--log-hint/--log-tz/--log-year`, `config/log_hints.yaml`), custom profiles, `QUESTIONS.md`/`dfir answer`, acquisition verification; control-character check prints 0.
- [ ] **Step 7: Commit** `feat: log intelligence end to end and docs`.

### Task 10: MD5 alongside SHA-256 everywhere (investigator requirement)

**Files:** Modify `src/dfir/activity.py` (`OutputFile` + `md5: str | None`; `describe_file` computes SHA-256 and MD5 in one read), `src/dfir/store/artifacts.py` (`copy_hashed` computes both; `_index.csv` + column `md5` after `sha256`; `artifacts.hashes` JSON gets `md5`), `src/dfir/export/parsed.py` (`03_parsed/_index.csv` + `md5`), `src/dfir/activity_export.py` (CSV/MD exports show md5), any custody record that carries a sha256 of a written file. Test: extend `tests/test_activity.py`, `tests/store/test_artifacts.py`, `tests/export/test_parsed.py`, `tests/test_activity_e2e.py`.

**Interfaces:** every place that records a file hash records `sha256` **and** `md5` (evidence items already do; media hashes add SHA-1). Reading stays one pass per file.

- [ ] **Step 1: Failing tests**: `test_describe_file_has_md5`, `test_extracted_index_has_md5`, `test_parsed_index_has_md5`, `test_activity_export_shows_md5`, e2e: every activity output with a sha256 also has an md5 that matches `hashlib.md5` of the file (for non-point-in-time files).
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Full suite** — PASS.
- [ ] **Step 5: Commit** `feat: md5 alongside sha256 for every recorded file`.

## Out of scope (recorded decisions)

- Optional LLM classification hint for unknown logs → Evidence Officer role in the agent-team plans (no model available now).
- Up-front requirements check (API keys, tools, internet asked before processing) and the kill switch → Plan F (run control), because they span every phase.
- Listing open questions in the Identification interim report → Plan F (interim reports); Plan E keeps `QUESTIONS.md` and `CASE_README.md`.
- Loose registry hives, memory images and PCAP stay `unsupported` (EZ tools / Volatility integration later).
