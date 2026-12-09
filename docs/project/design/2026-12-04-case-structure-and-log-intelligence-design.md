# Case folder, log intelligence, interim reports and correlation — design

Date: 2026-12-04 · Status: draft for approval · Builds on: `2026-12-04-dfir-agent-design.md` (M1),
`2026-12-04-analyst-console-design.md` (activity log, Plan A done; console Plans B/C not built).
Local only (never pushed).

## 1. Why

The investigator must be able to open a case folder and work by hand, with no knowledge of the
tool. Today results are sorted by tool (`work\E001\dissect_windows\rows.jsonl`), `E001` says nothing
about the machine, and most parsed data exists only inside `case.duckdb`. Loose logs are labelled
`text_log` and ignored, and the analyst gets nothing until the final report.

What the investigator asked for, in their words:
- the agent asks the investigator where to save the case;
- evidence and parsed data in "a proper structure, a systematic order", "not a dump";
- logs identified "just like how it identifies what kind of evidence it is" (CrowdStrike,
  Zscaler, …); if it can't tell, it asks the analyst what the log is or which folder it came from;
- an interim document after each phase, with the findings so far;
- findings per artifact type (event logs, CrowdStrike, Zscaler…), then correlation across them,
  with agents doing the work.

**Goals:** a self-explaining case folder; every parsed row traceable to its source; loose logs
identified and parsed; analyst questions that never stall an unattended run; one readable document
per finished phase; specialist findings per artifact family plus cross-artifact correlation.

**Non-goals (this design):** Linux/macOS disk images, memory parsing, PCAP parsing (they stay
`unsupported`, but are identified, hashed and shown in the folder); the live console (Plans B/C);
wiring in the EZ tools/Hindsight etc. (separate step once the tools are downloaded — this design
only makes room for them).

**Anti-goals:** copying evidence images into the case folder; ever writing to evidence; a run that
sits waiting for an answer nobody is there to give; a parsed CSV that can't be traced back to a
record in the evidence; a correlation "finding" built from a single source.

## 2. Approaches considered

**Case folder.**
- A. Keep the tool-oriented `work\` tree and add an index file. Cheap, still a dump. Rejected.
- **B. Numbered, phase-ordered layout; tool scratch hidden in `_system\` (chosen).** Readable without
  the tool; parsed output exported from the case DB by artifact category.
- C. Mirror everything into a SQLite/Autopsy case. Needs Autopsy; analysts lose plain files.

**Log identification.**
- A. Hard-coded detectors per log type in Python. Fast to start, every new type needs code.
- **B. Declarative log profiles (YAML: match rules + field mapping) with a small Python core
  (chosen).** New types (another EDR, a firewall) are added as a file; confidence is computed the
  same way for all.
- C. Ask an LLM to classify every file. Non-deterministic, costly, no reproducible mapping.
  Kept only as a *hint* for unknown files (§5.4).

**Unknown logs.** Non-blocking (chosen): the run continues, the log is still loaded generically,
the question is written to the case and shown; the answer is applied on the next `dfir run` (or
live once the console exists). Blocking would stall unattended runs.

**Specialists and correlation.** One lead with a bigger prompt (today) vs. **per-family specialist
agents + a correlation agent + lead plan/synthesis (chosen)**: findings come out grouped by artifact
type as asked, and correlation becomes its own checked step.

## 3. Asking for the case folder

`dfir run` gets `--case-dir PATH` (the case folder itself). `--case`/`--cases-dir` remain as a
shorthand (`<cases-dir>\<case>`).

When no location is given:
- **Interactive terminal:** one prompt before anything else happens:
  `Where should this case be saved? [D:\Cases\<suggested-name>]:` — suggestion = settings
  `cases_root` (new; default `<repo>\cases`) + case name (from `--case`, else asked first:
  `Case name [<first evidence file stem>]:`).
- **Not interactive** (no TTY, scheduled run): exit 2 with
  `error: no case folder given — pass --case-dir`. Never guess silently.
- **Console (Plan C):** folder picker with the same checks.

Checks before the folder is accepted (all in one function, used by CLI and console):
1. Not inside any evidence input path and no evidence input inside it (contamination/recursion).
2. Not inside the tool's own git repo (warning + confirm when interactive; error otherwise) —
   protects the "never push evidence" rule.
3. Writable (create + delete a probe file).
4. Free space: warn and ask to confirm if free < total evidence size; refuse below 1 GB.
5. Existing folder: contains `case.json` → resume that case; non-empty without `case.json` →
   refuse ("not a dfir case folder"); empty → new case.

`case.json` (new): case name, created UTC, tool version, layout version (`2`), investigator
(optional `--investigator`, else asked once interactively, may be blank), evidence input paths.
Old layout-1 cases are not migrated: `dfir run` on one exits 2 with a clear message.

## 4. Case folder layout (layout version 2)

```
<case folder>\
  CASE_README.md              generated index: case, status per phase, evidence list, where things are,
                              open questions; rewritten at every phase end
  case.json
  QUESTIONS.md                open analyst questions (only present when there are any)
  00_brief\brief.md
  01_evidence\
    evidence_register.csv     id, label, host, original path(s), kind, log type, size, sha256, md5,
                              acquisition-log hash + match, status, notes
    acquisition\              copies of imaging logs found next to evidence (FTK .E01.txt etc.)
    custody.log
  02_extracted\E001_WORKSTATION-01\
    _index.csv                path in image, extracted path, size, sha256, MACB times from the image
    C\Windows\System32\config\SYSTEM …      original paths kept, drive letter as first folder
  03_parsed\E001_WORKSTATION-01\<category>\<artifact>.csv
  03_parsed\L001_crowdstrike-fdr\events.csv
  03_parsed\_index.csv        every parsed file: evidence, category, artifact, rows, tool, sha256
  04_detections\E001_WORKSTATION-01\hayabusa.csv   (later: chainsaw.csv, yara.csv)
  05_timeline\super-timeline.csv            all events, UTC, sorted
  05_timeline\by-host\<host>.csv
  06_analysis\
    findings\<family>.md       per artifact family (specialist findings)
    findings\correlation.md
    hypotheses.md
    agents\<agent>.jsonl       agent transcripts (was agents\)
  07_reports\
    interim\1-identification.md … 4-analysis.md
    final\report.md, findings.json, iocs.csv, timeline.csv,
          activity_log.csv, activity_log.md, phase_logs.zip
  logs\activity.jsonl, logs\1-identification\ … 5-reporting\   (Plan A, moved under logs\)
  _system\case.duckdb, manifest.json, state\, work\<eid>\<step>\   (tool scratch; not for analysts)
```

**Labels.** Every evidence item gets a stable label used in folder names:
`E001_<hostname>` for disk images (hostname from a quick probe in identification, §4.1),
`L001_<log-type>` for a log source, `M001_<file stem>` memory, `N001_<file stem>` network capture,
`X001_<file stem>` other. Sanitised to `[A-Za-z0-9._-]`, max 40 chars. A label is fixed once written to
`evidence_register.csv` and never renamed (host found later is recorded in the `host` column only).
The existing `E001`-style IDs stay the primary key in the DB; the prefix letter changes by kind for
new cases only.

### 4.1 Identification probe
For disk images, identification opens the image read-only with Dissect just long enough to read
hostname, OS and filesystems (seconds), so the label, the register and the Identification interim
report can show them. Probe failure is not an error: label falls back to the file stem.

### 4.2 Extraction (02_extracted)
A built-in target list (until KapeFiles is downloaded; then read from KapeFiles `!SANS_Triage`
equivalents) copied out of each Windows image via Dissect: registry hives (SYSTEM, SOFTWARE, SAM,
SECURITY, DEFAULT, Amcache.hve), every user's NTUSER.DAT/UsrClass.dat, `winevt\Logs\*.evtx`,
Prefetch, SRUM, `$MFT`, `$UsnJrnl:$J` (if feasible via Dissect), LNK and jump lists, scheduled task
XML, browser profile databases, PowerShell history (ConsoleHost_history.txt), WMI repository.
- Hayabusa reads EVTX from here (replaces `work\…\evtx`).
- Each file is hashed into `_index.csv`, recorded in the `artifacts` table, and set read-only.
- This is what EZ tools / Hindsight / Chainsaw will run against later.
- Size cap per file from settings (default none for hives/evtx, 4 GB for `$MFT`/`$J`), skips logged.

### 4.3 Parsed exports (03_parsed)
After loading, the loader connection exports from DuckDB with `COPY … TO … (HEADER)`, one CSV per
(evidence, category, artifact). Category map (settings, editable):

| category | artifacts |
|---|---|
| eventlogs | evtx (split by channel: Security, System, PowerShell, Sysmon, …) |
| execution | prefetch, amcache.*, shimcache, bam |
| persistence | services, runkeys, tasks, autoruns |
| accounts | users, SAM |
| filesystem | mft, usnjrnl, lnk, jumplists, recyclebin |
| browser | browser.history (later Hindsight) |
| registry | other registry plugins |
| edr | CrowdStrike |
| proxy | Zscaler |
| syslog / auth | Linux syslog, auth/secure |
| web | IIS, Apache/Nginx |
| cloud | CloudTrail |
| other | generic / unknown logs |

Columns: the `events` columns in a fixed order, `ts_utc` first, `raw_ref` and a `source_file`
column last. UTF-8 with BOM (opens cleanly in Excel / Timeline Explorer). Every export is an
activity-log output (path, rows, sha256).

## 5. Log identification

### 5.1 What gets sniffed
Every file whose kind is not a disk/memory/container image: `text_log`, `unknown`, JSON, CSV,
`evtx`, and files inside folders the analyst points at. Text detection is extended to UTF-16
(LE/BE, with or without BOM) and UTF-8 BOM — the public benchmark case Autoruns CSVs are UTF-16LE and
are `unknown` today. Imaging logs (FTK Imager `.E01.txt`, ewfacquire logs) are recognised and
attached to the image they describe instead of becoming their own item.

### 5.2 Log profiles
`src/dfir/logs/profiles/*.yaml` (built in) + `config/log_profiles/*.yaml` (user, override by name):

```yaml
name: crowdstrike_fdr
family: edr
title: CrowdStrike Falcon Data Replicator (JSON lines)
format: jsonl                    # jsonl | json_array | csv | tsv | regex | w3c | syslog | cef | leef
match:
  required_keys: [event_simpleName, aid]          # json formats
  any_keys: [ContextTimeStamp, timestamp]
  header_regex: null                              # csv/tsv/w3c
  line_regex: null                                # regex/syslog
  path_hints: [crowdstrike, falcon, fdr]          # folder/file name words (weak evidence)
fields:                           # profile field -> events column
  ts_utc: {from: [ContextTimeStamp, timestamp], parse: epoch_auto}
  host: ComputerName
  user: UserName
  process: ImageFileName
  pid: TargetProcessId
  parent_process: ParentBaseFileName
  src_ip: LocalAddressIP4
  dst_ip: RemoteAddressIP4
  event_type: event_simpleName
  message: CommandLine
```

First set of built-in profiles: CrowdStrike FDR JSON, CrowdStrike Falcon event-search CSV export,
CrowdStrike detections/alerts JSON, Zscaler NSS web (CSV/TSV and JSON), Zscaler ZIA portal CSV
export, Linux syslog (RFC 3164 and 5424), Linux auth.log/secure, Windows Firewall `pfirewall.log`,
IIS W3C, Apache/Nginx combined, AWS CloudTrail (existing kind, now parsed), Sysinternals Autoruns
CSV, generic CEF/LEEF. Fallbacks: `generic_jsonl`, `generic_csv`, `generic_text`.

### 5.3 Scoring
For each candidate profile on a sample (first 200 lines/records, plus 50 from the middle):
`score = 0.7 × structure match rate + 0.2 × timestamp parse rate + 0.1 × path hint`.
- ≥ 0.80 → identified.
- 0.50–0.79 → identified *tentatively*; parsed with that profile and a confirm question is raised.
- < 0.50 for all specific profiles → `unknown`; parsed with the matching generic fallback
  (every line kept, timestamp best-effort) and a question is raised.
Scores, the winning profile and the runner-up go into the register and the activity log.

**Grouping into log sources.** Files with the same winning profile under the same top-level folder
of the input (e.g. 40 rotated Zscaler daily files) form one log source `L00n` — one label, one
parsed folder, one question if unknown — not 40 items. Each file is still hashed individually.

**Timezones.** Formats without an offset (syslog, Autoruns' `9/18/2020 8:37 PM`, many CSV exports)
are read as UTC unless the analyst gives the source timezone; the register shows
`tz: assumed UTC`, and a question is raised once per source.

### 5.4 Questions to the analyst (non-blocking)
`QUESTIONS.md` and `_system\state\questions.json` hold open questions; each has an id (`Q1`…),
the log source, 5 sample lines (truncated, shown as text), the best guesses with scores, and what
answer is expected:

```
Q2 — L003 (14 files under D:\evidence\export\logs\) could not be identified.
     Best guesses: generic_csv (0.61), zscaler_nss_web (0.42)
     What is this log?  Answer with a profile name, or a short description
     (e.g. "Palo Alto traffic log"), or the original folder it was collected from.
```

- Printed at the end of the Identification phase (stderr) and listed in the Identification interim
  report and `CASE_README.md`; the console shows them in Plan C.
- Answer with `dfir answer --case-dir D:\Cases\x Q2 "zscaler_nss_web"` (or `--tz Q4 "+05:30"`), or
  by pre-seeding `config/log_hints.yaml` / `--log-hint "<folder>=<profile>"` before a run.
- An answer naming a profile re-parses that source on the next `dfir run` (resume machinery:
  the source's steps are invalidated). A free-text answer or folder name is stored on the source,
  shown to the agents, re-scored as a path hint, and kept as the source's title.
- Optional LLM hint (settings `log_llm_hint: true`): the 5 sample lines are sent to the model to
  suggest a type; the suggestion is shown in the question as "model suggests: …", never applied
  automatically. Off when no model is configured.

## 6. Interim reports

At the end of each phase, `07_reports\interim\<n>-<phase>.md` is (re)written, `CASE_README.md` is
refreshed, and an activity record is logged. Each is short and standalone:

| Phase | Contents |
|---|---|
| 1 Identification | evidence register table (label, kind, host/OS, log type + confidence), unsupported/encrypted items and why, open questions |
| 2 Preservation | hashes, acquisition-log hash comparison (match / mismatch / no log), read-only confirmation, custody summary |
| 3 Examination | per evidence: steps done/failed, extracted files count, parsed rows per category, detection summary per source (Hayabusa by severity, top 10 rules), failures and their reason, *early indicators* (high/critical detections, deterministic only — no LLM) |
| 4 Analysis | findings per artifact family (from `06_analysis\findings\`), correlation section, hypotheses status, what was not examined |
| 5 Reporting | the final report itself (`07_reports\final\report.md`), which now also has the per-family and correlation sections |

Each interim report says at the top what is final and what can still change.

## 7. Findings per artifact family and correlation

### 7.1 Agent flow (replaces the single lead run)
1. **Lead – plan:** reads brief + case overview (sources, row counts, detections per family) and
   writes hypotheses and leads, each lead assigned to a family.
2. **Specialists**, one per artifact family *that has data*: `eventlogs`, `execution_persistence`,
   `filesystem`, `browser`, `edr`, `proxy`, `linux_logs`, `web`, `cloud`. Each gets the brief,
   hypotheses, its leads, and a toolbox whose `search`/`timeline` default to its family (full SQL
   still allowed, read-only as today). Findings are recorded with `family` set automatically.
3. **Correlation agent:** gets every specialist finding plus deterministic correlation candidates
   (7.2) and records correlated findings.
4. **Lead – synthesis:** answers the brief, updates hypotheses, writes the executive summary.
5. **Verifier** (deterministic, extended).

Agents run one after another in this milestone (one locked agent connection per process, as
today). Each has its own step budget (settings `agent_budgets`), model role in `models.yaml`
(`lead`, `specialist`, `correlation`; specialist/correlation fall back to `lead`'s list), and its
own transcript and per-phase agent log.

### 7.2 Entities and correlation candidates (deterministic)
After loading, entities are extracted from events into the existing `entities`/`entity_events`
tables: user (normalised `DOMAIN\user` ↔ `user@domain` ↔ `user`), host, IP, domain/URL host,
file path, process image name, hash. Then `correlation_candidates` (new table): an entity seen in
≥ 2 families within a ±15 min window (setting), with the event ids on each side.
New agent tools: `entity(value)` → per-family first/last seen and counts; `candidates(limit)`;
`pivot(value, around, minutes)` → merged events from all families.

### 7.3 Schema and verifier changes
- `findings`: add `family VARCHAR`, `kind VARCHAR` (`artifact` | `correlated`),
  `related_findings BIGINT[]`.
- Verifier: existing check (every cited event exists) plus, for `kind = correlated`: cited events
  must come from ≥ 2 distinct families, else rejected with the reason.
- Report: "Findings by artifact type" (one section per family, in a fixed order) then
  "Correlated findings", each citing events with `raw_ref` and `source_file`.

## 8. Changes to existing parts

- `Case`: layout-2 paths (properties renamed in one place; Plan A activity paths move under
  `logs\`); `case.json`; old layout refused.
- `cli.run`: `--case-dir`, prompts, folder checks; phase-end hooks write interim reports and
  `CASE_README.md`; new `dfir answer` command.
- Intake: UTF-16 text, imaging logs, probe, labels, log profiles + grouping into sources.
- Pipeline: new playbooks `log_source` (identify → parse with profile → load) and an
  `extract_triage` step in `windows_disk`; Hayabusa reads from `02_extracted`.
- Loader: generic profile-driven loader; category exports; entity extraction; candidates.
- Agents: plan/specialist/correlation/synthesis roles and tools; prompts per role.
- Report: per-family and correlation sections; final outputs move to `07_reports\final\`.
- Console design: Identification tab shows log type + confidence and the question list; paths follow
  layout 2 (update the console design doc).
- README: new layout, `--case-dir`, `dfir answer`, log types supported.

## 9. Testing

- Folder checks: each rule (inside evidence, inside repo, unwritable, low space, foreign non-empty
  folder, resume) — unit tests with temp dirs; non-TTY without `--case-dir` exits 2.
- Log identification: a small fixture per profile (synthetic lines written by the tests, no real
  customer data), plus negative fixtures (a CSV that is *not* Zscaler) and UTF-16 Autoruns-style
  fixture; scoring thresholds; grouping of rotated files; timezone flag.
- Questions: raised once, answered via `dfir answer`, re-parse on next run, free-text kept.
- Extraction: fake Dissect target → mirrored paths, `_index.csv` hashes, read-only attribute.
- Exports: row counts in CSV = rows in DB per (evidence, artifact); `_index.csv` complete.
- Interim reports: written at each phase end, also when a phase partly fails.
- Agents: fake LLM scripts for the flow; verifier rejects a single-family "correlated" finding.
- End-to-end on `evidences01` (non-Windows) and, when a key is set, public benchmark case.

## 10. Delivery in plans (each independently useful)

1. **Plan D – Case folder:** `--case-dir` + prompt + checks, layout 2, labels + probe, extraction,
   parsed exports, timeline exports, evidence register, `CASE_README.md`.
2. **Plan E – Log intelligence:** UTF-16, imaging logs, profiles + scoring + grouping, generic
   fallbacks, questions + `dfir answer` + hints, `log_source` playbook.
3. **Plan F – Interim reports** (small; after D, uses E's data when present).
4. **Plan G – Specialists + correlation:** entities, candidates, agent roles/tools, schema +
   verifier, report sections.

Then console Plans B/C (updated to layout 2), then tool integration once downloaded.

## 11. Decisions after the builder check (designer's calls)

1. **One vocabulary, stored on every event.** `events` gets `category`, `family` and
   `source_file` columns, filled by the loader from a single settings map (artifact → category →
   family). Families = specialist agents = correlation families:
   `eventlogs`; `execution_persistence` (execution, persistence, registry, accounts); `filesystem`;
   `browser`; `edr`; `proxy`; `linux_logs` (syslog, auth); `web`; `cloud`; `other` (generic/unknown
   logs — no specialist; the lead and correlation agent see them).
2. **Label ≠ ID.** `evidence_id` stays `E001…` for every kind (DB key, manifest, activity log and
   resume keys unchanged). The label (`E001_WORKSTATION-01`, `L001_crowdstrike-fdr`, …) is a
   separate manifest/register field used only for folder names and display; its prefix letter is
   by kind, its number is the evidence number.
3. **Re-parse after an answer:** the source's rows are deleted with the existing
   `delete_evidence_rows` path and reloaded; findings citing deleted events are re-verified as
   today and rejected with the reason "cited events were re-parsed". Answers are accepted at any
   time.
4. **Dissect plugins keep reading the image.** Extraction is an additional copy for analysts and
   file-based tools (Hayabusa now, EZ tools/Hindsight later). A failed or capped extraction never
   affects Dissect parsing; it is listed in `_index.csv` and the Examination interim report.
5. **No data lost in exports.** Each artifact CSV is per artifact, so its columns are the fixed
   event columns plus the `extra` keys of that artifact flattened (union of keys, up to 200
   columns; the remainder stays in an `extra` JSON column). Log sources keep every original field.
6. **Correlation noise:** a deny-list in settings (built-in accounts like SYSTEM/LOCAL SERVICE,
   loopback/link-local/broadcast IPs, the case's own DNS servers once known, a short list of
   ubiquitous Windows binaries) and ranking by rarity:
   `score = families_seen × 1/ln(e + total_events_for_entity)`; `candidates(limit)` returns the
   top by score, at most 20 per entity.
7. `--case` + `--cases-dir` counts as a location given (no prompt).

## 12. Left to the builder

Exact profile field mappings beyond the example; CSV column order inside a category beyond
`ts_utc` first / `raw_ref`, `source_file` last; wording of interim reports; how many sample lines
the scorer reads beyond the minimum above; entity normalisation details beyond the listed forms.
