# Plan H2 — Hardening (pipeline, evidence identity, scale) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Close the remaining audit-1 and benchmark findings that live in the pipeline, intake and store: provable evidence integrity at the end of a run, stable evidence identity, a case lock, a scalable deterministic loader, robust Dissect parsing, killing whole process trees, antivirus-quarantine detection, and honest docs.

**Architecture:** Built on `main` after Plan E and Plan H1 are merged (they touch the same files). Each task is local to one area: `pipeline/runner.py` + playbooks (Tasks 1, 4, 6), `intake/manifest.py` (Task 2), `case.py`/`cli.py` (Task 3), `store/loader.py` (Task 5), docs (Task 8).

**Tech Stack:** Python 3.12 venv, DuckDB, Dissect, psutil (process tree; add pinned), pytest.

**Spec:** `docs/plans/2026-12-04-audit-1-triage.md` (C2, I1–I5, I9, I10, M1–M4, M6, B1–B4, T) and the deferred-minor lines of the Plan D / E / H1 ledgers marked for H2.

## Global Constraints

- `.\.venv\Scripts\python.exe -m pytest -q`; evidence only read; never commit evidence/cases/docs/plans/docs/design/*.md/tools/; Edit/Write tools only; every written file declared; logging never raises; MD5 + SHA-256 for every recorded file (Plan E Task 10).
- Event ids must be reproducible: loading the same rows twice into a fresh case DB yields the same ids.
- A failure anywhere becomes a limitation, never an abort; a killed step leaves no running child processes.

## Review Focus

1. Re-running a finished case after moving the evidence to another drive letter: no duplicate events, same ids/labels, old paths marked `missing` only when content is gone. (Task 2)
2. Two `dfir run` on one case: the second exits 2 with a clear message; a stale lock (dead PID) is taken over with an activity record. (Task 3)
3. A Dissect plugin that times out or throws on one record keeps every row produced before and after. (Task 4)
4. Loader with 2 M rows stays under a memory limit and doesn't stall the scheduler; ids identical across two loads. (Task 5)
5. Antivirus deleting a tool output mid-run is reported as "output removed after writing (antivirus?)", the run continues. (Task 6)

---

### Task 1: End-of-run evidence re-verification and custody anchor (C2)

**Files:** `src/dfir/pipeline/runner.py` / `src/dfir/cli.py` (final stage), `src/dfir/custody.py`, `src/dfir/cli.py` (`dfir verify-custody` command), tests.
**Interfaces:** new stage `verify_evidence` (phase preservation, end of run): re-hash every evidence item (MD5+SHA-256, segments/members as at intake) and compare with the intake hashes → custody `evidence_reverified` (match/mismatch per item) + limitation on mismatch; every parse step's custody record gets `input_sha256` backfilled via a custody `step_input_bound` record once the hash step finishes. `custody.anchor(path) -> str` writes the sha256 of the whole custody file (chain head) into `logs/activity.jsonl` (`custody_anchor` event) and `07_reports/final/report.md` (Integrity section) — closes H1's last-line limitation. `dfir verify-custody --case-dir X` prints ok/chained/first_bad_line and checks the last anchor; exit 1 on failure. Setting `reverify_evidence: auto|off`.
**Tests:** mismatch detected (fake evidence changed mid-run), anchor catches last-line tamper, CLI exit codes, steps' input hash bound.

### Task 2: Content-based evidence identity (I3) and OS routing (I1)

**Files:** `src/dfir/intake/manifest.py`, `src/dfir/cli.py`, tests.
**Interfaces:** previous items match by path first, then by (file name, size, sha256 when known) for disk/memory/archive items and by `source_key` for log sources (already); a matched item keeps id/label and records `moved_from`; an item whose path no longer exists and isn't matched elsewhere gets `status="missing"` (kept, not re-parsed, listed in register and report). After the probe, a disk item whose `os` is not `windows` gets playbook None, status `unsupported`, note `OS <os>: no playbook yet (Linux playbook planned)`.
**Tests:** RF1 drive-letter move; missing item; Linux image unsupported (fake probe).

### Task 3: Case lock and atomic manifest (I4)

**Files:** `src/dfir/case.py` (`CaseLock`), `src/dfir/cli.py`, `src/dfir/intake/manifest.py` (`save` atomic: tmp + os.replace), tests.
**Interfaces:** `_system/state/run.lock` created with O_EXCL holding `{pid, started_utc, run_id, host}`; held for the whole run; released in `finally`; live PID (psutil) → exit 2 `case is being processed by PID n since …`; dead PID → take over + activity `stale_lock_taken`. `dfir answer` does not take the lock (it only writes questions.json under its own lock). Plan B reuses `CaseLock`.
**Tests:** RF2; stale takeover; lock released after crash path (exception).

### Task 4: Robust Dissect parsing (I2, B2, B3)

**Files:** `src/dfir/parsers/dissect_windows.py`, `src/dfir/playbooks/windows_disk.yaml`, `src/dfir/settings.py`, tests.
**Interfaces:** one playbook step per plugin group (settings `dissect_plugin_groups`, default: `evtx`, `execution` [prefetch, amcache.*, shimcache], `persistence` [services, runkeys, tasks], `accounts` [users], `filesystem` [lnk], `browser` [browser.history]) — each its own step `dissect_<group>`, all `needs: []`, so they run in parallel; per-record exceptions inside a plugin are counted and skipped (plugin continues) — B2's runkeys "No closing quotation" keeps the rest; on step timeout the runner loads complete lines already written to rows.jsonl and marks the step `partial` with a note (generic runner behaviour for any parser that writes rows incrementally). Extra plugins (quick wins) are just new group entries.
**Tests:** RF3; parallel groups; timeout partial load.

### Task 5: Single-pass deterministic loader (I5)

**Files:** `src/dfir/store/loader.py`, `src/dfir/store/schema.py`, `src/dfir/pipeline/runner.py`, tests.
**Interfaces:** one `INSERT … SELECT` from `read_json` with `row_number() OVER (ORDER BY file_ordinal)` (ordinal = line number) — no three temp copies; ids allocated deterministically (offset = current max id); loader connection sets `memory_limit` (setting `loader_memory_limit: "8GB"`) and `temp_directory` under `_system/tmp`; loading runs off the scheduler loop (a loader thread with a queue, results applied in completion order but ids assigned per step deterministically in step-key order, documented).
**Tests:** RF4 (ids identical across two fresh loads; 2 M synthetic rows under the memory limit — mark slow if > 60 s); scheduler keeps starting steps while a big load runs.

### Task 6: Process-tree kill (I9) and antivirus detection (B1)

**Files:** `src/dfir/pipeline/runner.py`, `src/dfir/parsers/hayabusa.py`, `src/dfir/pipeline/base.py`, `src/dfir/activity.py`, `src/dfir/doctor.py`, tests.
**Interfaces:** `_stop` kills the whole tree (psutil children recursive, then the worker; Windows Job object optional); `StepContext.timeout_s` = effective step timeout passed to tools (Hayabusa uses it minus 60 s). After a step, every declared output is re-checked (exists + size); a missing/unreadable declared output → note + limitation `"<file> was removed or blocked after it was written — antivirus quarantine likely; add Defender exclusions for the case folder and tools (see README)"` and the step becomes `partial`. `dfir doctor` warns when Windows Defender real-time protection is on and the cases root / tools folder are not in `Get-MpPreference ExclusionPath` (read-only check; never changes settings).
**Tests:** tree kill (spawn a grandchild sleeper); removed-output detection; doctor warning (monkeypatched query).

### Task 7: Smaller fixes (M1–M4, B4, removals)

**Files:** as needed, tests.
- M1 same machine named two ways: normalise host for grouping/timelines (`HOST.domain.local` and `HOST` → `HOST`), keep the original in `extra.host_raw`.
- M2 the super-timeline excludes rows already represented by a detection (as 03_parsed does).
- M3 `03_parsed` keeps raw values (no `_csv_safe`); escaping only in report CSVs; documented in CASE_README.
- M4 extraction uses `\\?\` long paths instead of skipping 260–32k-char destinations.
- B4 pcap/pcapng magic → kind `pcap`, label prefix `N`.
- Removals: `PlaybookStep.tier`; `_rmtree_force` py<3.12 branch; settings defaults duplicated in yaml/py (one source of truth: dataclass defaults; yaml only overrides).
- Deferred minors to fold in: Plan D failed probe retried every run → attempt counter (max 2); Plan E `tests/intake/test_archives.py` raw control bytes → escapes; H1 verify `first_bad_line`-only reason → list all problems (capped).

### Task 8: Docs honesty (I10) and Defender guidance

**Files:** `README.md`, `CASE_README` template text.
- Remove claims for features that don't exist yet (`iocs.csv`, multi-agent team, EZ tools/Volatility/Plaso in screenshots captions → "planned"), state "partial steps are reused, failed steps retried", add a "Windows Defender exclusions" section with the exact `Add-MpPreference -ExclusionPath` command for the user to run themselves, add `dfir verify-custody`.
- Control-char check prints 0.

## Out of scope
Linux disk playbook, extra Dissect plugins, EZ tools/Hindsight wiring (quick-wins plan); incremental exports (M6) — later.
