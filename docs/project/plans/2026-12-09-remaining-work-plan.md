# Remaining Work Plan — DFIR Agent (as of 9 Dec 2026)

This document lists everything that is still pending, in the order to do it. Each item says what to build, how to know it is done, and what it depends on.

It assumes the reader has the **Build Guide**, **Architecture** and **Status Report** in this folder. The way of working is described in the Handover: one plan per milestone, an implementer + reviewer per task, a final whole-branch review, then merge, test and push.

**Where things stand:**
- `main` has 9 of 18 milestones done.
- The EZ tools milestone is in progress on branch `claude/ez-tools-75894f`, backed up on GitHub as `wip/ez-tools`.

---

## 0. Things only the owner can do (blocking or important)

| # | Action | Unblocks |
|---|---|---|
| U1 | Run **once**, in an elevated PowerShell: `Add-MpPreference -ExclusionPath '<cases-root>', '<repo>\tools'`, then allow the current detections in Windows Security | Defender no longer deletes evidence-derived results (Hayabusa CSVs, parsed PowerShell logs) |
| U2 | `dfir keys set` with an Anthropic API key | Any AI analysis; M4, M5, M7 testing |
| U3 | GitGuardian: mark the 2 incidents as "test credential / false positive" | Clean security dashboard |
| U4 | Choose the approval rule **A / B / C** for alert-driven collection | M9 |
| U5 | Optional later: VirusTotal / MISP / OTX keys | Researcher look-ups (M7) |
| U6 | Optional: publish an offline tool bundle as a GitHub Release (licences checked) | Air-gapped installs |

---

## M1. Finish the EZ tools milestone (in progress)

Branch `claude/ez-tools-75894f`, plan `plans/2026-12-07-plan-ez-tools.md`.

**Already done:**
- Tasks 1–9: tool registry, installer and lockfile, doctor/bundle/offline install, triage targets incl. `$J`, the EZ step framework with PECmd, the tool steps A and B (all EZ CLI tools), the `tool_run` agent tool, and the skills.

**Remaining:**
1. **Task 12:** generic registry-tool step and `yara_scan` step (in review). This includes the TLS download fallback fix.
2. **Merge `main` into the branch:** API keys (`877a112`), credentials up-front, timestamps, docs. Resolve `doctor.py`, `pyproject.toml`, `requirements.lock` and `deps.py` (keyring pin), and keep `tests/conftest.py` (in-memory keyring).
3. **Task 10, console server:** tool data in steps, artifact coverage, timeline filters (artifact family, source tool, has-timestamp), and an "open in Timeline Explorer / Registry Explorer" endpoint (allow-listed tools, case paths only). Plus acceptance items:
   - A1: answer questions from the console, sharing `dfir answer`'s code path and lock;
   - A3: derived evidence processing status;
   - A4: consistent counts;
   - A5: no stale playbook note;
   - A6: null timestamps sorted last;
   - A7: one helper for step counts.
4. **Task 11, console UI:**
   - Examination grouped by artifact family, with a card per tool (version, rows, time, CSV/log links).
   - Artifact coverage view.
   - YARA hits in detections and the timeline.
   - Open-in buttons.
   - **New case / Stop / Resume** buttons.
   - A2: banner when AI analysis was skipped or failed.
   - A8: "Model API key" panel (save/remove, status only, never shows the key).
5. **Final whole-branch review**, then one fix wave and a re-review.
6. **Controller:**
   1. Merge into `main`.
   2. Run the full Python suite, console `vitest`, `tsc` and lint.
   3. Do a browser check of the console on a real case.
   4. Run the pre-push checks and push.
   5. Regenerate the docs (`scripts/publish_docs.py`) and the project document.

**Done when:**
- a fresh clone + `install.ps1` installs every tool, verified;
- the EZ steps run on a real image;
- the console shows the tool cards and coverage;
- all tests pass.

## M2. Benchmark 3 (real-data validation)

- Re-run the public benchmark case end to end (2 disk images, 2 memory dumps, pcap, Autoruns CSVs) into a **new** case folder, **after U1**.
- Compare with benchmark 2 (16 min, ~2.5 M events):
  - per-artifact row counts, EZ vs Dissect overlap (no duplicates);
  - timings and memory;
  - Hayabusa detections on the workstation (lost to Defender last time);
  - the evidence re-verify and custody check.
- Fix what breaks in one fix round (as with benchmark 2).

**Done when:** no unexplained failed or partial steps, a clean report, and `dfir verify-custody` passes.

## M3. Plan F — run control

1. **Supervisor and auto-restart:** `dfir run` runs under a supervisor that restarts a crashed run (resume is already crash-safe), with a retry limit and back-off. Each restart is recorded in the activity log.
2. **Kill switch:**
   - `dfir stop --case X` (graceful);
   - `dfir kill --case X` (process tree);
   - `dfir halt-all` (every running case).
   - Each leaves a limitation and an activity record.
   - The console Stop works for CLI-started runs too: a stop file/flag watched by the runner.
3. **Up-front checks before intake:**
   - model credentials (done);
   - required tools present and verified (registry + doctor);
   - free disk space against an estimate from the evidence size;
   - Defender exclusions (warn).
   - One clear summary, then continue or stop.
4. **No interactive prompts during autonomous runs:** the long-case-path `Continue? [y/N]` becomes a warning, with a `--strict-paths` flag. Other prompts get the same treatment.
5. **Interim reports:** write `07_reports/interim/report-<time>.md` after examination and at each agent round, so long runs show progress.
6. **Console gaps from Plan B:**
   - record `worker_slot` on step-start records;
   - a live read-only DB proxy so the timeline and finding detail work during a run (today they return 503).
7. **Time and budget controls:** per-case wall-clock limit; per-phase limits; the agent cost limit already exists for the team.

**Done when:** a killed run restarts by itself, `halt-all` stops everything cleanly, and the up-front check catches a missing tool or a full disk before any work starts.

## M4. Agent team G2 — team in daily use

1. Run `agent_mode: team` under Plan F's run control: pause/resume, crash restart mid-debate.
2. Store team records (proposals, debates, votes, QA) in DuckDB tables beside the run folder files.
3. Report sections:
   - method (who did what);
   - contested findings with both sides;
   - research done (the queries allowed and blocked by policy A);
   - QA notes.
4. Console team panel: roles, current task board, debates, vote results, QA gate status.
5. Routing for the new data families: `memory` and `network` (from memory/PCAP), and the EZ artifact families.
6. Close the kill window where a finding can be left as `draft` (needs a small change in `agents/tools.py`).

**Done when:** a team run on the benchmark case produces a report with team sections, and the console shows the team live (needs U2).

## M5. Agent team G3 — skills

Add about 15 skills, each a `SKILL.md` folder:
- **Memory:** process tree anomalies, injected code / malfind triage, network from memory.
- **Network:** beaconing, DNS tunnelling, lateral movement over RDP/SMB.
- **Linux:** auth logs, persistence via cron/systemd, SSH keys.
- **Windows:** persistence via services and run keys, scheduled tasks, Kerberos/NTLM events.
- **Cross-cutting:** timeline pivoting, exfiltration indicators, plus a report-writing style guide.

**Done when:** each skill has a test that it loads and a short example showing when the team picks it.

## M6. New PCAP detection rules

From the benchmark-2 analysis:
1. **Connection burst / brute force:** many short connections to one port in a short window (e.g. RDP).
2. **Executable downloaded over plain HTTP from a bare IP.**
3. **Long-lived external sessions:** duration and bytes thresholds, possible C2.

Each rule produces detections with MITRE IDs and tests on synthetic captures.

## M7. Agent team G4 — tool-using agents and threat intel

1. The Examiner runs tools through `tool_run` (registry allow-list): RECmd on a key, bstrings, EZ re-parse with a map.
2. Malware Analyst: capa, FLOSS and YARA on suspicious extracted binaries, with results cited.
3. Researcher back-ends: VirusTotal / MISP / OTX. Keys are stored with `dfir keys` and asked for up front. Policy A blocks case data; every look-up is logged.
4. **Real-model evaluation:** run single and team modes on the benchmark case and score findings against known ground truth. Track precision/recall and cost per run.

**Done when:** the team uses tools and threat intel in a real run and the evaluation numbers are recorded (needs U2, and optionally U5).

## M8. Memory and parsing improvements

1. Cache kernel discovery once per memory image (today each Volatility step re-scans).
2. psscan parent: reject candidate parents whose exit time is before the child's start.
3. Linux memory: Volatility Linux plugins + symbol tables.
4. pcapng captures with several interfaces: decode each interface's link type.
5. Mask more URL secret formats (`;` separators, fragments, `access_token`, `client_secret`).
6. Test Linux disk support on a real Linux image (none is available yet).

## M9. Alert-driven collection (needs U4)

An alert (EDR/SIEM webhook or file drop) starts a collection agent, which:
1. confirms with the supervisor agent according to the approval rule A/B/C;
2. collects evidence remotely with **Velociraptor** (the installer is in `tools/`; add it to the registry);
3. hands it to triage and analysis automatically.

Everything is recorded in custody. The console shows alerts and collections.

## M10. Final audit

Review the whole system against the goal: collection to report, with every phase agent-managed.

**Inputs:**
- `plans/2026-12-08-h2-deferred-for-audit.md`;
- the known gaps in the Status Report;
- the audit-1 triage;
- the gaps and decisions reported by each milestone.

**The audit covers:**
- code quality and dead code;
- security (secrets, untrusted input, local-only server);
- reliability (resume, locks, antivirus);
- performance at scale;
- documentation accuracy.

**Output:** an audit report plus one fix milestone.

## M11. Release and packaging (optional, owner approval)

1. A GitHub Actions workflow that runs the Python suite and console tests on Windows (no evidence, no real API).
2. Versioned releases with a changelog.
3. An optional offline bundle asset (U6).
4. A refreshed README with screenshots of the new console screens.

---

## Order and dependencies

```
M1 EZ tools ─► M2 Benchmark 3 ─► M3 Plan F ─► M4 G2 ─► M5 G3
                                     │          └──► M7 G4 (needs API key)
                                     └──► M9 Alert collection (needs A/B/C)
M6 PCAP rules, M8 memory/parsing: independent, any time after M1
M10 Final audit: after all of the above;  M11 release: any time, owner's choice
```

## Rules that apply to all of it

- Evidence is read-only.
- MD5 + SHA-256 for every written file.
- A failure is a limitation, never an abort.
- Deterministic results.
- Tests use synthetic data only, with no credential-shaped literals.
- Never commit evidence, cases, tool binaries or secrets.
- Edit files with Edit/Write only, not shell heredocs.
- Before every push: the full tests, the pre-push scan, and `scripts/publish_docs.py` for the docs.
