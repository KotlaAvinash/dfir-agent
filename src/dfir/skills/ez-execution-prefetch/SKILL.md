---
name: ez-execution-prefetch
description: How to read Prefetch (PECmd) rows as evidence of program execution, with run counts, the last eight run times and the files a program loaded.
roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]
mitre: [T1204.002, T1059]
---
# Prefetch: program execution (PECmd)

## Goal
Show that a program ran on the host, how often, and when it ran. List the files and folders it touched in
its first seconds.

## What the artifact proves (and does not)
- A `.pf` file is written by the Windows prefetcher about ten seconds after a program starts. It proves that
  an executable with that name ran from the path its hash stands for.
- Windows 8 and later keep the **last 8 run times**: `LastRun` plus `PreviousRun0` to `PreviousRun6`.
  Windows 7 keeps only the last one. Earlier runs are counted in `RunCount` but have no time.
- `RunCount` counts the runs while that `.pf` file existed. When a file is deleted, or rotated out
  (about 1024 files on Windows 8+, 128 on Windows 7), the count starts again.
- The `.pf` is written about ten seconds after the first run. The first run recorded in this file is
  therefore ≈ `SourceCreated` (the `.pf` file's own creation time) minus ~10 seconds. It is not always the
  first run ever (see `RunCount` above).
- `FilesLoaded` and `Directories` list what the process touched in its first ~10 seconds. This is
  not everything it did.
- Prefetch does **not** prove who ran the program, or that it succeeded or did anything harmful. Prefetch is
  off by default on Windows Server, so its absence there means nothing.
- The hash in the file name depends on the path (and for hosts like `svchost.exe`, `dllhost.exe`,
  `rundll32.exe` and `mmc.exe`, on the command line). Two `.pf` files with one name mean two paths or command
  lines. This is a lead for masquerading.

## Where it is in the case
- Step `ez_pecmd` (PECmd on `02_extracted/<label>/<drive>/Windows/Prefetch/`).
- Raw CSVs: `03_parsed/<label>/ez/PECmd/<drive>/pecmd.csv` (one record per `.pf`) and
  `pecmd_Timeline.csv` (one record per recorded run).
- Event rows:
  - artifact `prefetch`: one row per `.pf`. `ts_utc` = `LastRun`, `process` = `ExecutableName`, and
    `object_path` = the `.pf` path in the image.
  - artifact `prefetch.run`: one row per run time. `ts_utc` = `RunTime`, `event_type` `execution`.
- `extra` keeps every CSV column: `RunCount`, `LastRun`, `PreviousRun0`..`PreviousRun6`, `Hash`,
  `Volume0Name`, `Volume0Serial`, `Directories` and `FilesLoaded`. The last two are cut at 4000 characters;
  the full lists are in the raw CSV.
- If PECmd could not run, the Dissect fallback writes artifact `prefetch` with Dissect's field names and no
  `extra->>'tool'`. Look at one row's `extra` before you filter on a column.

## Steps
1. Every run of a program, in time order:
   `SELECT id, ts_utc, host, process FROM events WHERE artifact = 'prefetch.run'
    AND process ILIKE '%<name>%' ORDER BY ts_utc;`
2. The summary per `.pf` (several rows for one name mean several paths):
   `SELECT id, host, process, object_path, extra->>'RunCount' AS runs, extra->>'LastRun' AS last_run,
    extra->>'SourceCreated' AS pf_created, extra->>'Hash' AS hash FROM events
    WHERE artifact = 'prefetch' AND process ILIKE '%<name>%';`
3. What it loaded from unusual places:
   `SELECT id, process, extra->>'FilesLoaded' FROM events WHERE artifact = 'prefetch'
    AND (extra->>'FilesLoaded' ILIKE '%\USERS\%\APPDATA\%' OR extra->>'FilesLoaded' ILIKE '%\TEMP\%') LIMIT 50;`
4. Programs that are rare on this host and ran first in the window under study:
   `SELECT process, min(ts_utc) AS first, count(*) AS runs FROM events WHERE artifact = 'prefetch.run'
    GROUP BY process HAVING min(ts_utc) BETWEEN '<t0>' AND '<t1>' ORDER BY first;`
5. Check the same window with `timeline` for corroboration: evtx process creation (4688, Sysmon 1), amcache and
   shimcache.

## Using tool_run
To parse one `.pf` again, for example one the step note says failed, run PECmd on that one file:
`tool_run {"tool": "PECmd", "input_path": "02_extracted/<label>/C/Windows/Prefetch/<NAME>.EXE-<hash>.pf"}`
The output CSVs go to `06_analysis/tool_run/<NNNN>_pecmd/`. Without `sql` (Examiner), use the folder layout
above. `evidence_register` gives the evidence id, and `step_results` tells you whether `ez_pecmd` was partial.

## What confirms
- A `prefetch.run` time that matches a process creation event, a UserAssist/BAM time, or an SRUM row for the same
  executable.
- The `.pf` path hash matches the path you expect (the `FilesLoaded` list contains the executable's own
  full path).
## What rules out
- No `.pf` for the program on a workstation where other `.pf` files from that period exist, and the program
  is not excluded from prefetching. Wording: "no prefetch evidence of execution", not "did not run".
- A run time earlier than the current file's creation time (check `mft` and `usnjrnl` FileCreate) rules out
  only **this file instance** for that run. Either a different file ran from that path earlier (it was
  replaced or updated), or the file's times are a timestomp lead. Re-check the timezone and clock first.

## Pitfalls
- `LastRun` is also the `ts_utc` of the `prefetch` row. Do not count it twice next to the `prefetch.run` rows.
- Times are UTC. The `.pf` name is upper case and cut at 29 characters.
- An attacker can delete `.pf` files. Missing `.pf` files with `usnjrnl` FileDelete records for them is
  evidence of anti-forensics (T1070.004).
- Prefetch shows execution, not intent or the user. Pair it with user-scoped artifacts (UserAssist, LNK,
  jump lists) to name the account.
