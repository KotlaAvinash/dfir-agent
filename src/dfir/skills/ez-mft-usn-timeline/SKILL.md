---
name: ez-mft-usn-timeline
description: How to read $MFT and $UsnJrnl:$J rows (MFTECmd) to date file creation, renames and deletion, spot timestomping, and build a file-system timeline.
roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]
mitre: [T1070.004, T1070.006, T1074.001]
---
# $MFT and $J: file-system timeline (MFTECmd)

## Goal
Date when a file appeared, changed, was renamed or was deleted. Find files written in the intrusion window,
and detect timestamp manipulation.

## What the artifact proves (and does not)
- **$MFT**: one record per file, including deleted files whose record is not yet reused (`InUse` false).
  - `Created0x10`, `LastModified0x10`, `LastRecordChange0x10` and `LastAccess0x10` are the
    `$STANDARD_INFORMATION` times. User-mode tools can set them, which is how timestomping works.
  - The `0x30` columns are the `$FILE_NAME` times. They are much harder to change.
  - `SI<FN` true (the SI created time is earlier than the FN one), or `uSecZeros` true (whole-second times),
    suggest timestomping (T1070.006). `Copied` marks the pattern of a copied file.
  - `HasAds` and `ZoneIdContents` (the `Zone.Identifier` stream) show a download origin: `ZoneId=3` and
    often the `HostUrl`.
- **$UsnJrnl:$J**: a change journal. One record per change, with `UpdateTimestamp` and the **reasons**
  in `UpdateReasons`:
  - `FileCreate`, `FileDelete`, `RenameOldName` / `RenameNewName` (a rename is two records);
  - `DataExtend`, `DataOverwrite`, `DataTruncation` (content written);
  - `BasicInfoChange` (attributes or timestamps changed: a timestomp leaves one);
  - `SecurityChange`, `StreamChange` (an ADS added or removed), `HardLinkChange`, `ObjectIdChange`, and
    `Close` (the handle closed; the reasons collected while it was open are OR-ed into this record).
- The `$J` rolls over: it usually covers days to weeks. Missing records before its first entry prove
  nothing.
- Neither artifact names the user or the process that made the change.

## Where it is in the case
- Step `ez_mftecmd`, on `02_extracted/<label>/<drive>/$MFT` and `<drive>/$Extend/$J`. The `$J` is parsed with
  the drive's `$MFT` to get parent paths.
- Raw:
  - `03_parsed/<label>/ez/MFTECmd/<drive>/mft/mft.csv`;
  - `03_parsed/<label>/ez/MFTECmd/<drive>/usn/usnjrnl.csv`.
- Event rows:
  - artifact `mft`: `object_path` = the full path in the image (`C:\...`). `ts_utc` from `Created0x10`, else
    `LastModified0x10` (`extra->>'ts_column'`). `extra` has every column, including the `0x30` times,
    `EntryNumber`, `SequenceNumber`, `InUse`, `FileSize`, `SI<FN`, `uSecZeros`, `HasAds` and
    `ZoneIdContents`.
  - artifact `usnjrnl`: `ts_utc` = `UpdateTimestamp`, `action` = `UpdateReasons`, `object_path` = the parent
    path + `Name`.
- Dissect fallbacks: `mft.records` and `usnjrnl`, with Dissect field names.

## Steps
1. Files created in the window, outside Windows and Program Files:
   `SELECT id, ts_utc, object_path, extra->>'FileSize' AS size FROM events WHERE artifact = 'mft'
    AND ts_utc BETWEEN '<t0>' AND '<t1>' AND object_path NOT ILIKE 'C:\Windows\%' ORDER BY ts_utc LIMIT 200;`
2. Timestomp candidates:
   `SELECT id, object_path, extra->>'Created0x10' AS si_created, extra->>'Created0x30' AS fn_created
    FROM events WHERE artifact = 'mft' AND (extra->>'SI<FN' = 'True' OR extra->>'uSecZeros' = 'True')
    AND object_path ILIKE '%.exe' LIMIT 100;`
3. Downloaded files (Zone.Identifier):
   `SELECT id, ts_utc, object_path, extra->>'ZoneIdContents' FROM events WHERE artifact = 'mft'
    AND extra->>'ZoneIdContents' ILIKE '%ZoneId=3%' ORDER BY ts_utc;`
4. The life of one file from the journal (create, write, rename, delete):
   `SELECT id, ts_utc, action, object_path FROM events WHERE artifact = 'usnjrnl'
    AND object_path ILIKE '%<name>%' ORDER BY ts_utc;`
5. Mass deletion or renaming, for example cleanup or ransomware:
   `SELECT date_trunc('minute', ts_utc) AS minute, count(*) FROM events WHERE artifact = 'usnjrnl'
    AND (action ILIKE '%FileDelete%' OR action ILIKE '%RenameNewName%') GROUP BY 1 ORDER BY 2 DESC LIMIT 20;`
6. Timestamp changes on a suspect file: `usnjrnl` rows with `BasicInfoChange` and no `DataExtend` or
   `DataOverwrite`.

## Using tool_run
To parse a drive the pipeline did not cover, for example when the engine setting was `dissect`:
`tool_run {"tool": "MFTECmd", "input_path": "02_extracted/<label>/D/$MFT"}`
To read the strings of a small extracted file, use
`tool_run {"tool": "bstrings", "input_path": "02_extracted/<label>/C/<path>/<file>", "options": {"min_length": 6}}`.
The outputs go to `06_analysis/tool_run/<NNNN>_<tool>/`. Without `sql`, `$MFT` and `$Extend/$J` are at the top
of each drive folder in `02_extracted/<label>/`.

## What confirms
- A `FileCreate` time in `$J` that matches the FN created time in `$MFT`, and the first execution
  (`prefetch.run`).
- An SI time earlier than the FN time, plus a `BasicInfoChange` journal record shortly after creation:
  timestomping.
## What rules out
- The FN times (0x30) and the `$J` FileCreate both predate the incident: the file was there before. Check
  `Copied` first, because a copy keeps old times.

## Pitfalls
- Never use SI times alone to date malware. Compare them with FN and `$J`.
- `usnjrnl` paths come from the current `$MFT`. A reused record can give a deleted file the wrong parent
  path.
- `InUse` false rows are deleted files. Their path can still be resolved, but the content can be overwritten.
- Large drives produce millions of rows. Always filter on time or path, and aggregate.
