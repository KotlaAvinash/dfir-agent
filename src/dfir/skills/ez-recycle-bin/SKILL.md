---
name: ez-recycle-bin
description: How to read Recycle Bin rows (RBCmd, $I files) to show which file a user deleted, from where, its size and the deletion time.
roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]
mitre: [T1070.004]
---
# Recycle Bin: files a user deleted (RBCmd)

## Goal
List the files an account sent to the Recycle Bin, with the original path, size and deletion time. Tie each
deletion to the activity around it, for example cleanup after an intrusion.

## What the artifact proves (and does not)
- Deleting a file through the shell moves it to `$Recycle.Bin/<SID>/`. Two files are made:
  - `$R<id>` holds the content;
  - `$I<id>` holds the original path, the size and the **deleted time (`DeletedOn`, written when the file
    was recycled)**.
- RBCmd reads the `$I` file. The **SID folder names the account** that deleted the file.
- It does **not** cover files deleted with Shift+Delete, from the command line (`del`, `Remove-Item`), by
  most programs, or from removable or network drives. Those bypass the bin, so an empty bin is not proof
  that nothing was deleted.
- Emptying the bin removes both files. Restoring one removes both too. A `$I` record with no `$R` means the
  content was removed or never existed (an item restored or purged on its own).
- Windows 10+ `$I` files are version 2, with a variable-length path. Windows Vista to 8 use version 1. RBCmd
  reads both.

## Where it is in the case
- Step `ez_rbcmd`: RBCmd runs once per drive on `02_extracted/<label>/<drive>/$Recycle.Bin`, recursing into
  the SID folders.
- By default only the `$I*` files are extracted (triage target `$Recycle.Bin/*/$I*`). The `$R` content is not
  in `02_extracted` unless the triage targets were widened.
- Raw: `03_parsed/<label>/ez/RBCmd/<drive>/rbcmd.csv`.
- Event rows:
  - artifact `recyclebin`: `ts_utc` = `DeletedOn`, `object_path` = `FileName` (the original full path);
  - `extra`: `SourceName` (the `$I` path), `FileType`, `FileSize`, `DeletedOn`, and `sid` (the SID folder,
    added by the step).
- Dissect fallback: artifact `recyclebin`, with Dissect field names.

## Steps
1. Every deletion in time order, with the account SID:
   `SELECT id, ts_utc, object_path, extra->>'FileSize' AS size, extra->>'sid' AS sid FROM events
    WHERE artifact = 'recyclebin' ORDER BY ts_utc;`
2. Deletions in the window, by SID:
   `SELECT extra->>'sid' AS sid, count(*), min(ts_utc), max(ts_utc) FROM events WHERE artifact = 'recyclebin'
    AND ts_utc BETWEEN '<t0>' AND '<t1>' GROUP BY 1;`
3. Tools, archives and scripts that were deleted:
   `SELECT id, ts_utc, object_path FROM events WHERE artifact = 'recyclebin'
    AND regexp_matches(lower(object_path), '\.(exe|dll|ps1|bat|vbs|js|zip|7z|rar)$') ORDER BY ts_utc;`
4. Map the SID to an account: `registry.user_accounts` rows, evtx 4624 `TargetUserSid`, or the profile list.
5. Use `timeline` around each `DeletedOn` time. Check `usnjrnl` for the `$R`/`$I` rename and the original file's
   history, and check prefetch for the program before it was deleted.

## Using tool_run
To parse one SID folder or a single `$I` file again, run
`tool_run {"tool": "RBCmd", "input_path": "02_extracted/<label>/C/$Recycle.Bin/<SID>"}`.
The output goes to `06_analysis/tool_run/<NNNN>_rbcmd/`. Without `sql`, the bins are at
`02_extracted/<label>/<drive>/$Recycle.Bin/<SID>/`.

## What confirms
- A `usnjrnl` rename of the original name to `$R<id>` at the `DeletedOn` time.
- The same file seen earlier in `mft`, `lnk` or `prefetch.run` (it existed and was used before it was deleted).
## What rules out
- The `DeletedOn` time is outside the window under study, or the SID belongs to another account than the one
  in the hypothesis.

## Pitfalls
- `DeletedOn` is UTC. Do not read it as the file's own last-modified time.
- An empty bin does not mean no deletion. Check `usnjrnl` FileDelete records.
- Several drives each have their own bin. Group by drive (`extra->>'SourceName'`) when you count.
