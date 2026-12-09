---
name: ez-lnk-jumplists
description: How to read LNK shortcut (LECmd) and jump list (JLECmd) rows as evidence that a user opened a file or folder, when, from which volume or share, and with which program.
roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]
mitre: [T1204.002, T1547.009]
---
# LNK files and jump lists: files a user opened (LECmd, JLECmd)

## Goal
Show that an account opened a file or folder, when it first and last did so, where the target was (local,
removable, network), and with which application.

## What the artifact proves (and does not)
- Windows creates a shortcut in `Users/<user>/AppData/Roaming/Microsoft/Windows/Recent/` when the user
  opens a file through the shell. That shortcut is a `.lnk`:
  - **`SourceCreated` (the .lnk's own creation time) ≈ the first time** a file with that name was opened.
  - **`SourceModified` ≈ the last time** it was opened.
  - These hold for the automatic Recent shortcuts only. A shortcut copied or made by hand (Desktop, Startup,
    a dropped `.lnk`) dates the copy, not an open.
- `TargetCreated`, `TargetModified` and `TargetAccessed` are the **target's** timestamps as they were at the
  last open. `FileSize` is the target's size then.
- `VolumeSerialNumber`, `DriveType` (Removable, Fixed, Network) and `VolumeLabel` identify the volume, and
  `NetworkPath` / `CommonPath` the share. `MachineID` (NetBIOS name) and `MachineMACAddress` come from the
  tracker block and name the machine that held the target.
- `Arguments` holds the command line of a shortcut. Malicious LNKs (T1204.002, T1547.009 in Startup) hide
  PowerShell or cmd arguments there.
- **Jump lists** are per application (`AppId`):
  - `AutomaticDestinations` hold a DestList with one entry per opened item: `CreationTime`, `LastModified`
    (≈ last open through that app), `InteractionCount`, `Path`, `Hostname` and `MRU` order.
  - `CustomDestinations` hold pinned and task items.
- Neither artifact proves that the file content was read or changed. Opening a folder also makes a `.lnk`.

## Where it is in the case
- Step `ez_lecmd`: LECmd runs once over `02_extracted/<label>`.
  - Raw: `03_parsed/<label>/ez/LECmd/lecmd.csv`.
  - Artifact `lnk`. `object_path` = `LocalPath`, else `TargetIDAbsolutePath`, else `NetworkPath`.
  - `ts_utc` from `SourceModified`, else `SourceCreated` (`extra->>'ts_column'` says which).
  - `user` is the profile from the `.lnk`'s own path.
- Step `ez_jlecmd`:
  - Raw: `03_parsed/<label>/ez/JLECmd/jlecmd_AutomaticDestinations.csv` (artifact `jumplist.auto`) and
    `jlecmd_CustomDestinations.csv` (`jumplist.custom`).
  - `process` = `AppIdDescription`, `object_path` = `Path` (else `LocalPath`).
  - `ts_utc` from `LastModified`, else `SourceModified`.
- Dissect fallback: artifact `lnk` (Dissect field names). Dissect has no jump list parser: without JLECmd
  there are no `jumplist.*` rows, and the step note says so.

## Steps
1. Everything an account opened, in time order:
   `SELECT id, ts_utc, artifact, process, object_path FROM events
    WHERE (artifact = 'lnk' OR artifact LIKE 'jumplist.%') AND user = '<user>' ORDER BY ts_utc;`
2. First and last open of one file name:
   `SELECT id, object_path, extra->>'SourceCreated' AS first_open, extra->>'SourceModified' AS last_open,
    extra->>'DriveType' AS drive, extra->>'VolumeSerialNumber' AS vsn, extra->>'MachineID' AS machine
    FROM events WHERE artifact = 'lnk' AND object_path ILIKE '%<name>%';`
3. Files opened from removable media or shares:
   `SELECT id, ts_utc, user, object_path, extra->>'DriveType', extra->>'VolumeLabel', extra->>'NetworkPath'
    FROM events WHERE artifact = 'lnk' AND (extra->>'DriveType' ILIKE '%removable%' OR extra->>'NetworkPath' IS NOT NULL)
    ORDER BY ts_utc;`
4. Shortcuts with arguments (possible malicious LNK):
   `SELECT id, ts_utc, object_path, extra->>'Arguments' FROM events
    WHERE artifact IN ('lnk', 'jumplist.auto', 'jumplist.custom') AND extra->>'Arguments' IS NOT NULL LIMIT 50;`
5. What one application opened, by interaction count:
   `SELECT object_path, extra->>'InteractionCount' AS n, ts_utc FROM events WHERE artifact = 'jumplist.auto'
    AND process ILIKE '%<app>%' ORDER BY ts_utc DESC;`

## Using tool_run
To parse one suspicious shortcut, or a user's whole Recent folder again, run
`tool_run {"tool": "LECmd", "input_path": "02_extracted/<label>/C/Users/<user>/AppData/Roaming/Microsoft/Windows/Recent/<name>.lnk"}`.
For jump lists, run
`tool_run {"tool": "JLECmd", "input_path": "02_extracted/<label>/C/Users/<user>/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations"}`.
The outputs go to `06_analysis/tool_run/<NNNN>_lecmd/` (or `_jlecmd`). Without `sql`, use this layout and the
evidence id from `evidence_register`.

## What confirms
- A LNK and a jump list entry for the same target agree on the times, and a ShellBag exists for its folder.
- The volume serial or label matches a USB device in `registry.devices`, or the share matches a logon in evtx.
## What rules out
- A `.lnk` outside `Recent` (Desktop, Startup) cannot date an open. Use it only as presence or persistence.
- The target times show that the file was created after the claimed open.

## Pitfalls
- The Recent folder keeps one `.lnk` per target **name**. Two files with the same name share it, so
  `SourceCreated` can belong to the other file.
- `user` comes from the path. For a `.lnk` found outside a profile, it is empty.
- AppIds are per application build. Check `AppIdDescription`, and do not guess unknown ids.
- `extra` keeps `MachineMACAddress`. A MAC is identifying data: cite it, and do not spread it beyond the finding.
