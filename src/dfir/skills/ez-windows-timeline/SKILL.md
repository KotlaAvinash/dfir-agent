---
name: ez-windows-timeline
description: How to read Windows Timeline rows (WxTCmd, ActivitiesCache.db) to show which applications, files and URLs a user had open and for how long, on the Windows builds that still record it.
roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]
mitre: [T1204.002]
---
# Windows Timeline: user activity (WxTCmd)

## Goal
Show what an account had open (an application, a document, a URL), when it started, how long it was in focus,
and what was copied to the clipboard. Use it where the database exists.

## What the artifact proves (and does not)
- `ActivitiesCache.db` (`Users/<user>/AppData/Local/ConnectedDevicesPlatform/<id>/`) is the Windows Timeline
  store (Windows 10 1803+).
- **It was removed in newer builds.** Microsoft stopped syncing it across devices in 2021, and the Timeline UI
  is gone in Windows 11. `ActivitiesCache.db` may still exist there and be partly populated. On newer builds,
  expect the database to be absent, sparse or stale (for example, stopping at an upgrade). Still run step 1 to
  see what is there. Absence on those builds means nothing.
- `Activity` rows:
  - `Executable` (app or AppId), `DisplayText` (often the document or page title) and `ContentInfo`;
  - `StartTime`, `EndTime` and `Duration`;
  - `ActivityType`: for example `ExecuteOpen` (app or file opened), `InFocus` (time in the foreground) and
    `CopyPaste` / clipboard activities, with `ClipboardPayload` when clipboard history was on.
- `ActivityOperations` rows are activities queued for upload. They can survive after the `Activity` row is
  gone.
- `PlatformDeviceId` tells whether the activity happened on this device or was synced from another one.
  Check it before you place the activity on this host.
- It proves **use by that account**, with good timing. It does not prove what was done inside the app.

## Where it is in the case
- Step `ez_wxtcmd`: WxTCmd runs once per `ActivitiesCache.db` (its `-wal` file is extracted with it).
- Raw: `03_parsed/<label>/ez/WxTCmd/<n>/<stamp>_<user>_Activity.csv`, `..._ActivityOperations.csv` and
  `..._Activity_PackageIDs.csv`.
- Event rows:
  - artifacts `windows_timeline.activity`, `windows_timeline.operation` and `windows_timeline.package`;
  - `user` is the profile WxTCmd put in the CSV name, `process` = `Executable`, `object_path` = `DisplayText`,
    else `ContentInfo`;
  - `ts_utc` = `StartTime` (for `package` rows, `Expires`);
  - `Payload`, `ClipboardPayload` and `ClipboardText` are cut at 4000 characters in `extra`.
- When WxTCmd parses the database, SQLECmd's ActivitiesCache output is kept raw only (the step note says so).
  Otherwise those rows are `sqlite.windows_activities_cache_db`.
- Dissect fallback: artifact `activitiescache`, with Dissect field names.

## Steps
1. Is there a Timeline at all, and what period does it cover?
   `SELECT artifact, user, count(*), min(ts_utc), max(ts_utc) FROM events
    WHERE artifact LIKE 'windows_timeline.%' OR artifact IN ('activitiescache', 'sqlite.windows_activities_cache_db') GROUP BY 1, 2;`
2. What one account had open in the window:
   `SELECT id, ts_utc, process, object_path, extra->>'ActivityType' AS type, extra->>'Duration' AS dur
    FROM events WHERE artifact = 'windows_timeline.activity' AND user = '<user>'
    AND ts_utc BETWEEN '<t0>' AND '<t1>' ORDER BY ts_utc;`
3. Documents and pages opened (titles), from this device only:
   `SELECT id, ts_utc, process, object_path, extra->>'PlatformDeviceId' FROM events
    WHERE artifact = 'windows_timeline.activity' AND extra->>'ActivityType' ILIKE '%open%' ORDER BY ts_utc;`
4. Clipboard activity (when clipboard history was on):
   `SELECT id, ts_utc, user, process FROM events WHERE artifact IN ('windows_timeline.activity', 'windows_timeline.operation')
    AND (extra->>'ClipboardPayload' IS NOT NULL OR extra->>'ClipboardText' IS NOT NULL) ORDER BY ts_utc;`
5. Activities that exist only as queued operations:
   `SELECT id, ts_utc, process, object_path, extra->>'OperationType' FROM events WHERE artifact = 'windows_timeline.operation'
    ORDER BY ts_utc;`

## Using tool_run
To parse one database again, run
`tool_run {"tool": "WxTCmd", "input_path": "02_extracted/<label>/C/Users/<user>/AppData/Local/ConnectedDevicesPlatform/<id>/ActivitiesCache.db"}`.
The output goes to `06_analysis/tool_run/<NNNN>_wxtcmd/`. Without `sql`, the databases follow that layout, and
`step_results` says whether `ez_wxtcmd` found any.

## What confirms
- A Timeline `ExecuteOpen` of a document at the same time as its `lnk` or jump list entry, or a program's
  `prefetch.run` at its `StartTime`.
## What rules out
- The activity's `PlatformDeviceId` is another device: it was synced, not done on this host.
- The database ends before the period under study (step 1). Say "not covered", not "no activity".

## Pitfalls
- On Windows 11 or recently upgraded systems, the database may be absent, sparse or stale. Run step 1
  anyway, and state the period it covers before you rely on it.
- Clipboard text can hold secrets. Cite the event id, and never quote a password or token from it.
- `Duration` and `EndTime` can be empty for open activities. Use `StartTime` alone then.
- `Executable` is sometimes an AppId or a package name, not a path. Look it up in `windows_timeline.package`.
