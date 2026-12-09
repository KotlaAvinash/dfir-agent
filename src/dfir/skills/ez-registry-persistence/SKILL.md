---
name: ez-registry-persistence
description: How to read RECmd batch rows (registry.*) and the Dissect registry fallbacks for persistence (Run keys, services, scheduled tasks) and user execution (UserAssist, BAM).
roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]
mitre: [T1547.001, T1543.003, T1112, T1053.005]
---
# Registry: persistence and execution keys (RECmd)

## Goal
Find autostart entries (Run/RunOnce, services, Winlogon, IFEO, scheduled task cache) and user execution
traces (UserAssist, BAM) in the hives. Date them, and tie each one to a binary on disk.

## What the artifact proves (and does not)
- A value under an autostart key proves that the system **was configured** to start that command. It does not
  prove that the command ran, or when it was added.
- `LastWriteTimestamp` is the **key's** last write time. It is not the value's time: any value written in
  the key updates it. It is an upper bound for when the value was added.
- `Deleted` true means RECmd recovered the key or value from free space in the hive. It existed once and was
  removed: often cleanup.
- UserAssist (NTUSER) counts GUI program launches by that user. The name is ROT13-decoded by RECmd; the run
  count and last run time are decoded fields. This is execution evidence for one account.
- BAM/DAM (SYSTEM, Windows 10 1709+) holds a last-execution time per user SID and executable path. Entries
  older than about a week can be removed at boot.
- Services: `ImagePath`, `ServiceDll` and `Start` (2 = automatic). A new service is often in evtx 7045 as well.
- `Category` and `Description` come from the batch file. The default is `DFIRBatch.reb`
  (`settings.ez_recmd_batch`). A key the batch does not list is **not** in these rows.

## Where it is in the case
- Step `ez_recmd`: RECmd runs once over `02_extracted/<label>`, with the batch file `settings.ez_recmd_batch`
  from RECmd's `BatchExamples`.
- Raw: `03_parsed/<label>/ez/RECmd/recmd.csv`. Plugin detail CSVs (`recmd_<Plugin>.csv`) are kept raw.
- Event rows:
  - artifact `registry.<Category in snake case>`, for example `registry.autoruns`,
    `registry.program_execution` (UserAssist, BAM, AppCompatFlags), `registry.services`,
    `registry.threat_hunting`, `registry.user_activity`, `registry.installed_software`,
    `registry.devices`, `registry.user_accounts`;
  - `ts_utc` = `LastWriteTimestamp`, `object_path` = `<HivePath>\<KeyPath>`;
  - `user` is the profile of an NTUSER/UsrClass hive;
  - `extra`: `HivePath`, `HiveType`, `Description`, `Category`, `KeyPath`, `ValueName`, `ValueType`,
    `ValueData`, `ValueData2`, `ValueData3`, `Comment`, `Deleted`, `PluginDetailFile`.
- Dissect fallback (RECmd missing, or its batch file missing): artifacts `runkeys`, `services`, `userassist`,
  `bam`, with Dissect field names.

## Steps
1. All autostart values, recovered ones first:
   `SELECT id, ts_utc, user, extra->>'KeyPath' AS key, extra->>'ValueName' AS name, extra->>'ValueData' AS data,
    extra->>'Deleted' AS deleted FROM events WHERE artifact = 'registry.autoruns' ORDER BY deleted DESC, ts_utc;`
2. Commands that point to user-writable folders, script hosts or encoded commands:
   `SELECT id, ts_utc, artifact, extra->>'KeyPath', extra->>'ValueData' FROM events WHERE artifact LIKE 'registry.%'
    AND (extra->>'ValueData' ILIKE '%\AppData\%' OR extra->>'ValueData' ILIKE '%\Temp\%'
         OR extra->>'ValueData' ILIKE '%powershell%' OR extra->>'ValueData' ILIKE '%-enc%' OR extra->>'ValueData' ILIKE '%rundll32%')
    LIMIT 100;`
3. Services and their image paths:
   `SELECT id, ts_utc, extra->>'KeyPath', extra->>'ValueName', extra->>'ValueData' FROM events
    WHERE artifact = 'registry.services' AND extra->>'ValueName' IN ('ImagePath', 'ServiceDll', 'Start') ORDER BY ts_utc DESC;`
4. User execution (UserAssist, BAM) for a program:
   `SELECT id, ts_utc, user, extra->>'Description', extra->>'ValueName', extra->>'ValueData', extra->>'ValueData2',
    extra->>'ValueData3' FROM events WHERE artifact = 'registry.program_execution' AND extra->>'ValueName' ILIKE '%<name>%';`
5. If there are no `registry.*` rows, query the fallback:
   `SELECT id, artifact, ts_utc, message FROM events WHERE artifact IN ('runkeys', 'services', 'userassist', 'bam') LIMIT 100;`
6. For each command, check that the binary exists and ran: `amcache.*`, `shimcache`, `prefetch.run`, evtx 7045 / 4697.

## Using tool_run
To dump one key (with its subkeys and values) from a single hive, use `key`:
`tool_run {"tool": "RECmd", "input_path": "02_extracted/<label>/C/Users/<user>/NTUSER.DAT", "options": {"key": "Software\\Microsoft\\Windows\\CurrentVersion\\Run"}}`
Add `"value": "<value name>"` next to `key` to dump only one value.

The RECmd option rules in tool_run:
- `key`, or `key` with `value`, and no `batch`: RECmd dumps that key. The batch (`--bn`) is dropped.
- `batch` together with `key` or `value`: refused.
- `value` without `key`: refused.
- None of these options: the pipeline's batch (`settings.ez_recmd_batch`) is used.

The alternative is a narrower batch from `BatchExamples`, for example the autostart locations:
`tool_run {"tool": "RECmd", "input_path": "02_extracted/<label>/C/Users/<user>/NTUSER.DAT", "options": {"batch": "RegistryASEPs.reb"}}`

Without `sql`, the hives are in `02_extracted/<label>/<drive>/Windows/System32/config/` and `.../Users/<user>/NTUSER.DAT`. The
outputs go to `06_analysis/tool_run/<NNNN>_recmd/`.

## What confirms
- The autostart command's binary exists (`mft`, `amcache.*`), ran (`prefetch.run`, evtx 4688), and the
  key's `LastWriteTimestamp` fits the intrusion window.
- A service install event (7045) with the same `ImagePath`.
## What rules out
- The binary is a signed vendor component at its normal path, the key time predates the incident, and there is
  nothing else unusual. Say "benign as far as checked", with the checks you made.

## Pitfalls
- The key time is not the value time. Do not write "the Run value was added at <t>"; write "at or before <t>".
- Dirty hives: RECmd replays the `.LOG1/.LOG2` files next to a dirty hive. If the logs were not extracted,
  recent changes can be missing, or RECmd can skip the hive. Read the `ez_recmd` notes in `step_results`.
- `registry.other` holds rows whose batch entry had no category. Check it before you conclude a key is absent.
- `ValueData` in a row message is cut at 500 characters. The full value is in `extra->>'ValueData'`.
