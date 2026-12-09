---
name: ez-srum
description: How to read SRUM rows (SrumECmd) to show per-application network bytes, resource use and connected networks, hour by hour, for about the last month.
roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]
mitre: [T1041, T1048, T1567]
---
# SRUM: per-application usage by the hour (SrumECmd)

## Goal
Measure how much data an application sent and received, and how much disk I/O it did. Do this per user and
per hour, to support or rule out exfiltration, mining or a tool's activity.

## What the artifact proves (and does not)
- SRUM (`Windows/System32/sru/SRUDB.dat`, Windows 8+) records **hourly totals**. Each row is one application,
  one user and one interface for **about one hour**. `Timestamp` is when the record was written, so the
  bytes were used in about the hour before it.
- `sru.network_usages`: `BytesSent` and `BytesReceived` per app, per interface (`InterfaceLuid`,
  `InterfaceType`, `L2ProfileId` / `ProfileName` = the Wi-Fi or network profile).
- `sru.app_resource_use_info`: foreground and background bytes read and written, and cycle time, per app.
- `sru.network_connections`: connected time per network profile. Others include `sru.push_notifications`,
  `sru.energy_usage` and `sru.app_timeline_provider`.
- It proves **volume**, not **destination**. There is no IP address, host or file name. "<app> sent
  <n> MB in the hour before <t>" is the strongest claim.
- Retention is about 30-60 days. The newest hour or so may still be in the SOFTWARE hive's SRUM extension
  keys, not in the database.
- `ExeInfo` is the app path as Windows recorded it, sometimes as `\Device\HarddiskVolumeN\...`. It can also be
  a service name or a package name.

## Where it is in the case
- Step `ez_srumecmd`: SrumECmd runs on `02_extracted/<label>/<drive>/Windows/System32/sru/SRUDB.dat`, with
  `-r` the drive's SOFTWARE hive when it was extracted, so app names resolve.
- A dirty database is repaired **on a copy** in the step's work folder (`sru_copy`, `esentutl /r sru /i`), and
  the step note says so. `02_extracted` is never changed.
- Raw: `03_parsed/<label>/ez/SrumECmd/<drive>/<stamp>_SrumECmd_<Kind>_Output.csv`, one CSV per table.
- Event rows:
  - artifact `sru.<kind in snake case>`: `sru.network_usages`, `sru.app_resource_use_info`,
    `sru.network_connections`, `sru.push_notifications`, `sru.energy_usage`, `sru.app_timeline_provider`,
    `sru.vfuprov`;
  - `ts_utc` = `Timestamp`, `process` = `ExeInfo`, `user` = `UserName`, else `Sid`;
  - the counters are in `extra` as text. Cast them before you add them up.
- Dissect fallback: `sru.application`, `sru.network_data` and `sru.network_connectivity`, with Dissect field
  names.

## Steps
1. Top senders across the whole period:
   `SELECT process, user, sum(TRY_CAST(extra->>'BytesSent' AS BIGINT)) AS sent,
    sum(TRY_CAST(extra->>'BytesReceived' AS BIGINT)) AS received FROM events WHERE artifact = 'sru.network_usages'
    GROUP BY process, user ORDER BY sent DESC LIMIT 20;`
2. Hour by hour for one app (look for spikes):
   `SELECT ts_utc, extra->>'ProfileName' AS network, TRY_CAST(extra->>'BytesSent' AS BIGINT) AS sent
    FROM events WHERE artifact = 'sru.network_usages' AND process ILIKE '%<name>%' ORDER BY ts_utc;`
3. Hours where the upload was much larger than the download (possible exfiltration):
   `SELECT ts_utc, process, user, extra->>'BytesSent', extra->>'BytesReceived' FROM events
    WHERE artifact = 'sru.network_usages'
    AND TRY_CAST(extra->>'BytesSent' AS BIGINT) > 10 * greatest(TRY_CAST(extra->>'BytesReceived' AS BIGINT), 1)
    AND TRY_CAST(extra->>'BytesSent' AS BIGINT) > 50000000 ORDER BY ts_utc;`
4. Disk activity of an app (encryption or staging):
   `SELECT ts_utc, process, extra->>'ForegroundBytesWritten', extra->>'BackgroundBytesWritten' FROM events
    WHERE artifact = 'sru.app_resource_use_info' AND process ILIKE '%<name>%' ORDER BY ts_utc;`
5. If there are no `sru.*` rows from SrumECmd, check the fallback:
   `SELECT artifact, count(*) FROM events WHERE artifact LIKE 'sru.%' GROUP BY artifact;`

## Using tool_run
To parse a SRUDB.dat again, for example one from another drive or a volume shadow copy, run
`tool_run {"tool": "SrumECmd", "input_path": "02_extracted/<label>/C/Windows/System32/sru/SRUDB.dat"}`.
tool_run does not repair a dirty database. If it reports a dirty shutdown, use the step's rows, or ask the Lead
for the pipeline step again with `propose_task`. The output goes to `06_analysis/tool_run/<NNNN>_srumecmd/`.

## What confirms
- A spike in sent bytes in the same hour as proxy or firewall logs, a cloud-sync client or archive tool
  execution (`prefetch.run`), or a staging folder seen in `usnjrnl`.
## What rules out
- No `sru.network_usages` rows for the app across a period the database covers. Check the first and last
  `ts_utc` of the table first.
- The volume is the same as normal days for that app.

## Pitfalls
- Times are hour buckets. Do not claim minute precision.
- Bytes are per interface. Add the rows of one hour up before you compare.
- Values are stored as text in `extra`. Always `TRY_CAST(... AS BIGINT)`.
- A browser or sync client sends a lot on normal days. Compare with the app's own baseline.
