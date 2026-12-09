---
name: ez-amcache-shimcache
description: How to read Amcache (AmcacheParser), ShimCache (AppCompatCacheParser) and RecentFileCache rows as evidence that a program was present, with what each does and does not prove about execution.
roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]
mitre: [T1204.002, T1036.005]
---
# Amcache, ShimCache and RecentFileCache: program presence

## Goal
Show that a program was on the host, at which path and with which SHA1, and roughly when the system first
noticed it. Then decide with other artifacts whether it ran.

## What the artifact proves (and does not)
- **Amcache** (`Windows/AppCompat/Programs/Amcache.hve`) is an inventory. On Windows 10+ the
  Compatibility Appraiser adds entries when it scans the disk, so an entry proves the file was **present**,
  not that it ran.
  - The `SHA1` covers **only the first 31,457,280 bytes (about 31.4 MB)** of the file. For a larger file it
    does not equal a full-file hash, so compare it only with another first-31.4-MB hash.
  - The key time `FileKeyLastWriteTimestamp` is roughly when the entry was added or updated. It is not a run
    time.
  - `LinkDate` is the PE compile time from the header. It can be forged.
  - Unassociated file entries (no installed program) are where dropped tools and malware usually appear.
- **ShimCache / AppCompatCache** (SYSTEM hive) lists executables the shim engine looked at.
  - On **Windows 10 and later it shows presence, not execution**. The `Executed` column is not reliable
    there; treat it as unknown. On Windows 7/2008 an executed flag existed, but it is still weak.
  - `LastModifiedTimeUTC` is the file's own last-modified time ($SI), **not** the time it was seen or run.
  - `CacheEntryPosition` 0 is the most recent insertion. Order is the only sequence information.
  - The cache is written to the hive at shutdown. Entries added since the last boot are missing from a hive
    taken from a running or crashed system.
- **RecentFileCache.bcf** (Windows 7 only) lists program paths. There is no time per entry.

## Where it is in the case
- Step `ez_amcacheparser`:
  - raw CSVs `03_parsed/<label>/ez/AmcacheParser/<drive>/amcache_<Kind>.csv`;
  - artifact `amcache.<kind in snake case>`, for example `amcache.unassociated_file_entries`,
    `amcache.associated_file_entries`, `amcache.program_entries`, `amcache.short_cuts`,
    `amcache.drive_binaries`;
  - `object_path` = `FullPath`, `process` = `Name`. `ts_utc` comes from `FileKeyLastWriteTimestamp`, else
    `KeyLastWriteTimestamp`, else `LinkDate`; `extra->>'ts_column'` names the fallback column when one was
    used.
- Step `ez_appcompatcacheparser`:
  - raw `03_parsed/<label>/ez/AppCompatCacheParser/<drive>/shimcache.csv`;
  - artifact `shimcache`, `ts_utc` = `LastModifiedTimeUTC`;
  - `extra`: `ControlSet`, `CacheEntryPosition`, `Executed`, `Duplicate`.
- Step `ez_recentfilecacheparser`:
  - raw `03_parsed/<label>/ez/RecentFileCacheParser/<drive>/recentfilecache.csv`;
  - artifact `recentfilecache`, no `ts_utc`.
- Dissect fallbacks: `amcache.applications` and `amcache.application_files` (Dissect field names),
  `shimcache` and `recentfilecache` (no `extra->>'tool'`).

## Steps
1. Every Amcache entry for a name or a hash:
   `SELECT id, ts_utc, artifact, object_path, extra->>'SHA1' AS sha1, extra->>'Size' AS size,
    extra->>'LinkDate' AS compiled, extra->>'ts_column' AS ts_from FROM events
    WHERE artifact LIKE 'amcache.%' AND (object_path ILIKE '%<name>%' OR extra->>'SHA1' = '<sha1>');`
2. Unassociated binaries in user-writable folders:
   `SELECT id, ts_utc, object_path, extra->>'SHA1' FROM events WHERE artifact = 'amcache.unassociated_file_entries'
    AND (object_path ILIKE '%\Users\%' OR object_path ILIKE '%\ProgramData\%' OR object_path ILIKE '%\Temp\%')
    ORDER BY ts_utc;`
3. The ShimCache entries for the path, in cache order, per control set:
   `SELECT id, object_path, extra->>'ControlSet' AS cs, CAST(extra->>'CacheEntryPosition' AS INTEGER) AS pos,
    ts_utc AS file_modified FROM events WHERE artifact = 'shimcache' AND object_path ILIKE '%<name>%' ORDER BY cs, pos;`
4. The neighbours of an entry, which came into the cache at about the same time:
   `SELECT object_path, CAST(extra->>'CacheEntryPosition' AS INTEGER) AS pos FROM events WHERE artifact = 'shimcache'
    AND extra->>'ControlSet' = '<cs>' AND CAST(extra->>'CacheEntryPosition' AS INTEGER) BETWEEN <pos> - 5 AND <pos> + 5 ORDER BY pos;`
5. Look up the SHA1 with `search` across the case, and check execution in `prefetch.run`, evtx and BAM.

## Using tool_run
To parse a hive again, for example a second control set or a hive another step recovered, run
`tool_run {"tool": "AppCompatCacheParser", "input_path": "02_extracted/<label>/C/Windows/System32/config/SYSTEM"}`.
For Amcache, run
`tool_run {"tool": "AmcacheParser", "input_path": "02_extracted/<label>/C/Windows/AppCompat/Programs/Amcache.hve"}`.
The outputs go to `06_analysis/tool_run/<NNNN>_<tool>/`. Without `sql`, take the paths from the folder
layout and the evidence id from `evidence_register`.

## What confirms
- An Amcache SHA1 that matches a known-bad hash, and is the hash of the same first 31.4 MB.
- Execution comes from another source: `prefetch.run`, evtx 4688 or Sysmon 1, or BAM/UserAssist.
## What rules out
- A path that only appears in ShimCache or Amcache, with no execution artifact in a period where the host
  kept prefetch and logs. Wording: "present, no evidence of execution".
- A different SHA1 for the same path: a different file (an update or a replacement).

## Pitfalls
- Never write "executed" from ShimCache or Amcache alone on Windows 10+.
- ShimCache `ts_utc` is the file's modified time. Timestomping changes it, and it predates the event.
- The same entry appears once per control set. Use `Duplicate` and `ControlSet` before you count.
- Amcache has paths in mixed case and sometimes without the drive letter. Use `ILIKE` and the file name.
