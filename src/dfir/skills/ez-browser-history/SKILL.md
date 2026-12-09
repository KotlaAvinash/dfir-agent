---
name: ez-browser-history
description: How to read Chromium, Edge and Firefox history, download and search rows (SQLECmd browser.* maps) to show which sites a user visited and what was downloaded.
roles: [examiner, specialist, malware_analyst, correlation_analyst, lead]
mitre: [T1105, T1189, T1567]
---
# Browser history and downloads (SQLECmd)

## Goal
Show which URLs a profile visited and when, what it downloaded and where the download was saved, and which
searches it typed. Tie these to a file on disk and its first execution.

## What the artifact proves (and does not)
- Chromium and Edge `History`: a visit row means the browser loaded the URL at `VisitTime (UTC)`.
  - `TypedCount` > 0 means the user typed the URL, not only followed a link.
  - `VisitCount` is the total for that URL.
  - `FromVisitID` chains a visit to the page that led to it.
- Chromium downloads: `TargetPath` (where it was saved), `CurrentPath`, `ReceivedBytes` / `TotalBytes`
  (complete or not), `StartTime`, `EndTime`, `Opened`, `State`, `DangerType`, `DownloadURL`, `ReferrerURL`
  and `TabURL`.
- Firefox `places.sqlite`: `VisitDate`, `LastVisitDate`, `VisitCount` and `VisitType` (1 link, 2 typed,
  7 download ...).
- History proves that **the browser profile** loaded the URL. It does not prove who sat at the keyboard, and
  it does not prove that a page's content was seen (redirects and iframes also make rows).
- Private/InPrivate browsing, a cleared history and a deleted profile leave **no rows**. Absence is weak.

## Where it is in the case
- Step `ez_sqlecmd`: SQLECmd runs once over `02_extracted/<label>` with `--hunt`, so every SQLite file is tried
  against every map. The triage targets extract Chrome and Edge `History`, `Cookies`, `Web Data` and
  `Login Data`, and Firefox `places.sqlite`.
- Raw: `03_parsed/<label>/ez/SQLECmd/<stamp>_<CSVPrefix>_<BaseFileName>_<map id>.csv`.
- Event rows:
  - artifact `browser.<map in snake case>` for Chromium, Edge and Firefox maps, for example
    `browser.chromium_browser_history_visits`, `browser.chromium_browser_downloads`,
    `browser.chromium_browser_keyword_searches`, `browser.edge_browser_navigation_history`,
    `browser.firefox_history`. Other SQLite maps give `sqlite.<map>`.
  - `ts_utc` is the first column whose name looks like a time (`VisitTime (UTC)`, `VisitDate`, `StartTime`
    ...). `extra->>'ts_column'` names it when an earlier one was empty.
  - `object_path` = `URL`, else the database path. `extra->>'SourceFile'` is the database the row came from;
    the profile (user) is in that path. The `user` column is empty.
- Dissect fallback: artifact `browser.history`, with Dissect field names.

## Steps
1. Which browser tables there are:
   `SELECT artifact, count(*), min(ts_utc), max(ts_utc) FROM events WHERE artifact LIKE 'browser.%' GROUP BY artifact;`
2. Visits to a domain, with the profile:
   `SELECT id, ts_utc, object_path, extra->>'URLTitle' AS title, extra->>'TypedCount' AS typed, extra->>'SourceFile' AS db
    FROM events WHERE artifact = 'browser.chromium_browser_history_visits' AND object_path ILIKE '%<domain>%' ORDER BY ts_utc;`
3. Downloads of executables, scripts and archives:
   `SELECT id, ts_utc, extra->>'DownloadURL' AS url, extra->>'TargetPath' AS saved_to, extra->>'ReceivedBytes' AS got,
    extra->>'TotalBytes' AS total, extra->>'SourceFile' AS db FROM events WHERE artifact = 'browser.chromium_browser_downloads'
    AND regexp_matches(lower(extra->>'TargetPath'), '\.(exe|dll|msi|ps1|js|vbs|hta|zip|iso|lnk)$') ORDER BY ts_utc;`
4. Firefox visits in the window:
   `SELECT id, ts_utc, object_path, extra->>'Title', extra->>'VisitType' FROM events WHERE artifact = 'browser.firefox_history'
    AND ts_utc BETWEEN '<t0>' AND '<t1>' ORDER BY ts_utc;`
5. Searches the user typed:
   `SELECT id, ts_utc, message FROM events WHERE artifact = 'browser.chromium_browser_keyword_searches' ORDER BY ts_utc;`
6. For each download, find the saved file in `mft` (`ZoneIdContents` holds the `HostUrl`) and its first run in
   `prefetch.run`.

## Using tool_run
To parse one profile's database again, run
`tool_run {"tool": "SQLECmd", "input_path": "02_extracted/<label>/C/Users/<user>/AppData/Local/Google/Chrome/User Data/Default/History"}`.
SQLECmd picks the maps by the file's identity. The output goes to `06_analysis/tool_run/<NNNN>_sqlecmd/`.
Without `sql`, the profiles follow the layout `02_extracted/<label>/<drive>/Users/<user>/AppData/...`.

## What confirms
- A download row whose `TargetPath` exists in `mft` with a Zone.Identifier `HostUrl` from the same site, and a
  later `prefetch.run` of it.
- A visit just before a phishing attachment opened (`lnk`, Office MRU) or before a process ran.
## What rules out
- The URL appears only in `Cookies` or `Favicons` and has no visit: a third-party resource, not a visit.
- The visit belongs to another profile (`extra->>'SourceFile'`) than the account in the hypothesis.

## Pitfalls
- Column names contain spaces and brackets. Quote them in full: `extra->>'VisitTime (UTC)'`.
- `Login Data` and `Cookies` can hold secrets. Never copy a cookie value, token or saved password into a
  finding. Cite the row id instead.
- Edge and Chrome share the Chromium maps (`ChromiumBrowser`). Tell them apart by `extra->>'SourceFile'`.
- Times are UTC. Firefox stores them as microseconds and the map converts them; check one row against the
  raw CSV if something looks off.
