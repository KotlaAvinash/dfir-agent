# Benchmark 2 fixes — report (local only)

Branch `main`, on top of 1627e3b. Commits:

- ab12f7d fix: doctor prints missing optional tools as [WARN], not [FAIL] (B6)
- 5f7edcb fix: dissect group steps — unsupported plugin is a note, plugins that ran empty are 'no data' (B2, B3)
- d98957a fix: antivirus-blocked reads are the antivirus limitation and re-run; a failed step always has a note (B1, B3 guard)
- 4009d38 fix: drop svcscan's repeated service records, count them in extra (B4)

B5 needed no code change (0 detections is correct for the current rules; evidence below).
Nothing in <cases-root>\bench2 was modified: the case DB was opened `read_only=True`, the work
folder and case001.pcap were only read. No re-run was needed.

---

## B1 — antivirus quarantine shown as a read error

**Finding.** `hayabusa` on E001 failed with `could not read hayabusa CSV: [Errno 22] Invalid
argument`. Python's `open()` goes through the C runtime (`_wopen`), which maps the Win32 error
`ERROR_VIRUS_INFECTED` (225) / `ERROR_VIRUS_DELETED` (226) to `EINVAL` and drops the Win32 code, so
the exception carries `errno 22` and `winerror None`. Only Win32-API calls (`os.stat`, `_winapi`)
keep `winerror`.

**Fix.** New shared helper `src/dfir/pipeline/avblock.py`:

- `av_blocked(exc, path)` — true for `winerror` 225/226 (also when wrapped in another exception);
  for a bare errno 22 with no winerror it probes the file once with `_winapi.CreateFile` to get
  the real Win32 code (never guesses without a path, never raises).
- `quarantine_note(file)` / `QUARANTINE_NOTE` — the existing H2 Task 6 text (the runner re-exports
  `QUARANTINE_NOTE` so old imports keep working).
- `is_removed(path, size)` — the runner's post-step check; `runner._is_removed` now delegates to it.

New `StepOutput.blocked: list[str]` — file names a step could not read because antivirus blocked
them. The runner (`settle`) adds the antivirus note if missing, makes a `done` step `partial`, logs
`output_removed` (details `blocked_on_read: true`) and `persist` writes the names to the state
entry's `rerun`, so the next run runs the step again (the mechanism removed outputs already use).
A `failed` step is re-run anyway. `blocked` survives the pending-load payload.

Users of the helper: hayabusa (CSV read: `failed`, or `partial` keeping the rows read before the
block), log_parse (per member; covers the CSV/JSON/text log reader `dfir.logs.reader`), evtx_files
(loose EVTX members) and pcap_parse (capture open and mid-file read). Those are the parsers that
read a tool's output or a file from disk themselves; the other parsers read through Dissect /
Volatility inside the image, or only write.

**Tests.** `tests/pipeline/test_avblock.py` (winerror 225/226, errno-22 probe path, wrapped errors,
readable-file probe, `is_removed` with `open` monkeypatched to raise winerror 225);
`test_hayabusa.py` (Path.open monkeypatched to raise winerror 225/226 → failed + note + blocked;
block after one row → partial); `test_log_parse.py`, `test_evtx_files.py`, `test_pcap_parse.py`
(builtins.open raising winerror 225/226); `test_tree_kill_and_av.py::test_read_blocked_by_antivirus_is_the_limitation_and_runs_again`
(runner: partial, note, `rerun` in state, `output_removed` logged, next run re-runs and clears it).

## B2 — unsupported plugins reported as partial

**Finding.** `E008 dissect_execution partial (plugin prefetch skipped: Unsupported function
'prefetch' …)`: any plugin state other than `ok` set `skipped`, which made the step partial.

**Fix** (`dissect_windows.py`). A plugin that raised only `UnsupportedPluginError` (from
`get_function` or the iterator's first step) adds the note `<plugin>: not present on this image`
and is not a problem: the step stays `done` when the other plugins ran fine. The existing rule is
unchanged: 0 rows and every plugin unsupported → `done` with
`no data: … not present on this image`. Skipped / stopped / records-skipped plugins still make the
step `partial` (rows) or `failed` (no rows). The plugin log still records `status=unsupported` with
Dissect's reason.

**Tests.** unsupported + good plugin → done with the note (both raise sites); unsupported + a real
mid-stream error → partial; existing "only unsupported" and "zero rows with another error still
fails" tests kept; the old assertion on `plugin evtx skipped:` updated to the new note.

## B3 — dissect_defender on E008 failed with no details

**Root cause** (from `<cases-root>\bench2\_system\work\E008\dissect_defender\dissect.log`, read
only): all four plugins ran fine and found nothing —

    plugin=defender.quarantine records=0 status=ok reason=-
    plugin=defender.exclusions records=0 status=ok reason=-
    plugin=defender.mplog records=0 status=ok reason=-
    plugin=defender.mpcmdrun records=0 status=ok reason=-

`DissectWindows._run` had `elif total == 0: status = "failed"` with nothing appended to `notes`,
so a group whose plugins all ran cleanly with 0 records became `failed` with an empty note list
(the run log shows `E008 dissect_defender failed` with no reason). No exception was involved; the
DC simply has no Defender quarantine / exclusions / MpCmdRun logs.

**Fix.** 0 rows and no problem plugin (each `ok` or `unsupported`) → `done` with
`no data: <plugins that ran> returned no records` (plus the `not present` notes of unsupported
ones). Generic guard in the runner: a step ending `failed` with no non-blank note gets
`step failed without a reason (bug): parser <name> returned status 'failed' with no note (no
exception, no exit code)` in `settle` (so the activity log's `error` carries it), with a backstop
in `finish` for every other path (`no note was recorded for this failure`). Worker crashes,
exceptions and timeouts already carried the exit code / exception text.

**Tests.** defender-like group of empty plugins → done + `no data` note; empty + unsupported mix;
runner: a parser returning `failed` with `[]` notes, and one with only a blank note, both get the
guard note (state and activity log).

## B4 — volatility_services: 43,221 rows on E003 vs 885 on E007

**Investigation** (case DB, read only):

- E003: 43,221 rows, 727 distinct (name, offset, …) records, 645 distinct services when the offset
  is ignored. The most repeated messages occur 110 times each, *with the same Offset*, e.g.
  `svcscan: Name=AFD … Offset=0x146a4e10360 …` ×110, with distinct row sequence numbers
  (`raw_ref …#631`, `#660`, `#1290`, …) — i.e. distinct rows from the plugin, not a mapping loop.
- E007: 885 rows, 474 distinct records, 410 services.
- 82 E003 services (e.g. TermService, nsi) exist at two offsets with every other value identical.

**Root cause** — in Volatility 3 itself (installed `volatility3/framework/plugins/windows/svcscan.py`,
`service_scan`): on Vista+ it scans services.exe for `serH` service headers and, for each header
found, walks `ServiceRecord.traverse()`, stopping at the first record already in `seen`. `seen`
holds the row *tuples* from `get_record_tuple`; those contain `renderers.NotApplicableValue` /
`UnreadableValue` instances (PID of a stopped service, missing registry binary / DLL), and
`BaseAbsentValue` defines no `__eq__`, so no tuple ever equals an earlier one. Every header hit
therefore re-yields the rest of the list. Our mapping writes each plugin row once.

**Fix** (`memory.py`). For `_DEDUPE_PLUGINS = {"svcscan"}` the parser keeps the first record per
identity — every value except `Offset` (so name, PID, state, start type, type, display name,
binary, registry binary, DLL and order must all match; this is stricter than the brief's
name/PID/binary/state key and gives the same 645 on E003) — in first-seen order. The kept row gets
`extra.duplicates` (repeats dropped) and `extra.duplicate_offsets` (other structures, hex) when
a repeat sat elsewhere; the step notes `windows.svcscan.SvcScan: N duplicate record(s) dropped …`.
Replaying the stored E003 / E007 extras through `_dedupe_key`: 43,221 → 645 and 885 → 410.
Trade-off: svcscan rows are held until the plugin ends (a few hundred rows), so a step killed on
timeout mid-svcscan loses that plugin's rows (other plugins still stream).

**Tests.** synthetic svcscan rows with repeats at the same and another offset plus a variant that
differs only in Start type → 3 rows, counts and offsets, note, plugin log and declared row count;
another plugin with identical rows is not deduplicated.

## B5 — PCAP: 0 detections on case001.pcap (50,764 rows)

**Conclusion: 0 is correct for the three rules we have; no detector bug.** Evidence (E006 rows,
read only, plus a byte scan of case001.pcap):

- Rows: 30,554 tls.client_hello, 17,349 flows, 1,398 dns.query, 1,236 dns.response, 227 http.
- **`pcap.dns_rare_tld`**: every queried TLD — com, net, local, org, io, arpa, us, it, gt, ms, goog,
  gg, am, tv. None is in `RARE_TLDS`; the TLD extraction is right (`rsplit('.')` after stripping
  the root dot).
- **`pcap.beacon`** (≥ 8 connections, mean gap ≥ 5 s, gap CV ≤ 0.1): recomputed for every
  (src, dst, dport, proto) with ≥ 8 flows; the lowest jitter of any pair with a ≥ 5 s mean is
  1.18 (NTP to the DC, excluded anyway) — far above 0.1. The C2 traffic to <external-ip>:443 is
  not repeated connections: it is 5 long-lived TCP flows (3 from the DC <internal-ip> totalling
  11,368 s, 2 from the desktop <internal-ip> totalling 16,071 s) — a persistent session cannot
  beacon by connection count. The RDP traffic <external-ip> → <internal-ip>:3389 is 14,117 connections in
  0.61 h: mean gap 0.16 s, median 0.002 s, CV 117 — a brute-force burst, not a beacon. The
  maths (`pstdev(gaps) / mean`, sorted start times, per-pair caps) is correct.
- **`pcap.cleartext_credentials`**: no flows to 21/23/25/110/143; port 80 carries only HTTP. No
  HTTP query has a secret parameter. A byte scan of the capture found no `Authorization: Basic`,
  no FTP `PASS`, no IMAP `LOGIN`, no SMTP `AUTH`; the single `pwd=`-like byte match is inside
  binary (encrypted) payload.

**What the rules miss (new rules, not bugs — recommended for a later milestone):**

1. Connection burst / brute force: 14,117 RDP connections from one external IP in 37 minutes.
2. Executable over plain HTTP from a bare IP: `GET http://<external-ip>/coreupdater.exe` (from
   both hosts).
3. Long-lived external session: hours-long TLS-port sessions to one external IP (the C2), which
   connection-count beaconing cannot see.

## B6 — doctor prints optional tools as [FAIL]

**Finding.** `run_doctor` printed `[FAIL]` for every check that was not ok; the exit code already
ignored `required=False` dependencies.

**Fix** (`doctor.py`, one loop, local to printing): a missing optional dependency prints `[WARN]`
(its detail already says `not found (optional: …)`); required ones still print `[FAIL]` and set
exit 1. `volatility_symbols` is also optional, so it now warns too.

**Tests.** optional tshark/zeek missing → `[WARN]`, no `[FAIL]`, exit 0; a missing required tool
next to a missing optional one → `[FAIL]` + `[WARN]`, exit 1.

## Notes

- The B6 test lines were first appended with a shell heredoc (before I re-read the "Edit/Write
  tools only" rule); every later edit used Edit/Write.
- Merge with `claude/ez-tools-75894f`: the doctor change is the 4-line print loop in `run_doctor`
  only; `deps.py` is untouched.
