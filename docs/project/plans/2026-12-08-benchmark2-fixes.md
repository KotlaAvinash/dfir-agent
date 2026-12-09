# Benchmark 2 fixes (public benchmark case full run on main 55da7d3)

The case is <cases-root>\bench2. The run log is <user-home>\AppData\Local\Temp\claude\a08134168bafeb23\8d58cb7e-c540-4020-a5e7-966ed76741fc\scratchpad\bench2.log. The case DB is <cases-root>\bench2\_system\case.duckdb; open it read_only.

B1 Antivirus quarantine shows up as a read error.
- E001 hayabusa failed with "could not read hayabusa CSV: [Errno 22] Invalid argument". Defender quarantined hayabusa.csv at 10:06 (Get-MpThreatDetection: ThreatID 2147962162 / 2147822433, resource = that file).
- On Windows a file blocked by AV raises OSError with winerror 225 (ERROR_VIRUS_INFECTED) or 226 (ERROR_VIRUS_DELETED). Python may surface it as errno 22.
- Fix: any read/open of a step output that fails with winerror 225/226 is classified as the antivirus limitation (the same text H2 Task 6 uses: "<file> was removed or blocked after it was written — antivirus quarantine likely; add Defender exclusions …"). The step becomes partial or failed with that note. It must also be marked for re-run on the next run, as removed outputs already are. Put the check in one shared helper, used by the parsers that read their tool's output (hayabusa CSV, log_parse, and generic CSV readers) and by `_is_removed`.
- Test: monkeypatch open to raise OSError with winerror=225.

B2 Unsupported plugins are reported as partial.
- Example: "plugin prefetch skipped: Unsupported function `prefetch` for target with OS plugin WindowsPlugin". The artifact isn't on that image (prefetch is off by default on Windows Server; BAM and RecentFileCache exist only on some Windows versions).
- Rule: inside a group, a plugin that raised only UnsupportedPluginError is a NOTE ("<plugin>: not present on this image"). It does not make the step partial.
- The step stays `done` when its other plugins ran fine. The existing rule stays: 0 rows and all unsupported → done with "no data: … not present on this image".
- Real errors still give partial or failed.
- Test both cases.

B3 dissect_defender on E008 (the DC image) failed with "no details".
- Root-cause it: run the defender plugins against the real image read-only, or reproduce from its work folder <cases-root>\bench2\_system\work\E008\dissect_defender\ (its log and rows).
- Fix the cause. Separately, make it impossible for any step to end `failed` without at least one note: the runner adds "step failed without a reason (bug): <exception or exit code>". Test that generic guard.

B4 volatility_services returned 43,221 rows on E003 (WORKSTATION-01.mem), against 885 on E007.
- Find out whether svcscan genuinely returns that many records (scanning hits on stale or duplicate _SERVICE_RECORD structures) or whether our mapping duplicates rows.
- If they are duplicates of the same service (same name, pid, binary path, state), deduplicate them deterministically in the parser and keep a count in extra. Note it in the step notes.
- Inspect the DB read-only: `SELECT message, count(*) FROM events WHERE evidence_id='E003' AND parser='volatility_services' GROUP BY 1 ORDER BY 2 DESC LIMIT 20`.

B5 PCAP gave 0 detections on case001.pcap (50,764 rows).
- Check against the real data whether that is correct. Look at DNS TLDs, regular flows and plaintext protocols in the rows, read-only. public benchmark case has RDP and C2-like traffic.
- If a detector misses an obvious case because of a bug (e.g. beacon interval maths, the TLD list), fix it with a synthetic test.
- If 0 is correct, write that conclusion into the report file below with evidence.

B6 `dfir doctor` prints optional tools (tshark, zeek) as [FAIL].
- Optional tools that are missing should print [WARN] (or [OK] … optional, not installed) and must not count as failures for the exit code.
- Test.

Rules:
- TDD.
- Never write real evidence values into tests. Use synthetic data and build fake credentials at runtime (no credential-shaped literals).
- Edit/Write tools only.
- Run the full suite once at the end: .\.venv\Scripts\python.exe -m pytest -q from <repo>.
- Commits end with Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>.
- Do not push. Do not dispatch subagents.
- Never modify <cases-root>\bench2 except by reading it. If you re-run anything, use a new scratch case folder under <cases-root>\.
- Write findings and fixes per item to <repo>\docs\plans\2026-12-08-benchmark2-fixes-report.md (local only).
