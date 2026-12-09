# Audit 1 (main 38f18db) — triage and where each fix goes

Source: read-only opus audit of merged code (M1 + Plan A + Plan D), 2026-12-04. Full audit text kept in the session record; this file is the action list. The final audit at the end of the project re-checks everything.

| ID | Finding (short) | Severity | Fix goes to |
|---|---|---|---|
| C1 | Verifier only checks cited IDs exist, not that they support the claim; executive summary is unverified LLM text | Critical | **Plan H (hardening)** — claim-level verifier (IPs, hashes, paths, users, times in title/narrative must appear in cited rows); summary labelled unverified + lists verified IDs only |
| C2 | Parse steps record empty `input_sha256` on first run; no end-of-run re-hash; register acquisition columns empty | Critical | **Plan H** — final `verify_hash` step + custody link; acquisition columns filled by Plan E Task 8 (EWF/FTK) |
| I1 | Linux/non-Windows disks routed to windows_disk and fail | Important | **Plan H** now (route by probed OS → `unsupported`), Linux playbook in quick wins |
| I2 | One Dissect step for all plugins; timeout discards completed rows | Important | **Plan H** — one step per plugin group + partial load on timeout |
| I3 | Evidence identity by path only (drive letter change duplicates everything) | Important | **Plan H** — content identity (name, size, sha256) + `missing` status |
| I4 | No case lock; manifest save not atomic | Important | **Plan H** (lock file + atomic save); Plan B reuses the lock |
| I5 | Loader triple-copies rows, blocks scheduler, unordered row_number → non-reproducible IDs | Important | **Plan H** |
| I6 | `dfir run` auto-installs deps; Hayabusa zip not hash-pinned; rules version not recorded | Important | **Plan H** (check-only in run; pin; record rules hash) — ties into Plan F requirements check |
| I7 | No prompt caching, unbounded history, no mid-run model fallback | Important | **Plan H** (lead today) and carried into agent team G1 |
| I8 | Tool results not marked untrusted; agent DB has no memory limit | Important | **Plan H** |
| I9 | Killing a step leaves hayabusa.exe running; Hayabusa timeout ignores playbook timeout | Important | **Plan H** (kill process tree via Job object/psutil) — needed by Plan F kill switch |
| I10 | README overclaims (iocs.csv, agents, tools) and "partial steps retried" | Important | **Plan H** docs pass |
| M1 | Host FQDN vs short name split timelines | Minor | Plan H (normalise host) |
| M2 | Dissect evtx + Hayabusa rows duplicate in super-timeline | Minor | Plan H (timeline excludes detection-backed rows, as 03_parsed already does) |
| M3 | `_csv_safe` alters data in 03_parsed exports | Minor | Plan H — keep raw values in 03_parsed (document), escape only in report CSVs |
| M4 | >259-char paths skipped instead of `\\?\` | Minor | quick wins |
| M5 | Custody log no fsync, no hash chain | Minor | Plan H (fsync + hash chain) |
| M6 | Exports fully rewritten every run | Minor | later (incremental export) |
| M7 | Truncated tool calls executed on max_tokens | Minor | Plan H |
| T | 13 Hayabusa tests depend on a real `tools/hayabusa.exe` | Important (CI) | **Plan H** — self-contained tests |

Remove/simplify (Plan H): unused tables `entities/entity_events/hypotheses/leads` stay but agent prompt must stop pointing at `entities` until the team plan fills them; drop `PlaybookStep.tier`; drop regex fallback in `_check_sql`; drop py<3.12 branch in `_rmtree_force`; cache `hayabusa._tool_version`; generate custody records from activity in one place (larger refactor — evaluate in Plan H).

Order: Plan E (in progress) → **Plan H hardening** → quick wins → public benchmark case benchmark → Plan F → Plan B (+ Plan C UI built in parallel now) → agent team → memory/PCAP → collection → final audit.

## Benchmark findings (public benchmark case full case, main 38f18db, 2026-12-04, 632 s total, no model)

| ID | Finding | Fix goes to |
|---|---|---|
| B1 | **Windows Defender quarantined tool outputs**: `_system/work/E001/hayabusa/hayabusa.csv` (attacker base64 PowerShell inside) and `03_parsed/E001_…/eventlogs/evtx_Microsoft-Windows-PowerShell_Operational.csv` were removed (ThreatIDs 2147962162, 2147822433). Hayabusa step failed with "Errno 22", desktop detections lost, an export silently missing. | User: add Defender exclusions for the case root and `tools\` (security setting — user does it). **Plan F** requirements check: detect missing AV exclusion and warn up front. **Plan H2**: detect a declared output that vanished/is unreadable after write → limitation "removed by antivirus?" instead of a generic error. |
| B2 | DC `runkeys` stopped after 2 records ("No closing quotation" from a malformed value) — one bad record ends the plugin | **Plan H2** (I2): per-record error handling inside each Dissect plugin, plus per-plugin steps |
| B3 | `dissect_windows` is the long pole: ~550 s per image (everything else < 40 s) | **Plan H2** (I2): split into plugin-group steps that run in parallel |
| B4 | PCAP identified as `unknown` | **Plan H2**: pcap/pcapng magic → kind `pcap`, label prefix `N` |
| B5 | Autoruns CSVs `unknown`, FTK `.E01.txt` `text_log` | already fixed by **Plan E** Tasks 1/3/8 |
| B6 | Prefetch unsupported on the DC (Windows Server) — expected, noted as partial | none (reported correctly) |

Numbers: 2 E01s (desktop + DC) + 2 memory dumps + PCAP + 2 Autoruns + 2 FTK logs; 207,668 events (prefetch 75k, evtx 127k); 1,274 detections on the DC (21 high, 31 medium, 198 low); 02_extracted 504 MB, 03_parsed 180 MB, 05_timeline 183 MB; hashing 16 GB took ~22 s per image in parallel.
