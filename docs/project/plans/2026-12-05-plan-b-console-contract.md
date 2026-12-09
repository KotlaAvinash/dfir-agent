# Plan B — console server contract (from Plan C final review, 2026-12-05)

The console UI (Plan C, branch plan-c-console) relies on these. Plan B (Python console server + case data service) must honour them.

1. **Activity** `GET /api/cases/{id}/activity?after_seq&phase&actor&evidence_id&kind&status&run_id&limit` (default 200, max 1000) → `{records (ascending seq), next_after_seq|null, total}` (total = all matches).
2. **Stream** SSE `id: <seq>` + `data: <record JSON>`; resume from max(Last-Event-ID header, after_seq query); send `retry:` and keep-alives; cookie auth works for EventSource.
3. **CaseDetail**: id, status (running|done|failed|stopped|idle), phase, started, counts, run_id, has_activity_log, elapsed_s, brief, last_seq, open_questions, **runs** (all run ids newest first), **phases** (all five in order), agents_active, tools_running (latest run), **case_dir** (absolute, same Path.resolve() as activity output paths).
4. **Files** `GET /api/cases/{id}/files?path=` — CASE-RELATIVE only; reject absolute, `..`, NUL; Content-Disposition attachment; must be fetch()-readable with the cookie (report preview reads report.md).
5. **Findings**: ids are strings normalising to the int DB id by stripping one leading `F` ("F7"); `/findings/{fid}` accepts the same; timeline `cited_by` uses it; `summary` = narrative; `reason` = verify_note (only when rejected); `recorded_ts` from the finding_recorded record; `cited_events[].exists` false for missing ids.
6. **Steps**: action_id = seq of latest run's step_started; tool/tool_version/command from the finish record; rows = details.rows_loaded; timeout_s = details.timeout_s; plus log_tail, log_path, error, worker_slot (record details.worker_slot on start records).
7. **Agents**: step_budget = details.max_steps; run_id; current_action; log_path. Trail `?after=` → `{entries, next_after}`.
8. **Custody**: ts_utc→ts, action→event, a detail string, pass sha256/md5/evidence_id/activity_seq, add run_id via activity_seq.
9. **Questions** `GET /api/cases/{id}/questions` → Plan E state shape; `dfir answer --case-dir <dir> <QID> <value>` syntax must match the real CLI.
10. **Timeline**: page_size clamped to 500 and echoed; bad from/to → 400.
11. **Records** served as written (console now tolerates "" for message/tool), md5 on outputs once Plan E Task 10 lands.
12. **Errors** `{detail: string}`; create case 201 `{id, run_id}`; stop `{ok}` or 409.
13. **Static**: bundle uses relative asset URLs (base "./"); serve index.html at `/`, `assets/` beside it; CSP default-src 'self' works (no inline scripts, no external URLs).
14. Open from design §5.1a: phase-log panels and links from tool rows / agent cards to their logs — add to Plan B (UI + endpoint).
15. **Evidence status values** (Plan E fix wave): `EvidenceItem.status` ∈ pending | unsupported | encrypted | attached | merged | **listed** (text documents and unparsed archive children; not a limitation) | **unpacked** (archive unpacked fine; not a limitation) | **missing** (Plan H2). The console's evidence table/badges must render listed/unpacked as neutral states and only unsupported/encrypted/missing as warnings.
