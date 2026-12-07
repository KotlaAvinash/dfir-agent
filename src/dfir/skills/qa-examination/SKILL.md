---
name: qa-examination
description: Quality gate for the examination phase - failed or partial steps, suspiciously empty outputs, skipped extractions, unexamined evidence.
roles: [quality_auditor]
---
# Quality gate: examination

## Goal
Decide whether extraction and parsing produced trustworthy data, so analysis does not build on gaps.
You judge and propose rework; you do not run parsers.

## Checklist
1. Failed or partial steps: any step with status failed, partial, or timed out.
2. Suspiciously empty outputs: zero rows where data is expected (for example no Security.evtx events
   from a Windows host, no history from a browser profile that exists).
3. Skipped extractions: archives, containers, or artifacts that were listed but not extracted.
4. Unexamined evidence: registered items with no events at all.

## Steps
1. Call `gate_checklist` for the phase, then `step_results` to list every step and its status.
2. Row counts per item and artifact:
   `SELECT evidence_id, artifact, COUNT(*) AS n FROM events GROUP BY 1, 2 ORDER BY 1, 2;`
3. Compare with `evidence_register`: an item type that normally yields an artifact (event logs, registry
   hives, browser profiles) but has no matching row is suspicious.
4. Check coverage of time: `SELECT evidence_id, MIN(ts_utc), MAX(ts_utc) FROM events GROUP BY 1;`
   A range far shorter than the artifact suggests truncation.
5. Use `search` for a known string from the brief to confirm the relevant data actually landed.

## Weak versus acceptable
- Acceptable: each failure is explained and either retried or recorded as a known limit, zero-row
  results are justified (artifact genuinely absent), every item has events or a stated reason.
- Weak: unexplained failures, empty outputs nobody questioned, skipped extractions, unexamined items.

## Rework to propose
Use `propose_task` addressed to the Examiner:
- "Re-run <step> for <evidence_id> and report the error."
- "Explain why <artifact> has 0 rows for <host>, or extract it."
- "Extract <container> that was skipped and parse its contents."
One task per gap, with the expected result stated.

## Common mistakes
- Reading "step completed" as "data present".
- Failing a gate on empty output that is legitimately empty (service never ran).
- Forgetting that partial parsing hides missing time ranges.

## Final JSON
Return the verdict, gaps with evidence ids and artifacts, and `lessons` (reusable, no case values),
for example "always compare row counts against the evidence register before leaving examination".
