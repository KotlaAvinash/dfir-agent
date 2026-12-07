---
name: qa-identification
description: Quality gate for the identification phase - are all evidence items identified, with host, timezone and open questions covered?
roles: [quality_auditor]
---
# Quality gate: identification

## Goal
Decide whether the identification phase is good enough to move to preservation.
You only judge and propose rework; you do not analyse the evidence yourself.

## Checklist
1. Unidentified items: evidence items with no type, or type "unknown".
2. Missing hostnames: items whose host is empty or still a placeholder.
3. Unknown-timezone sources: items whose time zone is not known, so timestamps cannot be normalised.
4. Unanswered questions: brief questions that nobody has acknowledged or mapped to evidence.

## Steps
1. Call `gate_checklist` for the phase and read the automatic results first.
2. Call `evidence_register` to list every item with type, host, timezone and status.
3. Cross-check the register against the brief with `task_board` (is every question owned by a task?).
4. Spot check with `sql`:
   `SELECT evidence_id, COUNT(*) AS n, MIN(ts_utc) AS first_ts FROM events GROUP BY evidence_id;`
   An item present in the register but absent here may simply not be parsed yet; note it, do not fail on it alone.

## Weak versus acceptable
- Acceptable: every item has a type, a host (or an explicit "host not applicable" note), a timezone
  or a recorded decision to assume UTC, and every brief question has an owner.
- Weak: any item unidentified, any host missing on a host-bound artifact (event logs, registry, browser),
  any source of local-time timestamps with unknown zone, any question without an owner.
- One minor gap on a low-value item is acceptable if you name it in the verdict.

## Rework to propose
Use `propose_task` once per gap, addressed to the Evidence Officer (items, hosts, timezones) or the Lead (questions):
- "Identify item <evidence_id>: determine type and host."
- "Determine the timezone of <evidence_id> or record the assumption."
- "Assign an owner for question <n>."
Keep each task small and checkable; state in the task what "done" looks like.

## Common mistakes
- Failing the gate for something that belongs to a later phase (hashes belong to preservation).
- Accepting "unknown" because the tool did not complain.
- Proposing vague tasks such as "improve identification".

## Final JSON
Return the verdict (pass or rework), the list of gaps with evidence ids, and a `lessons` list: short,
reusable notes (for example "zip archives need unpacking before type detection"). Lessons never contain
case-specific evidence values.
