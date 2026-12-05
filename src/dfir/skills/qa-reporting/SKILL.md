---
name: qa-reporting
description: Quality gate for the reporting phase - uncited claims, confidence wording versus vote basis, contested items missing from the report.
roles: [quality_auditor]
---
# Quality gate: reporting

## Goal
Decide whether the draft report is faithful to the confirmed findings, cited, and honest about doubt.
You judge and propose rework; you do not rewrite the report.

## Checklist
1. Claims without citations: statements in the text that name no event ids or finding ids.
2. Confidence wording versus vote basis: wording such as "confirmed" or "certainly" must match
   the votes recorded for the finding; split votes require hedged language.
3. Contested items missing from the report: findings with dissent, rejected-after-debate items,
   and open questions must be reported, not silently dropped.

## Steps
1. Call `gate_checklist`, then `findings` to list every finding with status, confidence and vote notes.
2. For each finding, find its paragraph in the draft and compare: the id or event ids cited,
   the severity, the confidence wording.
3. Confirm every cited id exists:
   `SELECT id FROM events WHERE id IN (<cited ids>);`
   `SELECT id, status, confidence, verify_note FROM findings ORDER BY id;`
4. List contested items (status contested or verify_note present) and confirm each appears with its dissent.
5. Check that numbers in the text (counts, first and last timestamps) match a query result.

## Weak versus acceptable
- Acceptable: every claim carries a citation, wording matches the vote basis, all contested items present.
- Weak: any uncited claim of fact, "confirmed" over a split vote, a contested finding absent.
- Style issues are not gate failures.

## Rework to propose
Use `propose_task` addressed to the Report Writer:
- "Add citations for the claim about <topic> in section <s>."
- "Soften the wording for finding <id>: votes were split."
- "Include contested finding <id> with the dissenting view."

## Common mistakes
- Checking only that citations exist, not that they support the claim.
- Letting the executive summary overstate a finding the body hedges.

## Final JSON
Return the verdict, issues with finding ids, and `lessons` (reusable, no case values).
