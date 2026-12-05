---
name: qa-analysis
description: Quality gate for the analysis phase - untested hypotheses, data families without specialist work, unanswered brief questions, timeline gaps.
roles: [quality_auditor]
---
# Quality gate: analysis

## Goal
Decide whether analysis covered the data and the brief well enough to start reporting.
You judge and propose rework; you do not create findings.

## Checklist
1. Hypotheses never tested: stated hypotheses with no supporting or refuting query or finding.
2. Families with data but no specialist work: families present in `events` that no specialist covered.
3. Brief questions without an answer: each question needs a finding, an explicit "no evidence", or a limit.
4. Large gaps in the timeline: long silent periods inside otherwise busy ranges.

## Steps
1. Call `gate_checklist`, then `task_board` to see which tasks exist per family and their status.
2. Families with data:
   `SELECT family, COUNT(*) AS n FROM events GROUP BY 1 ORDER BY n DESC;`
   Compare with the specialists that actually ran.
3. Call `findings` and map each brief question to a finding id or to a recorded negative result.
4. Timeline gaps (hourly buckets with no events inside the active range):
   `SELECT date_trunc('hour', ts_utc) AS h, COUNT(*) FROM events GROUP BY 1 ORDER BY 1;`
   Look at runs of missing hours; ask whether logging was off, the artifact rotated, or analysis missed it.
5. Check `detections` for high severity hits that no finding references:
   `SELECT id, rule_name, severity FROM detections WHERE severity IN ('high','critical');`

## Weak versus acceptable
- Acceptable: every hypothesis has a recorded outcome, every populated family was examined or deliberately
  deprioritised with a reason, every question is answered or marked unanswerable, gaps are explained.
- Weak: a populated family untouched, an unanswered question, an unreferenced high severity detection.

## Rework to propose
Use `propose_task`: to the relevant specialist ("Analyse family <family>: focus on <question>"), to the Lead
("Record the outcome of hypothesis <h>"), to the Correlation Analyst ("Explain the gap between <t1> and <t2>").

## Common mistakes
- Counting findings instead of checking coverage.
- Demanding a finding for every detection; a reasoned dismissal is enough.
- Treating a quiet period as a gap without checking the artifact's retention.

## Final JSON
Return the verdict, gaps, and `lessons` (reusable, no case values).
