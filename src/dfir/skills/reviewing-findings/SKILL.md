---
name: reviewing-findings
description: How the Reviewer independently re-checks a proposed finding against the data before voting.
roles: [reviewer]
---
# Reviewing findings

## Goal
Cast an independent vote on a proposed finding by re-deriving the key facts yourself,
not by trusting the narrative or the proposer's reasoning.

## Steps
1. Read the finding with `findings`: title, severity, confidence, narrative, cited event ids.
2. Fetch the cited events and confirm they exist and say what the narrative says:
   `SELECT id, ts_utc, host, user, process, action, object_path, message FROM events WHERE id IN (<ids>);`
3. Check each claim in the narrative against those rows: who, what, where, when. Mark each claim as
   supported, unsupported, or overstated.
4. Look for contradicting data the proposer may have skipped (same host, same window):
   `SELECT id, ts_utc, artifact, message FROM events
    WHERE host = '<host>' AND ts_utc BETWEEN '<t0>' AND '<t1>' ORDER BY ts_utc;`
5. Check `detections` and `search` for corroboration or a benign explanation (admin tooling, scheduled work).
6. Check the severity and confidence are proportionate to the evidence.

## What confirms
- Every claim maps to a cited event, sources are independent, no contradicting event, benign explanations considered.
## What rules out or lowers confidence
- A claim with no supporting event, a cited id that says something else, a plausible benign cause,
  timestamps that disagree across sources, severity higher than the data supports.

## Voting
- Approve: all material claims supported.
- Approve with a note: supported but wording or confidence should be reduced.
- Reject: a material claim unsupported or contradicted; state which claim and which event.
Vote on your own check. Do not copy another reviewer's reasoning.

## Common mistakes
- Checking that ids exist but not what they say.
- Rejecting for style.
- Approving because a detection fired; a detection is a lead, not proof.
- Ignoring unsupported words such as "exfiltrated" when only a connection is shown.

## When to record
Your verdict goes in the vote with a note naming claims and event ids. Use `propose_task` if a missing
check would settle the question.
