---
name: writing-findings
description: How to write a finding that survives verification - precise claim, cited events, calibrated severity and confidence.
roles: [specialist, malware_analyst, correlation_analyst]
---
# Writing findings

## Goal
Produce a finding that the claim verifier and three independent reviewers can check line by line.

## Steps
1. Collect the events first. Pull the exact rows you will cite:
   `SELECT id, ts_utc, host, user, process, action, object_path, message FROM events WHERE id IN (<ids>) ORDER BY ts_utc;`
2. Title: one specific sentence (what happened, on which host), not a topic label.
3. Narrative: short sentences in time order. Every sentence of fact ends with its event ids.
   Separate observed facts from interpretation, and mark interpretation as such.
4. Time: use UTC, state when the source clock zone was assumed or converted.
5. Severity: low, medium, high or critical by impact if the claim is true.
6. Confidence: by strength of evidence, not by impact. One source and no corroboration is low or medium.
   Independent corroboration with no contradiction is high.
7. MITRE: add technique ids only when the events show the behaviour, not when merely consistent with it.
8. Check for existing findings first to avoid duplicates:
   `SELECT id, title, status FROM findings WHERE title ILIKE '%<keyword>%';`
9. Submit with `propose_finding`.

## What makes a claim verifiable
- Names, paths and addresses in the text appear in the cited rows.
- Counts and times in the text match a query result.
- Hedged language where only one source exists.

## Common mistakes
- Citing an event that is near the claim but does not state it.
- Writing intent ("attacker wanted") from a single action.
- Merging several unrelated activities into one finding.
- Raising confidence because the story is neat.
- Omitting a contradicting event you saw; mention it and explain.

## When to record a finding
Record when you can cite events for every material claim. If something is only suspicious, say so in a
task (`propose_task`) for more checking instead of a finding.
