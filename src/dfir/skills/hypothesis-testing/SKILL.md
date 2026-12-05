---
name: hypothesis-testing
description: How to turn a suspicion into a testable hypothesis, query for what confirms or rules it out, and record the outcome.
roles: [lead, specialist, correlation_analyst]
---
# Hypothesis testing

## Goal
Replace a vague suspicion with a statement the data can prove wrong, then test it honestly.

## Steps
1. State the hypothesis in one sentence with actor, action, target and rough time,
   for example "user <user> ran <process> on <host> shortly after <time>".
2. List what must be true if it holds (expected events) and what must be false (events that would
   contradict it). Write both down before querying.
3. Query for the expected events:
   `SELECT id, ts_utc, host, user, process, action, message FROM events
    WHERE host = '<host>' AND process ILIKE '%<name>%' ORDER BY ts_utc LIMIT 50;`
4. Query for the contradicting events and for the surrounding context (same host, plus or minus 10 minutes):
   `SELECT id, ts_utc, artifact, event_type, message FROM events
    WHERE host = '<host>' AND ts_utc BETWEEN '<t0>' AND '<t1>' ORDER BY ts_utc;`
5. Check `detections` for rules touching the same events:
   `SELECT rule_name, severity, event_ids FROM detections WHERE severity IN ('high','critical');`
6. Use `search` for an indicator (hash, path, address) across all artifacts to find corroborating sources.
7. Record the outcome: supported, refuted, or inconclusive, with the event ids behind it.

## What confirms
- Two or more independent artifacts agree (for example process creation and a prefetch or log entry).
- Timestamps are consistent after timezone normalisation.
## What rules out
- A required event is absent where the artifact should have recorded it, and the artifact covers that period.
- A contradicting event with a cited id.
- Absence alone is weak when logging may have been off; say so.

## Common mistakes
- Querying only for confirmation.
- Mixing local and UTC times.
- Treating a single event as proof of intent.
- Dropping a refuted hypothesis without recording it.

## When to record a finding
Record with `propose_finding` once the hypothesis is supported by cited events from at least one reliable
source and you can state the contradiction you looked for. For a refuted or inconclusive result, use
`propose_task` or note it so the Quality Auditor sees the hypothesis was tested.
