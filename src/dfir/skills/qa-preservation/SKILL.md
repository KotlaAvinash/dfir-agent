---
name: qa-preservation
description: Quality gate for the preservation phase - hashes recorded, acquisition hashes matching, chain of custody unbroken.
roles: [quality_auditor]
---
# Quality gate: preservation

## Goal
Decide whether evidence integrity is established well enough to start examination.
You only judge and propose rework; you never modify evidence or custody records.

## Checklist
1. Items without hashes: any registered item lacking MD5 or SHA-256.
2. Acquisition-hash mismatches: a supplied acquisition hash that differs from the computed one.
3. Custody gaps: missing custody entries, unexplained time gaps, or items touched without an entry.

## Steps
1. Call `gate_checklist` for the phase and read the automatic results.
2. Call `evidence_register`; for each item confirm MD5, SHA-256, size and acquisition-hash status.
3. For a mismatch, read both values and the recorded verification result; do not recompute yourself.
4. Check custody continuity: entries must run from intake to the present with no unexplained jump.
5. Cross-check with `step_results` that hashing steps ran for every item and did not end partial or failed.

## Weak versus acceptable
- Acceptable: every item has both hashes, every supplied acquisition hash matches, custody is continuous.
- Weak: any missing hash, any mismatch without an explanation, any custody gap.
- A mismatch is never "minor": it must be explained, or the item is flagged as unreliable in the report.

## Rework to propose
Use `propose_task` addressed to the Evidence Officer:
- "Compute and record MD5 and SHA-256 for <evidence_id>."
- "Re-verify <evidence_id> against the acquisition hash and record the outcome."
- "Record the missing custody entry for <evidence_id> (what happened and when), or flag the gap."
Do not propose re-acquiring evidence; that is a human decision. Ask the Lead to raise it.

## Common mistakes
- Treating a matching hash for one copy as proof for another copy.
- Passing the gate because hashes exist but were never compared with the acquisition value.
- Ignoring files the pipeline created (extractions) when listing what needs hashes.

## Final JSON
Return the verdict, the gaps with evidence ids, and `lessons` (short, reusable, no case-specific values),
for example "record the acquisition hash source at intake".
