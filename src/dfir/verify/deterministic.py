"""Deterministic verifier: a draft finding stands only if every cited event exists."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class VerifySummary:
    verified: int
    rejected: int


def verify_findings(con) -> VerifySummary:
    """Mark each ``draft`` finding verified/rejected; already-decided findings are untouched."""
    drafts = con.execute("SELECT id, event_ids FROM findings WHERE status = 'draft' ORDER BY id").fetchall()
    wanted = sorted({i for _, ids in drafts for i in (ids or []) if i is not None})
    existing: set[int] = set()
    if wanted:  # one bulk query for every cited id
        existing = {r[0] for r in con.execute(
            "SELECT id FROM events WHERE id IN (SELECT unnest(?::BIGINT[]))", [wanted]).fetchall()}
    verified = rejected = 0
    for fid, ids in drafts:
        ids = [i for i in (ids or []) if i is not None]
        if not ids:
            status, note = "rejected", "rejected: no event ids"
        else:
            missing = sorted({i for i in ids if i not in existing})
            if missing:
                status, note = "rejected", f"rejected: missing event ids {missing}"
            else:
                status, note = "verified", f"ok: {len(set(ids))} events"
        con.execute("UPDATE findings SET status = ?, verify_note = ? WHERE id = ?", [status, note, fid])
        if status == "verified":
            verified += 1
        else:
            rejected += 1
    return VerifySummary(verified, rejected)
