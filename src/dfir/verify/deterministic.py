"""Deterministic verifier: a finding stands only if every cited event exists.

Every non-rejected finding is (re-)checked on each run: reprocessing a changed or
re-run step reloads its events under new ids, so a finding verified earlier can
lose its citations and is then rejected with a note.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class VerifySummary:
    verified: int
    rejected: int


def verify_findings(con, activity=None) -> VerifySummary:
    """Mark each draft/verified finding verified or rejected; rejected findings are untouched."""
    rows = con.execute("SELECT id, event_ids, status FROM findings "
                       "WHERE status IN ('draft', 'verified') ORDER BY id").fetchall()
    wanted = sorted({i for _, ids, _ in rows for i in (ids or []) if i is not None})
    existing: set[int] = set()
    if wanted:  # one bulk query for every cited id
        existing = {r[0] for r in con.execute(
            "SELECT id FROM events WHERE id IN (SELECT unnest(?::BIGINT[]))", [wanted]).fetchall()}
    verified = rejected = 0
    missing: list[int] = []
    for fid, ids, prev in rows:
        ids = [i for i in (ids or []) if i is not None]
        missing = []
        if not ids:
            status, note = "rejected", "rejected: no event ids"
        else:
            missing = sorted({i for i in ids if i not in existing})
            if missing:
                status, note = "rejected", f"rejected: missing event ids {missing}"
                if prev == "verified":
                    note += " (previously verified; cited events no longer present after reprocessing)"
            else:
                status, note = "verified", f"ok: {len(set(ids))} events"
        con.execute("UPDATE findings SET status = ?, verify_note = ? WHERE id = ?", [status, note, fid])
        if activity is not None:
            activity.event("reporting", "finding_verified", "system:verifier", "verify",
                           status="done" if status == "verified" else "failed",
                           details={"finding_id": fid, "decision": status, "verify_note": note,
                                    "missing_ids": missing})
        if status == "verified":
            verified += 1
        else:
            rejected += 1
    return VerifySummary(verified, rejected)
