"""Timestamps that mean "not set": the Windows FILETIME zero (1601-01-01T00:00:00Z, which Dissect
gives as ``datetime(1601, 1, 1)``) or anything before it, and the Unix epoch zero
(1970-01-01T00:00:00Z). Such a value is no timestamp: ``ts_utc`` is NULL and the original is kept as
``extra.ts_raw``. The rule is applied by the parsers' row mapping and, for every parser, by the
store loader (``unset_ts_sql``, the SQL mirror of ``is_unset_timestamp``)."""
from __future__ import annotations

from datetime import datetime, timezone

FILETIME_ZERO = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_ZERO = datetime(1970, 1, 1, tzinfo=timezone.utc)


def is_unset_timestamp(dt: datetime) -> bool:
    """True for FILETIME 0 (or earlier) and Unix epoch 0; a naive datetime is UTC."""
    try:
        u = dt if dt.tzinfo is not None and dt.utcoffset() is not None else dt.replace(tzinfo=timezone.utc)
        u = u.astimezone(timezone.utc)
    except (OverflowError, ValueError):  # around year 1 / 9999: no real event time
        return dt.year <= FILETIME_ZERO.year
    return u <= FILETIME_ZERO or u == UNIX_ZERO


def unset_ts_sql(ts: str) -> str:
    """SQL condition: the TIMESTAMPTZ expression ``ts`` is an unset timestamp (NULL stays false)."""
    return (f"({ts} <= TIMESTAMPTZ '1601-01-01 00:00:00+00' "
            f"OR {ts} = TIMESTAMPTZ '1970-01-01 00:00:00+00')")
