"""Timestamp parsing to UTC ISO-8601.  Never raises: unparseable -> iso_utc None."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from zoneinfo import ZoneInfo

_MONTHS = {m: i for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
_RFC3164_RE = re.compile(r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{2}):(\d{2})(?:\.\d+)?$")
_W3C_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?$")
_OFFSET_RE = re.compile(r"^([+-])(\d{1,2}):?(\d{2})$")


@dataclass(frozen=True)
class TsResult:
    iso_utc: str | None
    naive: bool = False
    year_inferred: bool = False
    src_tz: str | None = None  # the value's own explicit offset (``UTC`` / ``+02:00``), if it had one


_NONE = TsResult(None)


def _resolve_tz(tz: str | None):
    """Return a tzinfo, or None for no tz; raises ValueError for an invalid one."""
    if tz is None or tz == "":
        return None
    t = tz.strip()
    if t.upper() in ("UTC", "Z", "GMT"):
        return timezone.utc
    m = _OFFSET_RE.match(t)
    if m:
        delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
        return timezone(delta if m.group(1) == "+" else -delta)
    try:
        return ZoneInfo(t)
    except Exception as e:  # ZoneInfoNotFoundError, ValueError (bad key)
        raise ValueError(f"bad timezone {tz!r}") from e


def _offset_label(dt: datetime) -> str | None:
    off = dt.utcoffset()
    if off is None:
        return None
    mins = int(off.total_seconds() // 60)
    if mins == 0:
        return "UTC"
    sign = "+" if mins > 0 else "-"
    return f"{sign}{abs(mins) // 60:02d}:{abs(mins) % 60:02d}"


def _finish(dt: datetime, tz, year_inferred: bool = False) -> TsResult:
    naive = dt.tzinfo is None
    own = None if naive else _offset_label(dt)
    if naive and tz is not None:
        dt = dt.replace(tzinfo=tz)
        naive = False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        return TsResult(dt.astimezone(timezone.utc).isoformat(), naive, year_inferred, own)
    except (OverflowError, ValueError):
        return _NONE


def _epoch(value: str) -> TsResult:
    try:
        d = Decimal(value.strip())
    except InvalidOperation:
        return _NONE
    if not d.is_finite() or d <= 0:
        return _NONE
    mag = d
    if mag < Decimal(10) ** 11:
        div = Decimal(1)
    elif mag < Decimal(10) ** 14:
        div = Decimal(10) ** 3
    elif mag < Decimal(10) ** 17:
        div = Decimal(10) ** 6
    else:
        div = Decimal(10) ** 9
    secs = d / div
    whole = int(secs)
    micro = int((secs - whole) * 1_000_000)
    try:
        dt = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=whole, microseconds=micro)
    except OverflowError:
        return _NONE
    return TsResult(dt.isoformat(), False, False, "UTC")


def _rfc3164(value: str, tz, year, year_hint) -> TsResult:
    m = _RFC3164_RE.match(value.strip())
    if not m:
        return _NONE
    mon = _MONTHS.get(m.group(1).lower())
    if not mon:
        return _NONE
    day, hh, mm, ss = int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))
    inferred = year is None
    ref = None
    if year is not None:
        y = year
    elif isinstance(year_hint, datetime):
        ref = year_hint if year_hint.tzinfo else year_hint.replace(tzinfo=timezone.utc)
        y = ref.year
    elif isinstance(year_hint, int):
        y = year_hint
    else:
        return _NONE
    try:
        dt = datetime(y, mon, day, hh, mm, ss)
        if ref is not None and dt.replace(tzinfo=tz or timezone.utc) > ref + timedelta(days=1):
            dt = dt.replace(year=y - 1)
    except ValueError:  # e.g. Feb 29 in a non-leap year
        return _NONE
    return _finish(dt, tz, inferred)


def _strptime(value: str, fmts: str, tz) -> TsResult:
    v = value.strip()
    for fmt in fmts.split("|"):
        if not fmt:
            continue
        try:
            return _finish(datetime.strptime(v, fmt), tz)
        except ValueError:
            continue
    return _NONE


def parse_ts(value, spec: str, *, tz: str | None = None, year: int | None = None,
             year_hint=None) -> TsResult:
    """Parse ``value`` per ``spec`` to UTC ISO-8601.

    ``tz`` applies to naive values only (UTC, +-HH:MM or an IANA name).
    ``year_hint`` is a datetime (file mtime; future dates roll back a year) or an int year.
    """
    try:
        if value is None:
            return _NONE
        value = str(value)
        if not value.strip():
            return _NONE
        zone = _resolve_tz(tz)
        if spec == "epoch_auto":
            return _epoch(value)
        if spec == "iso8601":
            v = value.strip()
            if v.endswith(("z", "Z")):
                v = v[:-1] + "+00:00"
            return _finish(datetime.fromisoformat(v), zone)
        if spec == "rfc3164":
            return _rfc3164(value, zone, year, year_hint)
        if spec == "w3c":
            m = _W3C_RE.match(value.strip())
            if not m:
                return _NONE
            y, mo, d, h, mi, s = (int(g) for g in m.groups()[:6])
            frac = m.group(7)
            micro = int((frac + "000000")[:6]) if frac else 0
            return _finish(datetime(y, mo, d, h, mi, s, micro), zone)
        if spec.startswith("strptime:"):
            return _strptime(value, spec[len("strptime:"):], zone)
    except Exception:
        return _NONE
    return _NONE
