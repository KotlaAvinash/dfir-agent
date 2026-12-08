"""Generic CSV streaming and row helpers for external tool output (EZ tools, registry tools).

Tool CSVs are hostile input: a BOM, quoted fields with embedded newlines and quotes, fields of many
megabytes, invalid UTF-8 and formula-looking values. ``CsvReader`` streams records with the 1-based
physical line each starts on (header = line 1) so ``raw_ref`` points at the record; values are kept
as read (invalid UTF-8 becomes U+FFFD, nothing else changes). A record whose field count differs from
the header's (a truncated last record of a killed tool, a stray line) is counted in ``bad`` and
skipped, as is a record the csv module cannot parse."""
from __future__ import annotations

import csv
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

csv.field_size_limit(1 << 28)  # FilesLoaded / Details columns can be very large

_MAX_MSG_FIELDS = 8
_TS = re.compile(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?"
                 r"\s*(Z|[+-]\d{2}:?\d{2})?", re.IGNORECASE)


class CsvReader:
    """Iterable of ``(line, {column: value})``. ``rows``: records yielded; ``bad``: malformed records
    skipped. Duplicate header names get ``_2``, ``_3`` ...; an empty one becomes ``col<n>``.
    Raises OSError when the file cannot be opened."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.bad = 0
        self.rows = 0

    @staticmethod
    def _header(cells: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for i, c in enumerate(cells, 1):
            name = c or f"col{i}"
            cand, n = name, 1
            while cand in seen:
                n += 1
                cand = f"{name}_{n}"
            seen.add(cand)
            out.append(cand)
        return out

    def __iter__(self) -> Iterator[tuple[int, dict[str, str]]]:
        with open(self.path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            reader = csv.reader(fh)
            header: list[str] | None = None
            consumed = 0  # physical lines read so far
            while True:
                start = consumed + 1
                try:
                    cells = next(reader)
                except StopIteration:
                    return
                except csv.Error:
                    consumed = reader.line_num
                    if header is not None:
                        self.bad += 1
                    continue
                consumed = reader.line_num
                if header is None:
                    if cells:
                        header = self._header(cells)
                    continue
                if not cells or cells == [""] and len(header) > 1:
                    continue  # a blank line
                if len(cells) != len(header):
                    self.bad += 1
                    continue
                self.rows += 1
                yield start, dict(zip(header, cells))


def parse_ts(value: str | None) -> str | None:
    """A tool timestamp (UTC unless it carries an offset) as UTC ISO-8601; None when empty or not a
    timestamp. Fractions beyond microseconds (EZ's 7 digits) are truncated."""
    if not value or not isinstance(value, str):
        return None
    m = _TS.fullmatch(value.strip())
    if m is None:
        return None
    y, mo, d, h, mi, s, frac, tz = m.groups()
    try:
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s),
                      int((frac or "0")[:6].ljust(6, "0")), tzinfo=timezone.utc)
    except ValueError:
        return None
    if tz and tz.upper() != "Z":
        sign = -1 if tz[0] == "-" else 1
        digits = tz[1:].replace(":", "")
        offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        try:
            dt = (dt - sign * offset).astimezone(timezone.utc)
        except OverflowError:
            return None
    return dt.isoformat()


def first_ts(rec: dict, *cols: str) -> tuple[str | None, str | None]:
    """(UTC timestamp, column) of the first of ``cols`` whose value is a timestamp; (None, None)."""
    for col in cols:
        ts = parse_ts(rec.get(col))
        if ts:
            return ts, col
    return None, None


def _win_parts(value: str) -> list[str]:
    s = value.replace("/", "\\")
    if s.startswith("\\\\?\\UNC\\"):
        s = "\\\\" + s[8:]
    elif s.startswith("\\\\?\\") or s.startswith("\\\\.\\"):
        s = s[4:]
    return [p for p in s.split("\\") if p not in ("", ".")]


def image_path(value: str | None, extract_dir: Path | str | None) -> str | None:
    """A path a tool printed for a file it read from ``02_extracted/<label>`` as the path in the
    image: ``<extract_dir>\\<drive>\\rest`` -> ``<DRIVE>:\\rest`` (either separator, any case,
    ``\\\\?\\`` prefix allowed). A value outside ``extract_dir`` (or not a path) is returned
    unchanged; None / "" -> None."""
    if not value:
        return None
    if not extract_dir or not isinstance(value, str):
        return value
    base = [p.lower() for p in _win_parts(str(extract_dir))]
    parts = _win_parts(value.strip())
    if len(parts) <= len(base) or [p.lower() for p in parts[:len(base)]] != base:
        return value
    drive, rest = parts[len(base)], parts[len(base) + 1:]
    if len(drive) != 1 or not drive.isalpha():
        return value
    return f"{drive.upper()}:\\" + "\\".join(rest)


def _int_or_none(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def make_row(*, evidence_id: str, host: str, tool: str, artifact: str, csv_rel: str, line: int, rec: dict,
             ts: str | None, event_type: str | None = None, message: str | None = None, user: str | None = None,
             process: str | None = None, object_path: str | None = None, action: str | None = None,
             src_ip: str | None = None, dst_ip: str | None = None, pid=None, source_file: str | None = None,
             ref_prefix: str = "ez", extract_dir: Path | str | None = None,
             ts_from: tuple[str, ...] | list[str] | None = None) -> dict:
    """A store event row (the shape of ``dissect_windows.record_to_row``) for one CSV record.
    ``extra`` holds the provenance (tool, csv, line) and every non-empty column as read; a column
    named like a provenance key is kept as ``<name>_col``. With ``extract_dir`` (the
    ``02_extracted/<label>`` folder the tool read), ``object_path`` is given as the path in the image
    (``image_path``); the raw value stays in ``extra``.

    ``ts_from`` (instead of ``ts``): candidate timestamp columns in order of preference; the first
    holding a timestamp gives ``ts_utc``. When that is not the first candidate the CSV has (an
    earlier one was empty or not a time), ``extra["ts_column"]`` names the column used."""
    ts_column = None
    if ts_from is not None:
        if ts is not None:
            raise ValueError("make_row: give ts or ts_from, not both")
        present = [c for c in ts_from if c in rec]
        ts, col = first_ts(rec, *present)
        if col is not None and col != present[0]:
            ts_column = col
    if extract_dir is not None:
        object_path = image_path(object_path, extract_dir)
    cols = {str(k): v for k, v in rec.items() if v not in (None, "")}
    extra: dict = {"tool": tool, "csv": csv_rel, "line": line}
    for k, v in cols.items():
        extra[f"{k}_col" if k in ("tool", "csv", "line", "ts_column") else k] = v
    if ts_column is not None:
        extra["ts_column"] = ts_column
    if message is None:
        message = f"{artifact}: " + " ".join(f"{k}={v}" for k, v in list(cols.items())[:_MAX_MSG_FIELDS])
    return {
        "kind": "event",
        "ts_utc": ts,
        "ts_source_tz": "UTC" if ts else None,
        "host": host,
        "artifact": artifact,
        "event_type": event_type or artifact,
        "user": user or None,
        "process": process or None,
        "pid": _int_or_none(pid),
        "parent_process": None,
        "src_ip": src_ip or None,
        "dst_ip": dst_ip or None,
        "object_path": object_path or None,
        "action": action or None,
        "message": message,
        "extra": extra,
        "raw_ref": f"{evidence_id}:{ref_prefix}:{tool}:{csv_rel}#L{line}",
        "source_file": source_file or csv_rel,
    }
