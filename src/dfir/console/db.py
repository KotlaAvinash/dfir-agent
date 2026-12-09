"""Read-only queries over the case DuckDB.

One short-lived read-only connection per call, always closed, so a later ``dfir run`` can take the
write lock. Every query is parameterised.
"""
from __future__ import annotations

import re
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import duckdb

from dfir.console.derive import recorded_ts_map

_SEM = threading.BoundedSemaphore(4)
_TS_SQL = "COALESCE(strftime(ts_utc, '%Y-%m-%dT%H:%M:%S.%gZ'), '')"
_counts_cache: dict[str, tuple[tuple[int, int], tuple[int, int]]] = {}
_counts_lock = threading.Lock()


class DbBusy(RuntimeError):
    """The case database could not be opened (held by a running pipeline)."""


class BadParam(ValueError):
    """A query parameter could not be parsed."""


def _db_path(case_dir) -> Path:
    return Path(case_dir) / "_system" / "case.duckdb"


@contextmanager
def connect(case_dir):
    """Yield a read-only connection, or None when the case has no database."""
    path = _db_path(case_dir)
    if not path.is_file():
        yield None
        return
    with _SEM:
        con = None
        try:
            try:
                con = duckdb.connect(str(path), read_only=True, config={"enable_external_access": False})
                con.execute("SET TimeZone='UTC'")
            except duckdb.Error as exc:
                raise DbBusy(f"case database is busy: {exc}") from exc
            yield con
        finally:
            if con is not None:
                try:
                    con.close()
                except duckdb.Error:
                    pass


def counts(case_dir) -> tuple[int, int] | None:
    path = _db_path(case_dir)
    try:
        st = path.stat()
    except OSError:
        return None
    key = (st.st_mtime_ns, st.st_size)
    cache_key = str(path)
    with _counts_lock:
        hit = _counts_cache.get(cache_key)
    if hit is not None and hit[0] == key:
        return hit[1]
    with connect(case_dir) as con:
        if con is None:
            return None
        e = con.execute("SELECT count(*) FROM events").fetchone()[0]
        f = con.execute("SELECT count(*) FROM findings").fetchone()[0]
    value = (int(e), int(f))
    with _counts_lock:
        _counts_cache[cache_key] = (key, value)
    return value


def _finding_row(row, rec_ts: dict[int, str]) -> dict:
    fid, agent, title, severity, confidence, mitre, narrative, event_ids, status, vnote = row
    return {
        "id": f"F{fid}",
        "title": title or "",
        "severity": severity,
        "status": status,
        "agent": agent or "",
        "mitre": list(mitre or []),
        "event_ids": [int(i) for i in (event_ids or [])],
        "summary": narrative or "",
        "reason": vnote if status == "rejected" else None,
        "recorded_ts": rec_ts.get(int(fid)),
        "confidence": confidence,
    }


_FINDING_COLS = "id, agent, title, severity, confidence, mitre, narrative, event_ids, status, verify_note"


def _has_column(con, column: str, table: str = "events") -> bool:
    n = con.execute("SELECT count(*) FROM duckdb_columns() WHERE table_name = ? AND column_name = ?",
                    [table, column]).fetchone()[0]
    return bool(n)


def _source_file_sql(con) -> str:
    """``source_file`` came later (ALTER ... ADD COLUMN); a case DB from before it has none."""
    return "source_file" if _has_column(con, "source_file") else "NULL AS source_file"


def short_reason(exc: BaseException, limit: int = 200) -> str:
    """One line of a DuckDB error, for an API detail."""
    text = " ".join(str(exc).split()) or type(exc).__name__
    return text if len(text) <= limit else text[:limit - 1] + "…"


def findings(case_dir, records: list[dict]) -> list[dict]:
    with connect(case_dir) as con:
        if con is None:
            return []
        rows = con.execute(f"SELECT {_FINDING_COLS} FROM findings ORDER BY id").fetchall()
    rec_ts = recorded_ts_map(records)
    return [_finding_row(r, rec_ts) for r in rows]


def parse_finding_id(fid: str) -> int | None:
    if not isinstance(fid, str):
        return None
    if fid[:1] in ("F", "f"):
        fid = fid[1:]
    if not (fid.isascii() and fid.isdigit()):
        return None
    n = int(fid)
    return n if n <= 2**63 - 1 else None


def finding_detail(case_dir, records: list[dict], fid: str) -> dict | None:
    n = parse_finding_id(fid)
    if n is None:
        return None
    with connect(case_dir) as con:
        if con is None:
            return None
        row = con.execute(f"SELECT {_FINDING_COLS} FROM findings WHERE id = ?", [n]).fetchone()
        if row is None:
            return None
        out = _finding_row(row, recorded_ts_map(records))
        ids = out["event_ids"]
        found: dict[int, dict] = {}
        if ids:
            ev = con.execute(
                f"SELECT id, {_TS_SQL}, host, user, artifact, event_type, message, raw_ref, {_source_file_sql(con)} "
                "FROM events WHERE id IN (SELECT unnest(?::BIGINT[]))", [ids]).fetchall()
            for e in ev:
                found[int(e[0])] = {"event_id": int(e[0]), "ts_utc": e[1], "host": e[2], "user": e[3],
                                    "artifact": e[4] or "", "event_type": e[5], "message": e[6] or "",
                                    "raw_ref": e[7] or "", "source_file": e[8], "exists": True}
    cited = []
    for i in ids:
        cited.append(found.get(i) or {
            "event_id": i, "ts_utc": "", "host": None, "user": None, "artifact": "", "event_type": None,
            "message": "", "raw_ref": f"missing:{i}", "source_file": None, "exists": False})
    out["cited_events"] = cited
    return out


def _parse_bound(value: str, name: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        raise BadParam(f"invalid {name}") from None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _escape_like(q: str) -> str:
    return q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def timeline(case_dir, *, from_=None, to=None, host=None, user=None, artifact=None, q=None,
             family=None, parser=None, has_ts: bool = False, page: int = 1, page_size: int = 100) -> dict:
    """``has_ts``: only events with a timestamp; False (default here): all, those without one last.
    The API's ``has_ts`` query parameter defaults to true (A6)."""
    page = max(1, page)
    page_size = max(1, page_size)
    lo = _parse_bound(from_, "from") if from_ else None
    hi = _parse_bound(to, "to") if to else None
    where: list[str] = []
    params: list = []
    if has_ts:
        where.append("ts_utc IS NOT NULL")
    if lo is not None:
        where.append("ts_utc >= ?")
        params.append(lo)
    if hi is not None:
        where.append("ts_utc <= ?")
        params.append(hi)
    for col, val in (("host", host), ("user", user), ("artifact", artifact), ("parser", parser)):
        if val:
            where.append(f'"{col}" = ?')
            params.append(val)
    with connect(case_dir) as con:
        if con is None:
            return {"rows": [], "page": page, "page_size": page_size, "total": 0}
        if family:
            if _has_column(con, "family"):
                where.append('"family" = ?')
                params.append(family)
            else:  # a case DB from before the family column: nothing has a family
                where.append("FALSE")
        if q:
            pat = f"%{_escape_like(q)}%"
            cols = ("message", "host", '"user"', "artifact", "event_type", "raw_ref")
            where.append("(" + " OR ".join(f"{c} ILIKE ? ESCAPE '\\'" for c in cols) + ")")
            params.extend([pat] * len(cols))
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        total = con.execute(f"SELECT count(*) FROM events {clause}", params).fetchone()[0]
        rows = con.execute(
            f"SELECT id, {_TS_SQL}, host, \"user\", artifact, event_type, message, raw_ref, {_source_file_sql(con)} "
            f"FROM events {clause} ORDER BY ts_utc NULLS LAST, id LIMIT ? OFFSET ?",
            params + [page_size, (page - 1) * page_size]).fetchall()
        cited: dict[int, list[str]] = {}
        ids = [int(r[0]) for r in rows]
        if ids:
            for fid, eids in con.execute(
                    "SELECT id, event_ids FROM findings WHERE len(list_intersect(event_ids, ?::BIGINT[])) > 0 "
                    "ORDER BY id", [ids]).fetchall():
                for e in eids or []:
                    cited.setdefault(int(e), []).append(f"F{fid}")
    out = [{"event_id": int(r[0]), "ts_utc": r[1], "host": r[2], "user": r[3], "artifact": r[4] or "",
            "event_type": r[5], "message": r[6] or "", "raw_ref": r[7] or "", "source_file": r[8],
            "cited_by": cited.get(int(r[0]), [])} for r in rows]
    return {"rows": out, "page": page, "page_size": page_size, "total": int(total)}


_FACET_MAX = 500


def facets(case_dir) -> dict:
    """The distinct non-empty families, parsers and artifacts of the events (sorted, capped)."""
    out = {"families": [], "parsers": [], "artifacts": []}
    with connect(case_dir) as con:
        if con is None:
            return out
        for key, col in (("families", "family"), ("parsers", "parser"), ("artifacts", "artifact")):
            if not _has_column(con, col):
                continue
            rows = con.execute(f'SELECT DISTINCT "{col}" FROM events WHERE "{col}" IS NOT NULL AND "{col}" <> \'\' '
                               f'ORDER BY 1 LIMIT {_FACET_MAX}').fetchall()
            out[key] = [r[0] for r in rows]
    return out


_REF_SHA256 = re.compile(r"#sha256=([0-9a-fA-F]{64})$")


def _ref_sha256(raw_ref) -> str | None:
    """The file hash a yara_scan raw_ref ends in (``...#sha256=<hex>``); None otherwise."""
    m = _REF_SHA256.search(raw_ref) if isinstance(raw_ref, str) else None
    return m.group(1).lower() if m else None


def detections(case_dir, *, parser=None, page: int = 1, page_size: int = 100) -> dict:
    """Detections (filter ``parser``, e.g. yara_scan), each with its first cited event's id, time,
    object path and message."""
    page = max(1, page)
    page_size = max(1, page_size)
    where, params = "", []
    if parser:
        where, params = "WHERE d.parser = ?", [parser]
    with connect(case_dir) as con:
        if con is None:
            return {"rows": [], "page": page, "page_size": page_size, "total": 0}
        total = con.execute(f"SELECT count(*) FROM detections d {where}", params).fetchone()[0]
        ts = _TS_SQL.replace("ts_utc", "e.ts_utc")
        rows = con.execute(
            f"SELECT d.id, d.rule_id, d.rule_name, d.severity, d.mitre, d.parser, d.evidence_id, "
            f"d.event_ids[1] AS eid, CASE WHEN e.id IS NULL THEN NULL ELSE {ts} END, e.object_path, e.message, "
            f"e.raw_ref FROM detections d LEFT JOIN events e ON e.id = d.event_ids[1] {where} "
            f"ORDER BY d.id LIMIT ? OFFSET ?", params + [page_size, (page - 1) * page_size]).fetchall()
    out = [{"id": int(r[0]), "rule_id": r[1], "rule_name": r[2], "severity": r[3], "mitre": list(r[4] or []),
            "parser": r[5], "evidence_id": r[6], "event_id": int(r[7]) if r[7] is not None else None,
            "ts": r[8] or None, "object_path": r[9], "message": r[10], "raw_ref": r[11],
            "file_sha256": _ref_sha256(r[11])} for r in rows]
    return {"rows": out, "page": page, "page_size": page_size, "total": int(total)}
