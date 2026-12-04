"""Load parser ``rows.jsonl`` into the case store.

Both paths (row inserts for small files, DuckDB ``read_json`` for >10k lines)
land raw values in the same all-text staging table, and one shared SQL step
converts and inserts, so results are identical.
"""
from __future__ import annotations

import json
from pathlib import Path

import duckdb

from dfir.export.parsed import categorise

BULK_THRESHOLD = 10_000

_EVENT_FIELDS = (
    "ts_utc", "ts_source_tz", "host", "artifact", "event_type", "user", "process",
    "pid", "parent_process", "src_ip", "dst_ip", "object_path", "action", "message",
    "raw_ref", "source_file",
)
_TOP = ("kind", *_EVENT_FIELDS, "rule_id", "rule_name", "severity")
_STAGE_COLS = ", ".join(f"{c} VARCHAR" for c in _TOP) + ", extra JSON, mitre VARCHAR[], event JSON"
_JSON_COLUMNS = (
    "{" + ", ".join(f"'{c}': 'VARCHAR'" for c in _TOP)
    + ", 'extra': 'JSON', 'mitre': 'VARCHAR[]', 'event': 'JSON'}"
)


def _scalar(v):
    if v is None:
        return None
    if isinstance(v, (dict, list)):
        return json.dumps(v)
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _json(v):
    return None if v is None else json.dumps(v, separators=(",", ":"))


def _iter_objs(fh):
    for line in fh:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            yield obj


def _stage_small(con, rows_file: Path) -> int:
    batch = []
    # newline="\n": split on LF only (str.splitlines() would also split on
    # U+2028/U+2029/U+0085 that may legitimately occur inside JSON strings).
    with rows_file.open("r", encoding="utf-8", errors="replace", newline="\n") as fh:
        lines = list(_iter_objs(fh))
    for obj in lines:
        mitre = obj.get("mitre")
        batch.append((
            *(_scalar(obj.get(c)) for c in _TOP),
            _json(obj.get("extra")),
            [str(m) for m in mitre] if isinstance(mitre, list) else None,
            _json(obj.get("event")),
        ))
    if batch:
        ph = ", ".join("?" * (len(_TOP) + 3))
        con.executemany(f"INSERT INTO _stage VALUES ({ph})", batch)
    return len(batch)


def _stage_bulk(con, rows_file: Path) -> None:
    con.execute(
        f"INSERT INTO _stage SELECT * FROM read_json(?, format='newline_delimited', "
        f"columns={_JSON_COLUMNS}, ignore_errors=true)",
        [str(rows_file)],
    )


def _count_lines(rows_file: Path) -> int:
    n = 0
    with rows_file.open("rb") as f:
        for line in f:
            if line.strip():
                n += 1
    return n


def _pick(c: str) -> str:
    """Event field: for detections it lives in the nested ``event`` object."""
    if c == "extra":
        return "CASE WHEN kind='detection' THEN json_extract(event, '$.extra') ELSE extra END"
    return f"CASE WHEN kind='detection' THEN json_extract_string(event, '$.{c}') ELSE {c} END"


def _insert_detections(con, evidence_id: str, parser: str) -> None:
    con.execute("""
        INSERT INTO detections(rule_id, rule_name, severity, mitre, event_ids, evidence_id, parser)
        SELECT f.rule_id, f.rule_name, f.severity, f.mitre, [i.id], ?, ?
        FROM _flat f JOIN _ids i USING (rn) WHERE f.kind = 'detection' ORDER BY i.id""",
        [evidence_id, parser])


def load_rows(con: duckdb.DuckDBPyConnection, rows_file: Path, evidence_id: str,
              parser: str, stats: dict | None = None, settings=None) -> int:
    """Insert events (and detections) from ``rows_file``; return events inserted.

    Malformed lines (bad JSON, non-objects, unknown/missing ``kind``) are skipped
    and counted in ``stats["skipped"]`` if a dict is passed.  ``category``/``family`` come from
    ``categorise(artifact, settings)`` (default maps when ``settings`` is None).
    """
    rows_file = Path(rows_file)
    nlines = _count_lines(rows_file)
    con.execute("BEGIN")
    try:
        con.execute(f"CREATE OR REPLACE TEMP TABLE _stage({_STAGE_COLS})")
        if nlines > BULK_THRESHOLD:
            _stage_bulk(con, rows_file)
        else:
            _stage_small(con, rows_file)
        # numbered, valid rows only; nested detection events carry the fields
        con.execute("""
            CREATE OR REPLACE TEMP TABLE _num AS
            SELECT row_number() OVER () AS rn, * FROM _stage
            WHERE kind IN ('event','detection')
              AND (kind = 'event' OR event IS NOT NULL)""")
        n = con.execute("SELECT count(*) FROM _num").fetchone()[0]
        con.execute("""
            CREATE OR REPLACE TEMP TABLE _ids AS
            SELECT rn, nextval('events_seq') AS id FROM _num""")
        sel = ", ".join(f"{_pick(c)} AS {c}" for c in (*_EVENT_FIELDS, "extra"))
        con.execute(f"CREATE OR REPLACE TEMP TABLE _flat AS SELECT rn, kind, rule_id, rule_name, severity, mitre, {sel} FROM _num")
        con.execute("CREATE OR REPLACE TEMP TABLE _cat(artifact VARCHAR, category VARCHAR, family VARCHAR)")
        arts = [r[0] for r in con.execute("SELECT DISTINCT artifact FROM _flat").fetchall()]
        if arts:
            con.executemany("INSERT INTO _cat VALUES (?, ?, ?)",
                            [(a, *categorise(a, settings)) for a in arts])
        con.execute(f"""
            INSERT INTO events(id, ts_utc, ts_source_tz, evidence_id, host, artifact, parser,
                event_type, user, process, pid, parent_process, src_ip, dst_ip, object_path,
                action, message, extra, raw_ref, category, family, source_file)
            SELECT i.id, try_cast(f.ts_utc AS TIMESTAMPTZ), f.ts_source_tz, ?, f.host, f.artifact, ?,
                f.event_type, f.user, f.process, try_cast(f.pid AS BIGINT), f.parent_process,
                f.src_ip, f.dst_ip, f.object_path, f.action, f.message,
                CASE WHEN f.ts_utc IS NOT NULL AND try_cast(f.ts_utc AS TIMESTAMPTZ) IS NULL
                     THEN json_merge_patch(coalesce(f.extra, '{{}}'::JSON),
                                           json_object('_ts_raw', f.ts_utc))
                     ELSE f.extra END,
                f.raw_ref, c.category, c.family, f.source_file
            FROM _flat f JOIN _ids i USING (rn)
            LEFT JOIN _cat c ON f.artifact IS NOT DISTINCT FROM c.artifact ORDER BY i.id""", [evidence_id, parser])
        _insert_detections(con, evidence_id, parser)
        con.execute("DROP TABLE IF EXISTS _stage; DROP TABLE IF EXISTS _num; "
                    "DROP TABLE IF EXISTS _ids; DROP TABLE IF EXISTS _flat; DROP TABLE IF EXISTS _cat")
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    if stats is not None:
        stats["skipped"] = nlines - n
    return n


def delete_rows(con: duckdb.DuckDBPyConnection, evidence_id: str, parser: str) -> None:
    """Remove one step's events, detections and entity links (before a reload)."""
    con.execute("BEGIN")
    try:
        con.execute("""DELETE FROM entity_events WHERE event_id IN
                       (SELECT id FROM events WHERE evidence_id = ? AND parser = ?)""",
                    [evidence_id, parser])
        con.execute("DELETE FROM events WHERE evidence_id = ? AND parser = ?", [evidence_id, parser])
        con.execute("DELETE FROM detections WHERE evidence_id = ? AND parser = ?", [evidence_id, parser])
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise


def delete_evidence_rows(con: duckdb.DuckDBPyConnection, evidence_id: str) -> None:
    """Remove every event, detection and entity link of one evidence item (it changed on disk)."""
    con.execute("BEGIN")
    try:
        con.execute("""DELETE FROM entity_events WHERE event_id IN
                       (SELECT id FROM events WHERE evidence_id = ?)""", [evidence_id])
        con.execute("DELETE FROM events WHERE evidence_id = ?", [evidence_id])
        con.execute("DELETE FROM detections WHERE evidence_id = ?", [evidence_id])
        con.execute("DELETE FROM artifacts WHERE evidence_id = ?", [evidence_id])
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
