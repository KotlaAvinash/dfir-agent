"""Load parser ``rows.jsonl`` into the case store: one pass, deterministic ids.

**Single pass.** Events go in with one ``INSERT … SELECT`` straight from DuckDB ``read_json``
(newline-delimited, explicit ``columns``, ``ignore_errors``) ``WITH ORDINALITY``; nothing is staged
in temp copies. The ordinal is the line's position in the file, and each valid row's id is
``base + row_number() OVER (ORDER BY ordinal)``. ``base`` is the current ``max(id)`` of the table,
or the id sequence's high-water mark when that is higher (so an id that was handed out and then
deleted is never given to another event: findings may still cite it). After each load the
sequence is advanced past the new maximum, so an inserter relying on the column's
``DEFAULT nextval`` cannot collide with a later load. Detections are a second, narrow scan with
the same numbering (``event_ids[1]`` is the detection's event id). A short pre-scan finds the
distinct artifacts (for ``category``/``family``) and the rare rows described below.

**Stored values** are exactly what the former Python row-by-row path stored:

- scalar columns: JSON strings as-is, integers and booleans as their text; floats, objects and
  arrays are formatted by Python (``_scalar``: ``str(float)``, ``json.dumps`` with its default
  separators and ``ensure_ascii``);
- ``extra`` of an event: compact JSON with ``ensure_ascii=True`` (``_json``); DuckDB's own
  serialisation is kept where it is byte-identical, non-ASCII characters are escaped in SQL, and
  values whose number or control-character formatting would differ go through Python;
- ``host`` is normalised for grouping and timelines (``_host_norm``): the first DNS label in upper
  case, so ``HOST.domain.local`` and ``host`` are both ``HOST``; IP addresses are left alone. The
  original goes in ``extra.host_raw`` only when it differs (this is the one deliberate departure
  from the row-by-row values; the oracle test compares on rows whose host is already normal);
- detection rows take their event fields from the nested ``event`` object as before (DuckDB
  ``json_extract``), ``mitre`` is the list of ``str()`` of its items.

The rows that need Python (floats outside DuckDB's matching range, nested objects in scalar
columns, odd ``mitre`` lists) are found by the pre-scan, converted in Python through two temp files
and joined back by ordinal; parsers write integers and strings, so there are normally none.

**Malformed lines** (bad JSON, non-objects, unknown or missing ``kind``, a detection without an
``event``) are skipped and counted in ``stats["skipped"]`` (non-blank lines minus rows loaded), as
before. Some lines differ from the old Python reader. A line with invalid UTF-8 is skipped
(Python decoded it with replacement characters). An object with duplicate keys keeps the first
value (Python kept the last); parsers write Python dicts, which have no duplicates. A line holding
an unpaired UTF-16 surrogate escape (``\\udc80``) is skipped: ``json.dumps(..., ensure_ascii=True)``
writes one for a lone surrogate in a Python string (e.g. text decoded with
``errors="surrogateescape"``), DuckDB rejects it, and the store could not hold the string anyway.
Such lines are counted in ``stats["surrogates"]`` so the skip note can name the cause.

**Determinism across a run (``RowLoader``).** Ids stay small sequential integers (agents and
reports cite them), so they depend on the order loads are applied. The runner hands every
finished row-emitting step to one loader thread: ``submit`` (rows to replace, or None to only
remove a step's old rows) or ``release`` (nothing to load: failed, skipped). The thread keeps a
reorder buffer and applies a step's load only once every step planned in this run that sorts
before it in ``(evidence_id, step_id)`` order has finished, whatever its status. Steps whose parser
never writes rows (``emits_rows = False``: hashing, extraction, comparisons) are not in that order
at all, so a long hash never holds back other steps' loads. A step that finished again later
(re-queued by an analyst answer) is applied when it arrives; a newer submit of a step replaces its
load still waiting in the buffer. So loading the same rows into a fresh case database gives the
same ids however the steps' processes happen to finish. Only database insertion waits: step
execution is never blocked, the scheduler keeps starting steps while a load runs. A load that
fails becomes that step's failure; it never stops the thread and still releases its slot.

**Connection.** The loader thread owns its connection: a second ``duckdb.connect`` to the case
database (same process, same database instance, so it is safe and the runner's connection may be
closed while it still runs; a cursor of the given connection if that is not possible). It runs
with ``TimeZone = 'UTC'``, ``memory_limit`` (setting ``loader_memory_limit``; a value DuckDB
refuses keeps DuckDB's default rather than stopping the run) and ``temp_directory``
(``<case>/_system/tmp``). ``_system/tmp`` holds scratch only: DuckDB's spill files for big sorts
and windows, and the loader's short-lived spools of rows that need Python formatting. Nothing
there is a case output and it is not part of the case inventory.

**Stopping.** ``close(abandon=True)`` sets a flag that every load checks before each statement (it
raises, so the transaction rolls back), re-sends DuckDB ``interrupt()`` until the thread has
ended (an interrupt sent between queries is lost) and drops loads still waiting.
"""
from __future__ import annotations

import json
import os
import queue
import re
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import duckdb

from dfir.export.parsed import categorise
from dfir.settings import memory_limit_bytes

_EVENT_FIELDS = (
    "ts_utc", "ts_source_tz", "host", "artifact", "event_type", "user", "process",
    "pid", "parent_process", "src_ip", "dst_ip", "object_path", "action", "message",
    "raw_ref", "source_file",
)
_RULE_FIELDS = ("rule_id", "rule_name", "severity")
_READ = ("kind", *_EVENT_FIELDS, *_RULE_FIELDS, "extra", "mitre", "event")
_COLUMNS = "{" + ", ".join(f"'{c}': '{'VARCHAR' if c == 'kind' else 'JSON'}'" for c in _READ) + "}"
_FIX_COLUMNS = ("{'ord': 'BIGINT', " + ", ".join(f"'{c}': 'VARCHAR'" for c in (*_EVENT_FIELDS, *_RULE_FIELDS))
                + ", 'extra': 'VARCHAR', 'mitre': 'VARCHAR[]'}")

# DuckDB's JSON text differs from Python's for these (checked against Python on random doubles and
# every ASCII character): exponents ("1e-7" vs "1e-07"), floats >= 1e16 written in full, floats
# < 1e-4 written as 0.0000…, and upper-case hex in control-character escapes. ':' is prepended to
# the text so a bare number matches like one after a key.
_PY_EXTRA = r"[:,\[]-?[0-9]+(\.[0-9]+)?[eE]|[:,\[]-?[0-9]{17,}\.|[:,\[]-?0\.0000|\\u00[01][A-F]"
_NON_ASCII = "[^ -~]"


def _esc_ascii(x: str) -> str:
    """SQL: ``x`` with every character outside printable ASCII escaped like Python's ensure_ascii
    (lower-case ``\\uXXXX``, surrogate pairs above the BMP)."""
    cp = "unicode(ch)"
    return (f"array_to_string(list_transform(string_split({x}, ''), lambda ch: CASE "
            f"WHEN {cp} BETWEEN 32 AND 126 THEN ch "
            f"WHEN {cp} < 65536 THEN '\\u' || lpad(lower(hex({cp})), 4, '0') "
            f"ELSE '\\u' || lower(hex(55296 + (({cp} - 65536) >> 10))) "
            f"|| '\\u' || lower(hex(56320 + (({cp} - 65536) & 1023))) END), '')")


def _fast(c: str) -> str:
    """SQL text of a JSON scalar column when DuckDB already gives Python's ``_scalar`` text."""
    return (f"CASE json_type({c}) WHEN 'VARCHAR' THEN json_extract_string({c}, '$') "
            f"WHEN 'BIGINT' THEN {c}::VARCHAR WHEN 'UBIGINT' THEN {c}::VARCHAR "
            f"WHEN 'BOOLEAN' THEN {c}::VARCHAR END")


def _odd(c: str) -> str:
    return f"json_type({c}) NOT IN ('VARCHAR', 'BIGINT', 'UBIGINT', 'BOOLEAN', 'NULL')"


def _odd_extra(x: str) -> str:
    return f"regexp_matches(':' || {x}::VARCHAR, '{_PY_EXTRA}')"


def _fast_extra(x: str) -> str:
    return (f"CASE WHEN regexp_matches({x}::VARCHAR, '{_NON_ASCII}') "
            f"THEN ({_esc_ascii(f'{x}::VARCHAR')})::JSON ELSE {x} END")


def _str_list(m: str) -> str:
    return f"coalesce(len(list_filter(json_type({m}, '$[*]'), lambda ty: ty <> 'VARCHAR')), 0) = 0"


def _fast_mitre(m: str) -> str:
    return f"CASE WHEN json_type({m}) = 'ARRAY' AND {_str_list(m)} THEN from_json({m}, '[\"VARCHAR\"]') END"


def _odd_mitre(m: str) -> str:
    return f"(json_type({m}) = 'ARRAY' AND NOT {_str_list(m)})"


def _valid(t: str = "") -> str:
    return (f"{t}kind IN ('event', 'detection') AND ({t}kind = 'event' OR {t}event IS NOT NULL)")


def _odd_row(t: str = "") -> str:
    ev = " OR ".join([_odd(f"{t}{c}") for c in _EVENT_FIELDS] + [_odd_extra(f"{t}extra")])
    det = " OR ".join([_odd(f"{t}{c}") for c in _RULE_FIELDS] + [_odd_mitre(f"{t}mitre")])
    return f"(({t}kind = 'event' AND ({ev})) OR ({t}kind = 'detection' AND ({det})))"


def _src(alias: str) -> str:
    return (f"read_json($path, format='newline_delimited', columns={_COLUMNS}, ignore_errors=true) "
            f"WITH ORDINALITY AS {alias}({', '.join(_READ)}, ord)")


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


_HI = rb"\\u[dD][89abAB][0-9a-fA-F]{2}"
_LO = rb"\\u[dD][c-fC-F][0-9a-fA-F]{2}"
_LONE_SURROGATE = re.compile(_HI + rb"(?!" + _LO + rb")|(?<!" + _HI + rb")" + _LO)


def _count_lines(rows_file: Path) -> tuple[int, int]:
    """(non-blank lines, lines holding an unpaired surrogate escape, which DuckDB rejects)."""
    n = sur = 0
    with rows_file.open("rb") as f:
        for line in f:
            if line.strip():
                n += 1
                if (b"\\ud" in line or b"\\uD" in line) and _LONE_SURROGATE.search(line):
                    sur += 1
    return n, sur


def _temp_path(tmp_dir, suffix: str) -> Path:
    d = Path(tmp_dir) if tmp_dir else Path(tempfile.gettempdir())
    d.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix="dfir-load-", suffix=suffix, dir=d)
    os.close(fd)
    return Path(name)


def _build_fixes(con, path: str, tmp_dir) -> tuple[bool, set]:
    """Rows needing Python formatting -> temp table ``_fix`` (by ordinal); returns (any, the
    fixed artifact values). DuckDB streams them to a temp file, Python converts them line by line."""
    cols = [f"CASE WHEN kind = 'event' AND {_odd(c)} THEN {c}::VARCHAR END AS {c}" for c in _EVENT_FIELDS]
    cols += [f"CASE WHEN kind = 'detection' AND {_odd(c)} THEN {c}::VARCHAR END AS {c}" for c in _RULE_FIELDS]
    cols.append(f"CASE WHEN kind = 'event' AND {_odd_extra('extra')} THEN extra::VARCHAR END AS extra")
    cols.append(f"CASE WHEN kind = 'detection' AND {_odd_mitre('mitre')} THEN mitre::VARCHAR END AS mitre")
    raw = _temp_path(tmp_dir, ".raw.jsonl")
    fixed = _temp_path(tmp_dir, ".fix.jsonl")
    arts: set = set()
    try:
        raw_sql = str(raw).replace("'", "''")
        con.execute(f"COPY (SELECT ord, {', '.join(cols)} FROM {_src('t')} WHERE {_valid()} AND {_odd_row()} "
                     f"ORDER BY ord) TO '{raw_sql}' (FORMAT json)", {"path": path})
        n = 0
        with open(raw, "r", encoding="utf-8", newline="\n") as fi, \
                open(fixed, "w", encoding="ascii", newline="\n") as fo:
            for line in fi:
                if not line.strip():
                    continue
                if n % 10_000 == 0:
                    _check(con)
                rec = json.loads(line)
                out = {"ord": rec["ord"]}
                for c in (*_EVENT_FIELDS, *_RULE_FIELDS):
                    if rec.get(c) is not None:
                        out[c] = _scalar(json.loads(rec[c]))
                if rec.get("extra") is not None:
                    out["extra"] = _json(json.loads(rec["extra"]))
                if rec.get("mitre") is not None:
                    out["mitre"] = [str(m) for m in json.loads(rec["mitre"])]
                if "artifact" in out:
                    arts.add(out["artifact"])
                fo.write(json.dumps(out) + "\n")
                n += 1
        if not n:
            return False, arts
        con.execute(f"CREATE OR REPLACE TEMP TABLE _fix AS SELECT * FROM read_json(?, "
                    f"format='newline_delimited', columns={_FIX_COLUMNS})", [str(fixed)])
        return True, arts
    finally:
        for p in (raw, fixed):
            try:
                p.unlink()
            except OSError:
                pass


def _id_base(con, table: str) -> int:
    """Next ids start after this: max(id), or the sequence's high-water mark when higher."""
    mx = con.execute(f"SELECT coalesce(max(id), 0) FROM {table}").fetchone()[0]
    row = con.execute("SELECT last_value FROM duckdb_sequences() WHERE sequence_name = ? "
                      "AND database_name = current_database()", [f"{table}_seq"]).fetchone()
    return max(int(mx), int(row[0]) if row and row[0] is not None else 0)


def _advance_seq(con, table: str, top: int) -> None:
    """Move ``<table>_seq`` to ``top`` so a DEFAULT nextval never hands out a loaded id."""
    row = con.execute("SELECT last_value FROM duckdb_sequences() WHERE sequence_name = ? "
                      "AND database_name = current_database()", [f"{table}_seq"]).fetchone()
    if row is None:
        return
    k = top - (int(row[0]) if row[0] is not None else 0)
    if k > 0:
        con.execute(f"SELECT max(nextval('{table}_seq')) FROM range(?)", [k]).fetchall()


def _val(c: str, fix: bool) -> str:
    return f"coalesce(x.{c}, {_fast(f't.{c}')})" if fix else _fast(f"t.{c}")


def _host_norm(h: str) -> str:
    """SQL: the host name used for grouping and timelines (Plan H2 M1). ``HOST.domain.local`` and
    ``host`` both become ``HOST`` (first DNS label, upper case). IP addresses (IPv4, or anything
    with a colon) and names whose first label is empty are left as they are."""
    return (f"CASE WHEN {h} IS NULL THEN NULL "
            f"WHEN regexp_matches(trim({h}), '^[0-9]{{1,3}}([.][0-9]{{1,3}}){{3}}$') "
            f"OR contains({h}, ':') THEN {h} "
            f"WHEN length(split_part(trim({h}), '.', 1)) = 0 THEN {h} "
            f"ELSE upper(split_part(trim({h}), '.', 1)) END")


def _insert_events(con, params: dict, fix: bool) -> int:
    join = "LEFT JOIN _fix x ON x.ord = t.ord" if fix else ""
    fields = ", ".join(
        f"CASE WHEN t.kind = 'detection' THEN json_extract_string(t.event, '$.{c}') "
        f"ELSE {_val(c, fix)} END AS {c}" for c in _EVENT_FIELDS)
    extra = f"coalesce(x.extra::JSON, {_fast_extra('t.extra')})" if fix else _fast_extra("t.extra")
    ts_extra = ("CASE WHEN f.ts_utc IS NOT NULL AND try_cast(f.ts_utc AS TIMESTAMPTZ) IS NULL "
                "THEN json_merge_patch(coalesce(f.extra, '{}'::JSON), json_object('_ts_raw', f.ts_utc)) "
                "ELSE f.extra END")
    # the original host goes to extra.host_raw, only when normalising changed it (and never over a
    # host_raw the parser wrote itself, or into an extra that is not an object)
    merged = (f"json_merge_patch(coalesce(({ts_extra}), '{{}}'::JSON), "
              "json_object('host_raw', f.host))::VARCHAR")
    raw_host = f"({_fast_extra(merged)})::JSON"
    r = con.execute(f"""
        INSERT INTO events(id, ts_utc, ts_source_tz, evidence_id, host, artifact, parser,
            event_type, user, process, pid, parent_process, src_ip, dst_ip, object_path,
            action, message, extra, raw_ref, category, family, source_file)
        SELECT $base + row_number() OVER (ORDER BY f.ord) AS id,
            try_cast(f.ts_utc AS TIMESTAMPTZ), f.ts_source_tz, $eid, f.hn, f.artifact, $parser,
            f.event_type, f.user, f.process, try_cast(f.pid AS BIGINT), f.parent_process,
            f.src_ip, f.dst_ip, f.object_path, f.action, f.message,
            CASE WHEN f.host IS NOT NULL AND f.hn <> f.host
                      AND (f.extra IS NULL OR json_type(f.extra) = 'OBJECT')
                      AND (f.extra IS NULL OR json_extract(f.extra, '$.host_raw') IS NULL)
                 THEN {raw_host} ELSE {ts_extra} END,
            f.raw_ref, c.category, c.family, f.source_file
        FROM (SELECT g.*, {_host_norm('g.host')} AS hn
              FROM (SELECT t.ord, {fields},
                           CASE WHEN t.kind = 'detection' THEN json_extract(t.event, '$.extra')
                                ELSE {extra} END AS extra
                    FROM {_src('t')} {join} WHERE {_valid('t.')}) g) f
        LEFT JOIN _cat c ON f.artifact IS NOT DISTINCT FROM c.artifact
        ORDER BY id""", params)
    return int(r.fetchone()[0])


def _insert_detections(con, params: dict, fix: bool) -> int:
    join = "LEFT JOIN _fix x ON x.ord = t.ord" if fix else ""
    rules = ", ".join(f"CASE WHEN t.kind = 'detection' THEN {_val(c, fix)} END AS {c}" for c in _RULE_FIELDS)
    mitre = f"coalesce(x.mitre, {_fast_mitre('t.mitre')})" if fix else _fast_mitre("t.mitre")
    r = con.execute(f"""
        INSERT INTO detections(id, rule_id, rule_name, severity, mitre, event_ids, evidence_id, parser)
        SELECT $dbase + row_number() OVER (ORDER BY d.ord) AS id, d.rule_id, d.rule_name, d.severity,
               d.mitre, [$base + d.rn], $eid, $parser
        FROM (SELECT t.ord, t.kind, {rules},
                     CASE WHEN t.kind = 'detection' THEN {mitre} END AS mitre,
                     row_number() OVER (ORDER BY t.ord) AS rn
              FROM {_src('t')} {join} WHERE {_valid('t.')}) d
        WHERE d.kind = 'detection'
        ORDER BY id""", params)
    return int(r.fetchone()[0])


def _insert(con, rows_file: Path, evidence_id: str, parser: str, settings, tmp_dir) -> int:
    """Insert one rows file inside the caller's transaction; return events inserted."""
    path = str(rows_file)
    groups = con.execute(f"""
        SELECT art, count(*) FILTER (WHERE kind = 'detection'), count(*) FILTER (WHERE odd)
        FROM (SELECT kind, CASE WHEN kind = 'detection' THEN json_extract_string(event, '$.artifact')
                                ELSE {_fast('artifact')} END AS art, {_odd_row()} AS odd
              FROM {_src('t')} WHERE {_valid()})
        GROUP BY art""", {"path": path}).fetchall()
    arts = {g[0] for g in groups}
    ndet = sum(g[1] for g in groups)
    fix = False
    if any(g[2] for g in groups):
        fix, fixed_arts = _build_fixes(con, path, tmp_dir)
        arts |= fixed_arts
    con.execute("CREATE OR REPLACE TEMP TABLE _cat(artifact VARCHAR, category VARCHAR, family VARCHAR)")
    if arts:
        con.executemany("INSERT INTO _cat VALUES (?, ?, ?)", [(a, *categorise(a, settings)) for a in arts])
    base = _id_base(con, "events")
    params = {"path": path, "eid": evidence_id, "parser": parser, "base": base}
    n = _insert_events(con, params, fix) if groups else 0
    if ndet:
        dbase = _id_base(con, "detections")
        nd = _insert_detections(con, {**params, "dbase": dbase}, fix)
        _advance_seq(con, "detections", dbase + nd)
    _advance_seq(con, "events", base + n)
    con.execute("DROP TABLE IF EXISTS _cat")
    con.execute("DROP TABLE IF EXISTS _fix")
    return n


def _delete(con, evidence_id: str, parser: str) -> None:
    con.execute("""DELETE FROM entity_events WHERE event_id IN
                   (SELECT id FROM events WHERE evidence_id = ? AND parser = ?)""", [evidence_id, parser])
    con.execute("DELETE FROM events WHERE evidence_id = ? AND parser = ?", [evidence_id, parser])
    con.execute("DELETE FROM detections WHERE evidence_id = ? AND parser = ?", [evidence_id, parser])


def _rollback(con) -> None:
    try:
        con.execute("ROLLBACK")
    except Exception:  # noqa: BLE001 - the original error is the one to report
        pass


class LoadCancelled(Exception):
    """A load was abandoned (the run is stopping); its transaction is rolled back."""


class _Guarded:
    """The connection, checking ``cancel()`` before every statement (raises LoadCancelled)."""

    def __init__(self, con, cancel):
        self._con, self._cancel = con, cancel

    def check(self) -> None:
        if self._cancel():
            raise LoadCancelled("load abandoned: the pipeline is stopping")

    def execute(self, *a, **k):
        self.check()
        return self._con.execute(*a, **k)

    def executemany(self, *a, **k):
        self.check()
        return self._con.executemany(*a, **k)


def _check(con) -> None:
    if isinstance(con, _Guarded):
        con.check()


def load_rows(con: duckdb.DuckDBPyConnection, rows_file: Path, evidence_id: str,
              parser: str, stats: dict | None = None, settings=None, tmp_dir=None) -> int:
    """Insert events (and detections) from ``rows_file``; return events inserted.

    Malformed lines (bad JSON, non-objects, unknown/missing ``kind``) are skipped and counted in
    ``stats["skipped"]`` if a dict is passed. ``category``/``family`` come from
    ``categorise(artifact, settings)`` (default maps when ``settings`` is None). ``parser`` is the
    rows' key in the store (the step id in the pipeline). ``tmp_dir``: where the rare rows that need
    Python formatting are spooled (default: the system temp folder)."""
    return replace_rows(con, rows_file, evidence_id, parser, stats, settings, tmp_dir, delete=False)


def replace_rows(con: duckdb.DuckDBPyConnection, rows_file: Path | None, evidence_id: str,
                 parser: str, stats: dict | None = None, settings=None, tmp_dir=None,
                 delete: bool = True, cancel=None) -> int:
    """One transaction: remove the key's old rows (``delete``) and load ``rows_file`` (None: only
    remove). Returns events inserted; rolls everything back on any error. ``cancel``: a callable
    checked before every statement (and the COMMIT); when it returns true the load raises
    ``LoadCancelled`` and nothing is committed. ``stats`` gets ``skipped`` (malformed lines) and
    ``surrogates`` (lines skipped for an unpaired surrogate escape)."""
    nlines = sur = 0
    if rows_file is not None:
        rows_file = Path(rows_file)
        nlines, sur = _count_lines(rows_file)  # also raises early when the file is missing
    c = _Guarded(con, cancel) if cancel is not None else con
    c.execute("BEGIN")
    try:
        if delete:
            _delete(c, evidence_id, parser)
        n = _insert(c, rows_file, evidence_id, parser, settings, tmp_dir) if rows_file is not None else 0
        c.execute("COMMIT")
    except BaseException:
        _rollback(con)
        raise
    if stats is not None:
        stats["skipped"] = nlines - n
        stats["surrogates"] = min(sur, nlines - n)
    return n


def delete_rows(con: duckdb.DuckDBPyConnection, evidence_id: str, parser: str) -> None:
    """Remove one step's events, detections and entity links (before a reload)."""
    con.execute("BEGIN")
    try:
        _delete(con, evidence_id, parser)
        con.execute("COMMIT")
    except BaseException:
        _rollback(con)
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
        _rollback(con)
        raise


# --- loader thread ---------------------------------------------------------------------------

_THREAD_BYTES = 64 * 2**20  # read_json takes a 32 MiB buffer per thread; leave as much to work in


def _threads_for(memory_limit) -> int | None:
    """Fewer DuckDB threads when the memory limit is small (each scanning thread holds a read
    buffer), else None (keep DuckDB's default). Only a lower count than the default is returned."""
    try:
        size = memory_limit_bytes(memory_limit)
    except ValueError:
        return None
    if size is None:  # a percentage of RAM
        return None
    cpus = os.cpu_count() or 1
    want = max(1, int(size // _THREAD_BYTES))
    return want if want < cpus else None


@dataclass
class LoadResult:
    """Outcome of one ``RowLoader.submit``: events inserted, malformed lines skipped (and how many
    of them for an unpaired surrogate escape), or the error."""
    key: tuple
    token: object = None
    rows: int = 0
    skipped: int = 0
    error: str | None = None
    surrogates: int = 0


@dataclass
class _Job:
    key: tuple
    rows_file: Path | None
    token: object


class RowLoader:
    """Applies step loads on a thread of its own, in ``(evidence_id, step_id)`` order (see the
    module docstring). ``keys``: every step planned in this run that will finish (submit or release).

    ``submit(key, rows_file)`` replaces the key's rows (``rows_file`` None: only removes them);
    ``release(key)`` marks a step finished with nothing to load. Results come back through
    ``get``/``poll`` as ``LoadResult``s (one per submit, never for a release; a submit replaced by
    a newer one of the same key while still waiting gets an error result "superseded").
    ``close()`` stops the thread after everything handed over so far (loads still waiting for an
    earlier step are then applied in key order); ``close(abandon=True)`` cancels the running load
    (rolled back) and drops the rest.

    ``db_path``: the case database; the thread then owns a connection of its own, so ``con`` may
    be closed while it still runs. ``setup_errors`` lists settings DuckDB refused (they are skipped:
    a bad limit never stops the run)."""

    def __init__(self, con: duckdb.DuckDBPyConnection, keys, settings=None, tmp_dir=None,
                 memory_limit: str | None = None, db_path=None):
        self._settings = settings
        self._tmp = Path(tmp_dir) if tmp_dir else None
        self.setup_errors: list[str] = []
        memory_limit = memory_limit or getattr(settings, "loader_memory_limit", None)
        self._con = None
        if db_path is not None:
            try:
                self._con = duckdb.connect(str(db_path))
            except Exception as e:  # noqa: BLE001 - fall back to a cursor of the caller's connection
                self.setup_errors.append(f"own connection: {type(e).__name__}: {e}")
        if self._con is None:
            self._con = con.cursor()
        try:
            self._con.execute("SET TimeZone = 'UTC'")
        except BaseException:
            self._con.close()
            raise
        if memory_limit:
            self._setting("memory_limit", str(memory_limit))
            threads = _threads_for(memory_limit)
            if threads is not None:
                self._setting("threads", threads)
        if self._tmp is not None:
            try:
                self._tmp.mkdir(parents=True, exist_ok=True)
                self._setting("temp_directory", str(self._tmp))
            except OSError as e:
                self.setup_errors.append(f"temp_directory: {type(e).__name__}: {e}")
        self._order = sorted(set(keys))
        self._index = {k: i for i, k in enumerate(self._order)}
        self._pos = 0
        self._finished: set = set()
        self._waiting: dict[tuple, list[_Job]] = {}
        self._jobs: queue.Queue = queue.Queue()
        self._results: queue.Queue = queue.Queue()
        self._abandon = threading.Event()
        self._thread = threading.Thread(target=self._run, name="dfir-loader", daemon=True)
        self._thread.start()

    def _setting(self, name: str, value) -> None:
        try:
            self._con.execute(f"SET {name} = ?", [value])
        except Exception as e:  # noqa: BLE001 - keep DuckDB's default, never stop the run
            self.setup_errors.append(f"{name} = {value!r} refused: {type(e).__name__}: {e}")

    # -- caller side --
    def submit(self, key: tuple, rows_file: Path | None, token=None) -> None:
        self._jobs.put(("load", tuple(key), _Job(tuple(key), rows_file, token)))

    def release(self, key: tuple) -> None:
        self._jobs.put(("release", tuple(key), None))

    def get(self, timeout: float | None = None) -> LoadResult | None:
        try:
            return self._results.get(timeout=timeout)
        except queue.Empty:
            return None

    def poll(self) -> list[LoadResult]:
        out = []
        while True:
            try:
                out.append(self._results.get_nowait())
            except queue.Empty:
                return out

    @property
    def alive(self) -> bool:
        return self._thread.is_alive()

    def close(self, abandon: bool = False, timeout: float | None = 60) -> None:
        """Stop the thread. Normal close waits for it. ``abandon``: cancel and keep re-sending
        DuckDB ``interrupt()`` (one sent between two queries is lost) until the thread has ended
        or ``timeout`` s passed; after that the daemon thread is left to end on its own (it owns
        its connection when ``db_path`` was given, so the caller may close theirs)."""
        if abandon:
            self._abandon.set()
        self._jobs.put(None)
        if not abandon:
            self._thread.join()
            return
        end = None if timeout is None else time.monotonic() + timeout
        while self._thread.is_alive():
            try:
                self._con.interrupt()
            except Exception:  # noqa: BLE001
                pass
            self._thread.join(0.05)
            if end is not None and time.monotonic() >= end:
                break

    # -- loader thread --
    def _run(self) -> None:
        try:
            while not self._abandon.is_set():
                msg = self._jobs.get()
                if msg is None:
                    break
                kind, key, job = msg
                self._finished.add(key)
                if job is not None:
                    i = self._index.get(key)
                    if i is None or i < self._pos:  # unplanned, or its slot has already passed
                        self._apply(job)
                    else:  # a newer submit of the step replaces its load still waiting
                        for old in self._waiting.pop(key, []):
                            self._results.put(LoadResult(old.key, old.token,
                                                         error="superseded by a newer load of the step"))
                        self._waiting[key] = [job]
                self._advance()
            if not self._abandon.is_set():  # drain: whatever still waits, in key order
                for key in sorted(self._waiting):
                    for job in self._waiting.pop(key):
                        if self._abandon.is_set():
                            return
                        self._apply(job)
        finally:
            try:
                self._con.close()
            except Exception:  # noqa: BLE001
                pass

    def _advance(self) -> None:
        while self._pos < len(self._order) and self._order[self._pos] in self._finished:
            for job in self._waiting.pop(self._order[self._pos], []):
                if self._abandon.is_set():
                    return
                self._apply(job)
            self._pos += 1

    def _apply(self, job: _Job) -> None:
        if self._abandon.is_set():
            return
        stats: dict = {}
        try:
            n = replace_rows(self._con, job.rows_file, job.key[0], job.key[1], stats,
                             settings=self._settings, tmp_dir=self._tmp, cancel=self._abandon.is_set)
            res = LoadResult(job.key, job.token, n, int(stats.get("skipped", 0)),
                             surrogates=int(stats.get("surrogates", 0)))
        except BaseException as e:  # noqa: BLE001 - a failed load fails its step, never the thread
            res = LoadResult(job.key, job.token, error=f"{type(e).__name__}: {e}")
        if not self._abandon.is_set():
            self._results.put(res)
