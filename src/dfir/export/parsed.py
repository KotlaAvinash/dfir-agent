"""CSV exports of the case store for the case folder (spec Plan D, design 4.3 / 11.1).

``categorise`` maps an artifact name to (category, family); ``export_parsed`` writes
``03_parsed/<label>/<category>/<artifact>.csv``, ``export_detections`` writes
``04_detections/<label>/<parser>.csv``, ``export_timeline`` writes ``05_timeline/`` (the
super-timeline and one file per host) and ``write_parsed_index`` lists the 03_parsed files.

Every CSV is UTF-8 with a BOM (opens correctly in Excel). The ``03_parsed`` files keep the raw
values exactly as parsed (evidence must not be altered); the other CSVs (04_detections,
05_timeline, ``_index.csv``) and the report CSVs go through ``_csv_safe`` (formula injection).
Results are streamed in ``_BATCH``-row chunks and each file is written as
``<name>.tmp`` then ``os.replace``d, so a failure never leaves a partial ``.csv`` behind.
"""
from __future__ import annotations

import csv
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from dfir.activity import OutputFile, describe_file
from dfir.case import Case
from dfir.intake.manifest import Manifest
from dfir.pathsafe import RESERVED
from dfir.report.markdown import _csv_safe
from dfir.settings import DEFAULT_ARTIFACT_CATEGORIES, DEFAULT_CATEGORY_FAMILIES, Settings

_BATCH = 10_000
MAX_EXTRA_COLUMNS = 200
_FIXED = ["ts_utc", "host", "user", "event_type", "process", "pid", "parent_process", "src_ip",
          "dst_ip", "object_path", "action", "message"]
_TS = "strftime({c} AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ')"
_UNSAFE = re.compile(r"[^A-Za-z0-9._ -]+")
_RESERVED = RESERVED


def categorise(artifact: str | None, settings: Settings | None = None) -> tuple[str, str]:
    """(category, family) for an artifact name: longest key that equals the name or is a
    ``.``-separated prefix of it; unknown artifacts are ``other``."""
    cats = settings.artifact_categories if settings else DEFAULT_ARTIFACT_CATEGORIES
    fams = settings.category_families if settings else DEFAULT_CATEGORY_FAMILIES
    name = (artifact or "").strip().lower()
    best = ""
    for key in cats:
        k = key.lower()
        if (name == k or name.startswith(k + ".")) and len(k) > len(best):
            best = k
    if best:
        category = next(v for key, v in cats.items() if key.lower() == best)
    else:  # a log source's artifact is its profile name: use the profile's category
        category = _profile_categories(getattr(settings, "log_profiles_dir", None)).get(name, "other")
    return category, fams.get(category, "other")


_PROFILE_CATS: dict[tuple, dict[str, str]] = {}


def _profile_categories(user_dir) -> dict[str, str]:
    """{lower-cased profile name: category} for the built-in profiles plus ``user_dir``'s; cached
    until a profile file in ``user_dir`` changes."""
    stamp: tuple = (str(user_dir),)
    try:
        if user_dir is not None and Path(user_dir).is_dir():
            stamp += tuple((p.name, p.stat().st_mtime_ns, p.stat().st_size)
                           for p in sorted(Path(user_dir).iterdir()) if p.suffix.lower() in (".yaml", ".yml"))
    except OSError:
        pass
    got = _PROFILE_CATS.get(stamp)
    if got is None:
        try:
            from dfir.logs.profiles import load_profiles
            got = {n.lower(): p.category for n, p in load_profiles(user_dir).by_name.items()}
        except Exception:  # noqa: BLE001 - categorising must never fail an export
            got = {}
        _PROFILE_CATS.clear()  # one live entry is enough
        _PROFILE_CATS[stamp] = got
    return got


def _safe(name: object, fallback: str = "unknown") -> str:
    s = _UNSAFE.sub("_", str(name if name is not None else "")).strip(" ._")[:80]
    if not s:
        return fallback
    return "_" + s if s.lower().split(".")[0] in _RESERVED else s


def _unique(taken: set[str], name: str, ext: str = ".csv") -> str:
    cand, n = name + ext, 1
    while cand.lower() in taken:
        n += 1
        cand = f"{name}_{n}{ext}"
    taken.add(cand.lower())
    return cand


def _label(manifest: Manifest, evidence_id: str) -> str:
    try:
        return manifest.get(evidence_id).label or evidence_id
    except KeyError:
        return evidence_id


class _AtomicCsv:
    """A BOM'd CSV written to ``<name>.tmp``; ``commit`` renames it into place, ``abort`` removes it."""

    def __init__(self, path: Path, header: list[str], safe: bool = True):
        """``safe``: formula-escape every cell (``_csv_safe``); False writes the values as they are."""
        self.path = Path(path)
        self._esc = _csv_safe if safe else (lambda v: v)
        self.tmp = self.path.with_name(self.path.name + ".tmp")
        self.rows = 0
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.tmp, "w", encoding="utf-8-sig", newline="")
        self._w = csv.writer(self._fh)
        self._w.writerow([self._esc(h) for h in header])

    def write(self, cells) -> None:
        self._w.writerow([self._esc(c) for c in cells])
        self.rows += 1

    def close(self) -> None:
        """Stop writing (frees the handle); ``commit``/``abort`` still work afterwards."""
        self._fh.close()

    def commit(self) -> OutputFile:
        self._fh.close()
        os.replace(self.tmp, self.path)
        return describe_file(self.path, "csv", rows=self.rows)

    def abort(self) -> None:
        try:
            self._fh.close()
        finally:
            self.tmp.unlink(missing_ok=True)


@dataclass
class ParsedFile(OutputFile):
    """An OutputFile of 03_parsed that also knows where it came from (for ``_index.csv``)."""
    evidence_id: str = ""
    label: str = ""
    category: str = ""
    artifact: str = ""
    tool: str = ""

    def to_dict(self) -> dict:
        d = OutputFile.to_dict(self)
        for k in ("evidence_id", "label", "category", "artifact", "tool"):
            d.pop(k, None)
        return d


def _backfill_categories(con, settings: Settings) -> None:
    """Events loaded before the category columns existed get them from the current settings."""
    arts = [r[0] for r in con.execute(
        "SELECT DISTINCT artifact FROM events WHERE category IS NULL").fetchall()]
    for a in arts:
        cat, fam = categorise(a, settings)
        con.execute("UPDATE events SET category = ?, family = ? "
                    "WHERE category IS NULL AND artifact IS NOT DISTINCT FROM ?", [cat, fam, a])


def _cell(v) -> object:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return v


def _extra_columns(con) -> dict[str, tuple[list[str], bool]]:
    """Per channel of ``_x``: extra keys in first-seen (lowest event id) order, and whether
    non-object extras exist.  One scan for all channels."""
    out: dict[str, tuple[list[str], bool]] = {}
    for chan, k in con.execute(
            """SELECT chan, k FROM (SELECT chan, id, unnest(json_keys(
                   CASE WHEN json_type(extra) = 'OBJECT' THEN extra END)) AS k FROM _x)
               GROUP BY chan, k ORDER BY chan, min(id), k""").fetchall():
        out.setdefault(chan, ([], False))[0].append(k)
    for (chan,) in con.execute("SELECT DISTINCT chan FROM _x WHERE extra IS NOT NULL "
                               "AND json_type(extra) <> 'OBJECT'").fetchall():
        keys, _ = out.get(chan, ([], False))
        out[chan] = (keys, True)
    return out


def _write_group(con, path: Path, chan: str, keys: list[str], odd: bool) -> OutputFile:
    shown, rest = keys[:MAX_EXTRA_COLUMNS], keys[MAX_EXTRA_COLUMNS:]
    taken = set(_FIXED) | {"extra", "raw_ref", "source_file"}
    names: list[str] = []
    for k in shown:
        n = k if k not in taken else f"extra_{k}"
        while n in taken:
            n += "_"
        taken.add(n)
        names.append(n)
    has_extra = bool(rest) or odd
    header = [*_FIXED, *names, *(["extra"] if has_extra else []), "raw_ref", "source_file"]
    out = _AtomicCsv(path, header, safe=False)  # 03_parsed keeps the raw values (see the module doc)
    try:
        cur = con.execute(
            f"""SELECT {_TS.format(c='ts_utc')}, host, user, event_type, process, pid, parent_process,
                       src_ip, dst_ip, object_path, action, message, extra::VARCHAR, raw_ref, source_file
                FROM _x WHERE chan = ? ORDER BY ts_utc NULLS LAST, id""", [chan])
        while batch := cur.fetchmany(_BATCH):
            for r in batch:
                fixed, extra_txt, tail = list(r[:12]), r[12], list(r[13:])
                try:
                    obj = json.loads(extra_txt) if extra_txt else None
                except ValueError:
                    obj = extra_txt
                d = obj if isinstance(obj, dict) else {}
                cells = [*(_cell(v) for v in fixed), *(_cell(d.get(k)) for k in shown)]
                if has_extra:
                    left = {k: v for k, v in d.items() if k not in shown}
                    cells.append(json.dumps(left, ensure_ascii=False) if left
                                 else (_cell(obj) if obj is not None and not isinstance(obj, dict) else ""))
                out.write([*cells, *(_cell(v) for v in tail)])
    except BaseException:
        out.abort()
        raise
    return out.commit()


def export_parsed(con, case: Case, manifest: Manifest, settings: Settings,
                  on_file: Callable[[OutputFile], None] | None = None) -> list[OutputFile]:
    """One CSV per (evidence, category, artifact); ``evtx`` is split per channel.

    Events that back a detection (Hayabusa) go to 04_detections only.  ``on_file`` is called
    with each CSV right after it is committed, so a later failure never leaves it undeclared.
    """
    _backfill_categories(con, settings)
    chan = "CASE WHEN artifact = 'evtx' THEN coalesce(json_extract_string(extra, '$.Channel'), '') ELSE '' END"
    pairs = con.execute("""
        SELECT evidence_id, coalesce(category, 'other'), artifact FROM events
        WHERE id NOT IN (SELECT e FROM (SELECT unnest(event_ids) AS e FROM detections) WHERE e IS NOT NULL)
        GROUP BY ALL ORDER BY 1, 2, 3""").fetchall()
    results: list[OutputFile] = []
    taken: dict[Path, set[str]] = {}
    try:
        for evidence_id, category, artifact in pairs:
            # the artifact's rows once, with the channel computed once and sorted by it (zonemaps
            # then keep every per-channel read to its own rows)
            con.execute(f"""CREATE OR REPLACE TEMP TABLE _x AS
                SELECT *, {chan} AS chan FROM events
                WHERE evidence_id = ? AND coalesce(category, 'other') = ? AND artifact IS NOT DISTINCT FROM ?
                  AND id NOT IN (SELECT e FROM (SELECT unnest(event_ids) AS e FROM detections) WHERE e IS NOT NULL)
                ORDER BY chan, ts_utc NULLS LAST, id""", [evidence_id, category, artifact])
            keys = _extra_columns(con)
            tools = (con.execute("SELECT string_agg(DISTINCT parser, ',') FROM _x").fetchone()[0]) or ""
            label = _label(manifest, evidence_id)
            folder = case.parsed_dir / _safe(label) / _safe(category, "other")
            for (channel,) in con.execute("SELECT DISTINCT chan FROM _x ORDER BY 1").fetchall():
                stem = ("evtx_" + _safe(channel)) if artifact == "evtx" else _safe(artifact)
                path = folder / _unique(taken.setdefault(folder, set()), stem)
                k, odd = keys.get(channel, ([], False))
                of = _write_group(con, path, channel, k, odd)
                pf = ParsedFile(**{**of.__dict__, "evidence_id": evidence_id, "label": label,
                                   "category": category, "artifact": artifact or "unknown",
                                   "tool": tools})
                results.append(pf)
                if on_file:
                    on_file(pf)
    finally:
        con.execute("DROP TABLE IF EXISTS _x")
    return results


def export_detections(con, case: Case, manifest: Manifest,
                      on_file: Callable[[OutputFile], None] | None = None) -> list[OutputFile]:
    """``04_detections/<label>/<parser>.csv``: each detection with its event's time, host, message."""
    groups = con.execute("SELECT DISTINCT evidence_id, parser FROM detections ORDER BY 1, 2").fetchall()
    results: list[OutputFile] = []
    for evidence_id, parser in groups:
        path = case.detections_dir / _safe(_label(manifest, evidence_id)) / (_safe(parser) + ".csv")
        out = _AtomicCsv(path, ["rule", "severity", "mitre", "ts", "host", "message", "raw_ref"])
        try:
            cur = con.execute(
                f"""SELECT d.rule_name, d.severity, array_to_string(d.mitre, ';'),
                           {_TS.format(c='e.ts_utc')}, e.host, e.message, e.raw_ref
                    FROM detections d LEFT JOIN events e ON e.id = d.event_ids[1]
                    WHERE d.evidence_id = ? AND d.parser = ?
                    ORDER BY e.ts_utc NULLS LAST, d.id""", [evidence_id, parser])
            while batch := cur.fetchmany(_BATCH):
                for r in batch:
                    out.write([_cell(v) for v in r])
        except BaseException:
            out.abort()
            raise
        of = out.commit()
        results.append(of)
        if on_file:
            on_file(of)
    return results


_TL_HEADER = ["ts_utc", "label", "host", "category", "artifact", "event_type", "user", "process",
              "message", "raw_ref", "source_file"]


def export_timeline(con, case: Case, manifest: Manifest,
                    on_file: Callable[[OutputFile], None] | None = None) -> list[OutputFile]:
    """``05_timeline/super-timeline.csv`` (every event with a timestamp) and ``by-host/<host>.csv``.
    Events that back a detection (Hayabusa) are left out, as in 03_parsed: 04_detections has them.

    All files are written as ``.tmp`` first and renamed together at the end; if a rename fails the
    not-yet-renamed files are aborted (tmp removed) and the renamed ones were already reported
    through ``on_file``.
    """
    con.execute("CREATE OR REPLACE TEMP TABLE _lbl(evidence_id VARCHAR, label VARCHAR)")
    con.executemany("INSERT INTO _lbl VALUES (?, ?)",
                    [(i.evidence_id, i.label or i.evidence_id) for i in manifest.items])
    outs: list[_AtomicCsv] = []
    results: list[OutputFile] = []
    try:
        main = _AtomicCsv(case.timeline_dir / "super-timeline.csv", _TL_HEADER)
        outs.append(main)
        taken: set[str] = set()
        sel = f"""SELECT {_TS.format(c='e.ts_utc')}, coalesce(l.label, e.evidence_id), e.host,
                       coalesce(e.category, 'other'), e.artifact, e.event_type, e.user, e.process,
                       e.message, e.raw_ref, e.source_file
                FROM events e LEFT JOIN _lbl l ON l.evidence_id = e.evidence_id
                WHERE e.ts_utc IS NOT NULL
                  AND e.id NOT IN (SELECT d FROM (SELECT unnest(event_ids) AS d FROM detections)
                                   WHERE d IS NOT NULL)
                ORDER BY """
        cur = con.execute(sel + "e.ts_utc, e.id")
        while batch := cur.fetchmany(_BATCH):
            for r in batch:
                main.write([_cell(v) for v in r])
        main.close()
        # by-host files in a second pass ordered by host: only one handle is ever open
        cur = con.execute(sel + "coalesce(e.host, ''), e.ts_utc, e.id")
        cur_host: str | None = None
        w: _AtomicCsv | None = None
        while batch := cur.fetchmany(_BATCH):
            for r in batch:
                host = r[2] or ""
                if w is None or host != cur_host:
                    if w is not None:
                        w.close()
                    name = _unique(taken, _safe(host))
                    w = _AtomicCsv(case.timeline_dir / "by-host" / name, _TL_HEADER)
                    outs.append(w)
                    cur_host = host
                w.write([_cell(v) for v in r])
        if w is not None:
            w.close()
        for o in outs:
            of = o.commit()
            results.append(of)
            if on_file:
                on_file(of)
    except BaseException:
        for o in outs:  # committed ones have no tmp left; abort() is then a no-op
            o.abort()
        raise
    finally:
        con.execute("DROP TABLE IF EXISTS _lbl")
    return results


def write_parsed_index(case: Case, files: list[OutputFile]) -> OutputFile:
    """``03_parsed/_index.csv``: one line per parsed CSV with its source, size in rows and hash."""
    out = _AtomicCsv(case.parsed_dir / "_index.csv",
                     ["evidence_id", "label", "category", "artifact", "path", "rows", "sha256", "md5", "tool"])
    try:
        for f in files:
            rel = Path(f.path).relative_to(case.parsed_dir.resolve()).as_posix()
            out.write([getattr(f, "evidence_id", ""), getattr(f, "label", ""), getattr(f, "category", ""),
                       getattr(f, "artifact", ""), rel, f.rows, f.sha256, f.md5 or "", getattr(f, "tool", "")])
    except BaseException:
        out.abort()
        raise
    return out.commit()


RAW_TOOL_DIRS = ("ez", "tools")  # 03_parsed/<label>/<these>/: raw tool output written by the steps


def _raw_tool_output(p: Path, parsed_dir: Path) -> bool:
    """Is ``p`` under ``03_parsed/<label>/ez/`` or ``03_parsed/<label>/tools/``? (A step's raw tool
    CSVs: evidence the export did not write and must never prune.)"""
    try:
        parts = p.relative_to(parsed_dir).parts
    except ValueError:
        return False
    return len(parts) >= 3 and parts[1].lower() in RAW_TOOL_DIRS


def prune_stale_exports(case: Case, written: list[OutputFile]) -> list[str]:
    """Delete every ``*.csv`` under 03_parsed, 04_detections and 05_timeline that this run did not
    write (an artifact, channel, host or detection source that is gone). The raw tool output under
    ``03_parsed/<label>/ez/`` and ``03_parsed/<label>/tools/`` is never touched. Returns the removed
    paths; a file that cannot be removed is left and reported as ``"<path> (not removed: <error>)"``."""
    import stat
    keep = {os.path.normcase(str(Path(f.path).resolve())) for f in written}
    removed: list[str] = []
    for base in (case.parsed_dir, case.detections_dir, case.timeline_dir):
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.csv")):
            if base == case.parsed_dir and _raw_tool_output(p, base):
                continue
            if os.path.normcase(str(p.resolve())) in keep:
                continue
            try:
                os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
                p.unlink()
                removed.append(str(p))
            except OSError as e:
                removed.append(f"{p} (not removed: {type(e).__name__}: {e})")
        for d in sorted((x for x in base.rglob("*") if x.is_dir()), reverse=True):
            if base == case.parsed_dir and (_raw_tool_output(d, base)
                                            or _raw_tool_output(d / "x", base)):
                continue  # the raw tool folders are the steps' to manage
            try:
                d.rmdir()  # empty leftovers only
            except OSError:
                pass
    return removed
