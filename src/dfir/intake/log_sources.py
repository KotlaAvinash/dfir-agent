"""Stable log sources: loose log files grouped into one evidence item per source.

``build_manifest`` still makes one item per file; :func:`apply_log_sources` then replaces the
per-file items of log kinds with log-source items (``kind = "log_source"``):

- identified / tentative files: grouped by (winning profile, input-relative top-level folder) for
  ``per_folder`` profiles and (profile, file) for ``per_file`` profiles;
- unknown files: by (generic profile, the folder they sit in, header signature);
- loose EVTX: profile ``windows_evtx`` per top-level folder; FTK file listings: ``ftk_listing``
  per file.

Stability across runs (Review Focus 1): a file that is already a member of a source stays in it
(the profile stored at first intake, or from an answer, is kept even if re-scoring now picks
another); any other file joins the previous source with the same ``source_key`` (sources are
never matched by their path), or a previous source of the same folder whose stored profile still
fits it. A new member marks the source changed (re-hashed, rows deleted and re-parsed once).
A Plan D item (one per file) whose file is now a member becomes ``status="merged"``; the caller
deletes its rows so the source's parse is the only copy.

Input-relative paths are ``<input label>/<path below it>``, taken against the case's evidence
inputs in the order they were first given (stable when a parent folder is added later); the input
label is the input's name, made unique in the case by order of first appearance (``Logs``,
``Logs-2`` for ``WS01\\Logs`` and ``DC01\\Logs``), so equal folder names never share a source;
files unpacked from an archive use ``<archive's input-relative path>/<path in archive>``.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

import yaml

from dfir.intake.identify import _line_has_time
from dfir.intake.labels import make_label
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.pathsafe import fs_key
from dfir.logs.profiles import Profile, Profiles, norm_path
from dfir.logs.score import TENTATIVE, LogId, identify_log, score_file
from dfir.logs.timeparse import _resolve_tz

LOG_KINDS = ("text_log", "evtx", "ftk_listing", "cloudtrail_json")
SOURCE_KIND = "log_source"
EVTX_PROFILE = "windows_evtx"
FTK_PROFILE = "ftk_listing"
YEAR_MIN, YEAR_MAX = 1990, 2100
_HEAD = 65536


# ---- hints ------------------------------------------------------------------------------------


@dataclass
class Hints:
    """``SUBSTRING -> value`` maps (case-insensitive, ``\\`` -> ``/``, longest match wins)."""
    profiles: dict[str, str] = field(default_factory=dict)
    timezones: dict[str, str] = field(default_factory=dict)
    years: dict[str, int] = field(default_factory=dict)

    def merged(self, over: "Hints") -> "Hints":
        """``over`` wins for the same (normalised) substring."""
        def mix(a: dict, b: dict) -> dict:
            keys = {norm_path(k) for k in b}
            return {**{k: v for k, v in a.items() if norm_path(k) not in keys}, **b}
        return Hints(mix(self.profiles, over.profiles), mix(self.timezones, over.timezones),
                     mix(self.years, over.years))


def check_tz(value: str) -> str:
    """``UTC``, ``+-HH:MM`` or an IANA name; raises ValueError."""
    v = str(value).strip()
    if not v:
        raise ValueError("empty timezone")
    _resolve_tz(v)
    return v


def check_year(value) -> int:
    try:
        y = int(str(value).strip())
    except ValueError:
        raise ValueError(f"year {value!r} is not a number") from None
    if not YEAR_MIN <= y <= YEAR_MAX:
        raise ValueError(f"year {y} is outside {YEAR_MIN}-{YEAR_MAX}")
    return y


def parse_hint_flags(values) -> dict[str, str]:
    """``["SUBSTRING=VALUE", ...]`` -> dict (split at the last ``=``); raises ValueError."""
    out: dict[str, str] = {}
    for raw in values or []:
        key, sep, val = str(raw).rpartition("=")
        if not sep or not key.strip() or not val.strip():
            raise ValueError(f"{raw!r}: expected SUBSTRING=VALUE")
        out[key.strip()] = val.strip()
    return out


def load_log_hints(path: Path) -> tuple[Hints, list[str]]:
    """``config/log_hints.yaml`` (``profiles`` / ``timezones`` / ``years`` maps). Never raises:
    a bad entry is skipped and reported."""
    path = Path(path)
    if not path.is_file():
        return Hints(), []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        return Hints(), [f"{path.name}: {type(e).__name__}: {e}"]
    if not isinstance(data, dict):
        return Hints(), [f"{path.name}: must be a mapping with profiles / timezones / years"]
    hints, errors = Hints(), []
    checks = {"profiles": (hints.profiles, lambda v: str(v)), "timezones": (hints.timezones, check_tz),
              "years": (hints.years, check_year)}
    for section, (target, check) in checks.items():
        sec = data.get(section)
        if sec is None:
            continue
        if not isinstance(sec, dict):
            errors.append(f"{path.name}: {section} must be a mapping SUBSTRING: VALUE")
            continue
        for k, v in sec.items():
            try:
                if not str(k).strip() or v is None or not str(v).strip():
                    raise ValueError("empty substring or value")
                target[str(k)] = check(v)
            except ValueError as e:
                errors.append(f"{path.name}: {section}.{k}: {e}")
    return hints, errors


def parse_context(prof: Profile | None, tz: str | None, year: int | None) -> tuple:
    """The timezone / year a parse actually depends on: the timezone only matters for profiles whose
    timestamps are naive, the year only for year-less ones (rfc3164). Anything else is ``None``,
    so changing an irrelevant hint never re-parses a source."""
    return ((tz or "") if prof is not None and prof.naive_ts else None,
            (year or "") if prof is not None and prof.ts_spec == "rfc3164" else None)


def match_longest(hints: Mapping[str, object], texts: list[str]):
    """Value of the longest hint substring found in any of ``texts``."""
    best, best_len = None, 0
    cands = [norm_path(t) for t in texts if t]
    for key, value in (hints or {}).items():
        k = norm_path(str(key))
        if k and len(k) > best_len and any(k in t for t in cands):
            best, best_len = value, len(k)
    return best


# ---- files and grouping -----------------------------------------------------------------------


@dataclass
class LogFile:
    item: EvidenceItem  # the per-file item from build_manifest
    path: Path
    rel: str  # input-relative path (hints, keys)
    group_rel: str  # input-relative top-level folder (or the file for a file input)
    group_dir: Path
    folder_rel: str  # the folder the file sits in (unknown files)
    folder_dir: Path
    enc: str | None = None
    gz: bool = False
    error: str | None = None


@dataclass
class LogSource:
    source_key: str
    profile: str
    path: Path
    group_rel: str
    prev: EvidenceItem | None = None
    files: list[LogFile] = field(default_factory=list)
    lids: list[LogId] = field(default_factory=list)


_norm = fs_key


def root_labels(roots: list[Path]) -> list[tuple[Path, str]]:
    """Each distinct input root with a label unique in the case: its name, then ``name-2`` …
    by order of first appearance. Roots come from case.json ``evidence_inputs`` (which only
    grows, in order), so a root keeps its label on every later run."""
    out: list[tuple[Path, str]] = []
    seen_roots: set[str] = set()
    used: set[str] = set()
    for root in roots:
        k = fs_key(root)
        if k in seen_roots:
            continue
        seen_roots.add(k)
        base = root.name or root.drive.rstrip(":") or "root"
        label, n = base, 1
        while label.lower() in used:
            n += 1
            label = f"{base}-{n}"
        used.add(label.lower())
        out.append((root, label))
    return out


def _locate(it: EvidenceItem, roots: list[tuple[Path, str]], archives: dict[str, EvidenceItem]):
    """(rel, group_rel, group_dir, folder_rel, folder_dir) of a per-file item."""
    path = Path(it.path).resolve()
    pia = next((n.partition(":")[2] for n in it.notes if n.startswith("path_in_archive:")), None)
    arc = archives.get(it.parent_evidence or "")
    if pia and arc is not None:
        arel = _locate(arc, roots, {})[0]
        parts = [p for p in pia.split("/") if p]
        dest = path
        for _ in parts:
            dest = dest.parent
        rel = "/".join([arel, *parts])
        if len(parts) > 1:
            return rel, f"{arel}/{parts[0]}", dest / parts[0], rel.rpartition("/")[0], path.parent
        return rel, arel, dest, arel, dest
    for root, label in roots:
        if path == root:  # a file given as input: it is its own group
            return label, label, path, label, path
        try:
            parts = path.relative_to(root).parts
        except ValueError:
            continue
        rel = "/".join([label, *parts])
        if len(parts) > 1:
            return rel, f"{label}/{parts[0]}", root / parts[0], rel.rpartition("/")[0], path.parent
        return rel, label, root, label, root
    return path.name, path.name, path, path.name, path


def _enc_gz(it: EvidenceItem) -> tuple[str | None, bool]:
    enc = next((n.partition(":")[2] for n in it.notes if n.startswith("encoding:")), None)
    return enc, "gzip" in it.notes


def _first_line(lf: LogFile) -> str:
    try:
        with (gzip.open(lf.path, "rb") if lf.gz else open(lf.path, "rb")) as f:
            head = f.read(_HEAD)
    except (OSError, EOFError, zlib.error):
        return ""
    text = head.decode(lf.enc or "utf-8", errors="replace").lstrip("﻿")
    return next((ln.strip() for ln in text.splitlines() if ln.strip()), "")


def _shape(s: str) -> str:
    out = []
    for c in s[:40]:
        k = "a" if c.isalpha() else "9" if c.isdigit() else "_" if c.isspace() else c
        if not out or out[-1] != k or k not in "a9_":
            out.append(k)
    return "".join(out)


_NUMBERISH = re.compile(r"[-+]?[\d.,:/-]*\d[\d.,:/-]*[a-z]{0,2}", re.IGNORECASE)  # 12, 3.5, 10kb


def _looks_like_header(fields: list[str]) -> bool:
    """Field names only: no empty, timestamp-like or number-like field."""
    return bool(fields) and all(f and not _NUMBERISH.fullmatch(f) and not _line_has_time(f)
                                for f in fields)


def header_signature(lf: LogFile, generic: Profile | None) -> str:
    """Short digest that groups files of one unknown log: the header's field names when the first
    line is a header (or the keys of a JSON record), else only the shape of the leading
    timestamp/prefix tokens (rotated headerless files differ in their data, not in that)."""
    line = _first_line(lf)
    sig = ""
    fmt = generic.format if generic else "text"
    if fmt in ("jsonl", "json_array"):
        try:
            obj = json.loads(line)
            sig = "json:" + ",".join(sorted(obj)) if isinstance(obj, dict) else ""
        except ValueError:
            sig = ""
    if not sig:
        delim = max((",", "\t", ";", "|"), key=line.count)
        fields = [f.strip().strip('"').strip().lower() for f in line.split(delim)]
        if line.count(delim) and _looks_like_header(fields):
            sig = "header:" + "|".join(fields)
    if not sig:
        tokens = [t for t in re.split(r"[\s,;|]+", line) if t][:2]
        sig = "prefix:" + " ".join(_shape(t) for t in tokens)
    return hashlib.sha1(sig.encode("utf-8", "replace")).hexdigest()[:8]


def _identify(lf: LogFile, profiles: Profiles, hints: Hints, cache: dict | None,
              max_bytes: int) -> LogId:
    if lf.item.kind == "evtx":
        return LogId(EVTX_PROFILE, 1.0, "identified")
    if lf.item.kind == "ftk_listing":
        return LogId(FTK_PROFILE, 1.0, "identified")
    return identify_log(lf.path, lf.enc, lf.gz, profiles, lf.rel, hints.profiles, cache=cache,
                        max_json_array_bytes=max_bytes)


def _fits(lf: LogFile, prof: Profile, max_bytes: int) -> bool:
    try:
        res = score_file(lf.path, lf.enc, lf.gz, Profiles(by_name={prof.name: prof}), lf.rel,
                         max_json_array_bytes=max_bytes)
    except Exception:  # noqa: BLE001
        return False
    return bool(res) and res[0].score >= TENTATIVE


def group_log_sources(files: list[LogFile], profiles: Profiles, hints: Hints,
                      previous: list[EvidenceItem], *, cache: dict | None = None,
                      max_json_array_bytes: int = 268435456) -> list[LogSource]:
    """Group ``files`` into log sources, re-using ``previous`` sources (see the module doc).
    A file whose identification fails gets ``error`` set and is left out."""
    by_key = {s.source_key: s for s in previous if s.source_key}
    by_member = {_norm(m): s for s in previous for m in s.members}
    out: dict[str, LogSource] = {}

    def add(key: str, profile: str, path: Path, group_rel: str, prev, lf: LogFile, lid) -> None:
        ls = out.get(key)
        if ls is None:
            ls = out[key] = LogSource(key, profile, path, group_rel, prev)
        ls.files.append(lf)
        if lid is not None:
            ls.lids.append(lid)

    for lf in files:
        prev = by_member.get(_norm(lf.path))
        if prev is not None:  # already a member: stays, whatever re-scoring would say now
            add(prev.source_key, prev.log_type or "", Path(prev.path),
                prev.source_key.rpartition("|")[0], prev, lf, None)
            continue
        try:
            lid = _identify(lf, profiles, hints, cache, max_json_array_bytes)
        except Exception as e:  # noqa: BLE001  one hostile file never stops the intake
            lf.error = f"log identification failed: {type(e).__name__}: {e}"
            continue
        prof = profiles.by_name.get(lid.profile)
        if lid.status == "unknown":
            sig = header_signature(lf, prof)
            key, path, grel = f"{lf.folder_rel}|{lid.profile}#{sig}", lf.folder_dir, lf.folder_rel
        elif prof is not None and prof.group == "per_file":
            key, path, grel = f"{lf.rel}|{lid.profile}", lf.path, lf.rel
        else:
            key, path, grel = f"{lf.group_rel}|{lid.profile}", lf.group_dir, lf.group_rel
        prev = by_key.get(key)
        if prev is None and lid.status != "unknown" and grel == lf.group_rel:
            # the winning profile changed since the source was made: a previous source of this
            # folder whose stored profile still fits the file keeps it (no second item)
            for s in previous:
                sp = profiles.by_name.get(s.log_type or "")
                if (s.source_key and s.source_key.rpartition("|")[0] == lf.group_rel
                        and s.log_status in ("identified", "tentative") and sp is not None
                        and sp.group == "per_folder" and sp.format != "evtx"
                        and _fits(lf, sp, max_json_array_bytes)):
                    prev = s
                    break
        if prev is not None:
            add(prev.source_key, prev.log_type or lid.profile, Path(prev.path),
                prev.source_key.rpartition("|")[0], prev, lf, lid)
        else:
            add(key, lid.profile, path, grel, None, lf, lid)
    return list(out.values())


# ---- applying to the manifest -----------------------------------------------------------------


@dataclass
class SourcesResult:
    changed: list[str] = field(default_factory=list)  # source evidence ids to forget + re-parse
    merged: list[EvidenceItem] = field(default_factory=list)  # newly merged Plan D items
    limitations: list[str] = field(default_factory=list)


def _stat(p: Path) -> tuple[int, int]:
    try:
        st = os.stat(p)
        return st.st_size, st.st_mtime_ns
    except OSError:
        return 0, 0


def _host_from_filename(prof: Profile | None, members: list[Path]) -> str | None:
    if prof is None or not prof.host_from_filename:
        return None
    hosts = set()
    for m in members:
        mt = re.search(prof.host_from_filename, Path(m).name, re.IGNORECASE)
        if not mt or not mt.group("host"):
            return None
        hosts.add(mt.group("host"))
    return hosts.pop() if len(hosts) == 1 else None


def _build(ls: LogSource, profiles: Profiles, hints: Hints) -> tuple[EvidenceItem, bool]:
    """The source item for ``ls`` and whether it changed since the previous intake."""
    prev = ls.prev
    found = {_norm(lf.path): lf.path for lf in ls.files}
    stats = {_norm(lf.path): (lf.item.size, lf.item.mtime_ns) for lf in ls.files}
    members = dict(found)
    if prev is not None:  # members not seen this run (inputs given partly) stay while they exist
        for m in prev.members:
            k = _norm(m)
            if k not in members and Path(m).is_file():
                members[k] = Path(m)
                stats[k] = _stat(Path(m))
    mlist = sorted(members.values(), key=str)
    size = sum(stats[k][0] for k in members)
    mtime_ns = max((stats[k][1] for k in members), default=0)
    digest = hashlib.sha1("\n".join(f"{k}|{stats[k][0]}|{stats[k][1]}"
                                    for k in sorted(members)).encode("utf-8")).hexdigest()
    prof = profiles.by_name.get(ls.profile)
    notes: list[str] = [f"{len(mlist)} file(s)"]
    changed = False
    if prev is not None:
        it = EvidenceItem.from_dict(prev.to_dict())
        old = {_norm(m) for m in prev.members}
        if prev.members_digest:  # per member: catches a same-size in-place replacement
            differs = digest != prev.members_digest
        else:  # a source saved before the digest existed
            differs = (set(members) != old or size != prev.size
                       or bool(prev.mtime_ns and mtime_ns != prev.mtime_ns))
        if differs:
            changed = True
            it.sha256 = it.md5 = None
            it.duplicates = {}
            notes.append(f"log source changed since last intake ({len(old)} -> {len(mlist)} "
                         f"file(s), size {prev.size} -> {size}): re-hashed and re-parsed")
        hinted = match_longest(hints.profiles, [ls.group_rel, *(lf.rel for lf in ls.files)])
        if hinted and hinted != it.log_type and hinted in profiles.by_name:
            notes.append(f"hint suggests {hinted}; the profile from the first intake "
                         f"({it.log_type}) is kept (answer the source's question to change it)")
    else:
        worst = min(ls.lids, key=lambda x: x.score)
        it = EvidenceItem(evidence_id="", path=ls.path, kind=SOURCE_KIND, source_key=ls.source_key,
                          log_type=ls.profile, log_status=worst.status,
                          log_score=round(worst.score, 4), log_runner_up=worst.runner_up,
                          log_runner_up_score=round(worst.runner_up_score, 4) if worst.runner_up else None,
                          host=_host_from_filename(prof, mlist))
        if any(x.from_hint for x in ls.lids):
            notes.append("profile from a log hint")
        parents = {lf.item.parent_evidence for lf in ls.files}
        it.parent_evidence = parents.pop() if len(parents) == 1 else None
    it.kind = SOURCE_KIND
    it.members, it.segments, it.size, it.mtime_ns = mlist, [], size, mtime_ns
    it.encrypted = False
    ans = it.answered or {}
    if ans.get("log_type") in profiles.by_name:  # an analyst answer always beats re-scoring
        it.log_type = ans["log_type"]
        it.log_status = "identified"
    elif ans.get("confirm_log_type") == "yes":
        it.log_status = "identified"
    it.playbook = "evtx_logs" if it.log_type == EVTX_PROFILE else "log_source"
    it.status = "pending"
    head = f"{it.log_type} ({it.log_status}, {(it.log_score or 0):.2f})"
    if it.log_runner_up:
        head += f"; runner-up {it.log_runner_up} ({(it.log_runner_up_score or 0):.2f})"
    notes.insert(0, head)
    it.notes = notes
    # hints apply on every run; an analyst answer always beats them
    texts = [ls.group_rel, *(lf.rel for lf in ls.files)]
    it.log_tz = match_longest(hints.timezones, texts)
    yr = match_longest(hints.years, texts)
    it.log_year = int(yr) if yr is not None else None
    if ans.get("timezone"):
        it.log_tz = ans["timezone"]
    if ans.get("year"):
        try:
            it.log_year = int(ans["year"])
        except ValueError:
            pass
    if ans.get("host"):
        it.host = ans["host"]
    if ans.get("title"):
        it.title = ans["title"]
    fp = profiles.by_name.get(it.log_type or "")
    if (prev is not None and not changed
            and parse_context(fp, it.log_tz, it.log_year) != parse_context(fp, prev.log_tz, prev.log_year)):
        changed = True  # the rows were parsed with the old timezone/year: re-parse once
        it.notes.append(f"timezone/year changed since last intake ({prev.log_tz or 'UTC'}, "
                        f"{prev.log_year or '-'} -> {it.log_tz or 'UTC'}, {it.log_year or '-'}): "
                        "re-parsed")
    it.members_digest = digest
    it.log_naive_ts = bool(fp and fp.naive_ts)
    return it, changed


def _num(eid: str) -> int:
    return int(eid[1:]) if eid[1:].isdigit() else 0


def apply_log_sources(manifest: Manifest, roots: list[Path], profiles: Profiles, hints: Hints,
                      previous: Manifest | None, *, max_json_array_bytes: int = 268435456
                      ) -> SourcesResult:
    """Replace the per-file items of log kinds in ``manifest`` (in place) with log sources.

    ``roots``: the case's evidence inputs, first given first. ``previous``: the manifest saved by
    the last run (None for a new case). New items (this run's, unlabelled) are numbered after the
    known ones, so files folded into a source leave no gaps in the evidence ids; new sources are
    labelled here (``L<nnn>_<profile>``, or the folder name when unknown)."""
    res = SourcesResult()
    prev_items = previous.items if previous else []
    prev_by_id = {i.evidence_id: i for i in prev_items}
    cur_sources = [i for i in manifest.items if i.source_key]
    cur_ids = {i.evidence_id for i in cur_sources}
    # a source dropped with its changed archive is still matched (it keeps its id and label)
    known_sources = cur_sources + [i for i in prev_items if i.source_key and i.evidence_id not in cur_ids]
    roots_r = []
    for r in roots:
        try:
            roots_r.append(Path(r).resolve())
        except OSError:
            continue
    roots_l = root_labels(roots_r)
    archives = {i.evidence_id: i for i in manifest.items if i.kind == "archive"}
    files: list[LogFile] = []
    for it in manifest.items:
        if (it.source_key or it.kind not in LOG_KINDS or it.encrypted
                or it.status in ("merged", "encrypted") or not Path(it.path).is_file()):
            continue
        enc, gz = _enc_gz(it)
        files.append(LogFile(it, Path(it.path).resolve(), *_locate(it, roots_l, archives), enc, gz))
    if not files:
        return res
    groups = group_log_sources(files, profiles, hints, known_sources, cache=manifest.log_ids,
                               max_json_array_bytes=max_json_array_bytes)
    for lf in files:
        if lf.error:
            lf.item.notes.append(lf.error)
            res.limitations.append(f"{lf.path.name}: {lf.error}")
    src_of: dict[int, EvidenceItem] = {}
    updated: dict[str, EvidenceItem] = {}
    for ls in groups:
        it, changed = _build(ls, profiles, hints)
        if ls.prev is not None:
            updated[ls.prev.evidence_id] = it
            if changed:
                res.changed.append(it.evidence_id)
        for lf in ls.files:
            src_of[id(lf.item)] = it
    out: list[EvidenceItem] = []
    emitted: set[int] = set()
    merged_now: list[tuple[EvidenceItem, EvidenceItem]] = []
    absorbed_ids: set[str] = set()

    def emit(x: EvidenceItem) -> None:
        if id(x) not in emitted:
            emitted.add(id(x))
            out.append(x)

    for it in manifest.items:
        if it.source_key:
            emit(updated.get(it.evidence_id, it))
        elif id(it) in src_of:
            src = src_of[id(it)]
            emit(src)
            absorbed_ids.add(it.evidence_id)
            was = prev_by_id.get(it.evidence_id)
            if was is not None and not was.source_key:  # a Plan D item of this file: merged
                it.status, it.playbook = "merged", None
                merged_now.append((it, src))
                emit(it)
                if was.status != "merged":
                    res.merged.append(it)
        else:
            emit(it)
    # number the new items after every known one (an id of the previous manifest is never
    # reused, even if its item is gone from this one), in manifest order
    prev_ids = set(prev_by_id)
    fixed = [x for x in out if x.evidence_id in prev_ids or x.label]
    nxt = 1 + max([*(_num(x.evidence_id) for x in fixed), *(_num(e) for e in prev_ids)], default=0)
    fixed_ids = {id(x) for x in fixed}
    for x in out:
        if id(x) not in fixed_ids:
            x.evidence_id = f"E{nxt:03d}"
            nxt += 1
    out.sort(key=lambda x: _num(x.evidence_id))
    taken = {x.label.lower() for x in out if x.label}
    for x in out:
        if x.source_key and x.label is None:
            x.label = make_label(x, taken)
    for it, src in merged_now:
        it.notes.append(f"merged into {src.label}")
    manifest.items = out
    keep = [e for e in manifest.changed if e not in absorbed_ids]
    manifest.changed = list(dict.fromkeys([*keep, *res.changed]))
    return res
