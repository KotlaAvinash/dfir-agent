"""Score a log file against every profile and decide which one it is.

``score = 0.7 * structure_match_rate + 0.2 * timestamp_parse_rate + 0.1 * path_hint``

- sample: first 200 records + 50 from the middle, read **once per distinct format** (``regex``
  profiles share the ``text`` sample and apply their own ``line_regex`` to each line);
- records with an empty timestamp field are excluded from the timestamp rate (a sparse time column
  must not demote a correct profile); no timestamps at all counts as 1.0;
- thresholds: >= 0.80 identified, 0.50-0.79 tentative, < 0.50 for every specific profile -> unknown
  (best generic profile as fallback).

Identification results are cached on the manifest (``cache`` dict) keyed by file size, mtime and
the profiles fingerprint, so unchanged files are never re-read.
"""
from __future__ import annotations

import functools
import gzip
import os
import re
import zlib
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha1
from typing import Mapping

from dfir.intake.identify import detect_encoding
from dfir.logs.profiles import Profile, Profiles, map_value_lower, norm_path
from dfir.logs.reader import Record, read_sample
from dfir.logs.timeparse import parse_ts

IDENTIFIED = 0.80
TENTATIVE = 0.50
_SNIFF = 32768
_FORMAT_RANK = {"jsonl": 0, "json_array": 1, "csv": 2, "tsv": 3, "w3c": 4, "text": 9}
_HEADER_JOINS = (",", "\t", ";", "|")


@dataclass
class ScoreResult:
    profile: Profile
    score: float
    structure: float
    ts: float
    hint: int


@dataclass
class LogId:
    profile: str
    score: float
    status: str  # identified | tentative | unknown
    runner_up: str | None = None
    runner_up_score: float = 0.0
    from_hint: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "LogId":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


def match_hint(hints: Mapping[str, str] | None, path_text: str):
    """Value of the longest hint substring found in ``path_text`` (case-insensitive, ``/``)."""
    pt = norm_path(path_text)
    best, best_len = None, 0
    for key, value in (hints or {}).items():
        k = norm_path(str(key))
        if k and k in pt and len(k) > best_len:
            best, best_len = value, len(k)
    return best


# ---- sample acquisition -----------------------------------------------------------------------


def _sniff(path, gz: bool) -> bytes:
    try:
        with (gzip.open(path, "rb") if gz else open(path, "rb")) as f:
            return f.read(_SNIFF)
    except (OSError, EOFError, zlib.error):
        return b""


_SYSLOG_START = re.compile(r"^(?:<\d+>|[A-Z][a-z]{2}\s+\d|\d{4}-\d\d-\d\d)")


def _plausible(fmt: str, text: str, lines: list[str], any_header_regex: bool) -> bool:
    """Cheap check that a format could possibly apply, to avoid pointless sample reads."""
    first = text.lstrip("﻿ \t\r\n")[:1]
    if fmt == "jsonl":
        return first == "{"
    if fmt == "json_array":
        return first in ("[", "{")
    if fmt == "w3c":
        return "#fields" in text.lower()
    if fmt == "cef":
        return "CEF:" in text
    if fmt == "leef":
        return "LEEF:" in text
    if fmt in ("csv", "tsv"):
        if any_header_regex:
            return True
        probe = lines[:5]
        chars = ("\t",) if fmt == "tsv" else (",", ";", "|", "\t")
        return any(c in ln for ln in probe for c in chars)
    if fmt == "syslog":
        return any(_SYSLOG_START.match(ln.lstrip("﻿")) for ln in lines[:3])
    return True


def _year_hint(path):
    try:
        return datetime.fromtimestamp(os.stat(path).st_mtime, timezone.utc)
    except OSError:
        return datetime.now(timezone.utc)


@functools.lru_cache(maxsize=256)
def _rx(pattern: str):
    return re.compile(pattern)


def _present(alts: str, lf: Mapping[str, str], nonempty: bool) -> bool:
    for a in alts.split("|"):
        v = lf.get(a.lower())
        if v is not None and (v != "" or not nonempty):
            return True
    return False


def _lower(fields: Mapping[str, str]) -> dict[str, str]:
    return {k.lower(): v for k, v in fields.items()}


def _eval(profile: Profile, recs: list[Record], lowered: list[dict[str, str]], year_hint
          ) -> tuple[float, float]:
    """(structure rate, timestamp rate) of ``profile`` over the sample of its format."""
    if not recs:
        return 0.0, 0.0
    regex = profile.format == "regex"
    if profile.header_regex and profile.format in ("csv", "tsv"):
        keys = list(recs[0].fields)
        hre = _rx(profile.header_regex)
        joins = (profile.delimiter,) if profile.delimiter else _HEADER_JOINS
        if not any(hre.search(j.join(keys)) for j in joins):
            return 0.0, 0.0
    lrx = _rx(profile.line_regex) if regex else None
    ok = 0
    parsed = nonempty = 0
    ts_fm = profile.fields.get("ts")
    for rec, lf in zip(recs, lowered):
        if regex:
            m = lrx.match(rec.fields.get("message", ""))
            if not m:
                continue
            lf = {k.lower(): (v or "") for k, v in m.groupdict().items()}
        elif len(lf) < profile.min_fields:
            continue
        if not all(_present(r, lf, regex) for r in profile.required_keys):
            continue
        if profile.any_keys and not any(_present(a, lf, False) for a in profile.any_keys):
            continue
        ok += 1
        if ts_fm and profile.ts_spec:
            v = map_value_lower(ts_fm, lf)
            if v:
                nonempty += 1
                if parse_ts(v, profile.ts_spec, year_hint=year_hint).iso_utc is not None:
                    parsed += 1
    structure = ok / len(recs)
    ts = (parsed / nonempty) if nonempty else (1.0 if ok else 0.0)
    return structure, ts


def score_file(path, enc: str | None, gz: bool, profiles: Profiles, path_text: str,
               *, max_json_array_bytes: int = 268435456) -> list[ScoreResult]:
    """Score every profile (best first; ties go to the more specific profile)."""
    head = _sniff(path, gz)
    use_enc = enc or detect_encoding(head) or "utf-8"
    text = head.decode(use_enc, errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()][:5]
    candidates = [p for p in profiles.by_name.values() if p.format != "evtx"]
    any_hre = any(p.header_regex for p in candidates if p.format in ("csv", "tsv"))
    year_hint = _year_hint(path)
    pt = norm_path(path_text)
    samples: dict[str, tuple[list[Record], list[dict[str, str]]]] = {}
    results: list[ScoreResult] = []
    for p in candidates:
        key = "text" if p.format == "regex" else p.format
        if key not in samples:
            recs: list[Record] = []
            if _plausible(key, text, lines, any_hre):
                try:
                    recs = read_sample(path, key, encoding=use_enc, gz=gz,
                                       max_json_array_bytes=max_json_array_bytes)
                except Exception:  # LogTooLarge, unreadable: this format simply does not score
                    recs = []
            samples[key] = (recs, [_lower(r.fields) for r in recs])
        recs, lowered = samples[key]
        structure, ts = _eval(p, recs, lowered, year_hint)
        hint = 1 if any(h and h in pt for h in p.path_hints) else 0
        score = round(0.7 * structure + 0.2 * ts + 0.1 * hint, 9) if structure > 0 else 0.0
        results.append(ScoreResult(p, score, structure, ts, hint))
    results.sort(key=lambda r: (-r.score, -r.profile.specificity,
                                _FORMAT_RANK.get(r.profile.format, 5), r.profile.name))
    return results


# ---- identification ---------------------------------------------------------------------------


def _status(score: float) -> str:
    if score >= IDENTIFIED:
        return "identified"
    if score >= TENTATIVE:
        return "tentative"
    return "unknown"


def identify_log(path, enc: str | None, gz: bool, profiles: Profiles, path_text: str,
                 hints: Mapping[str, str] | None = None, *, cache: dict | None = None,
                 max_json_array_bytes: int = 268435456) -> LogId:
    """Decide which profile ``path`` is.  A matching hint forces its profile (score 1.0).

    For ``unknown`` the result carries the best generic profile; ``score`` and ``runner_up`` are
    then the best scoring specific profile (the analyst's guess), if it scored at all.
    ``cache`` (a plain dict, persisted on the manifest) short-circuits unchanged files.
    """
    forced = match_hint(hints, path_text)
    if forced not in profiles.by_name:
        forced = None
    key = str(path)
    ctx = sha1(f"{norm_path(path_text)}|{enc}|{gz}|{forced}|{max_json_array_bytes}".encode()).hexdigest()[:16]
    st = None
    if cache is not None:
        try:
            st = os.stat(path)
        except OSError:
            st = None
        ent = cache.get(key)
        if (st is not None and ent and ent.get("size") == st.st_size
                and ent.get("mtime_ns") == st.st_mtime_ns
                and ent.get("fp") == profiles.fingerprint and ent.get("ctx") == ctx):
            try:
                return LogId.from_dict(ent["id"])
            except (KeyError, TypeError):
                pass
    if forced:
        lid = LogId(forced, 1.0, "identified", None, 0.0, True)
    else:
        lid = _decide(score_file(path, enc, gz, profiles, path_text,
                                 max_json_array_bytes=max_json_array_bytes), profiles)
    if cache is not None and st is not None:
        cache[key] = {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "fp": profiles.fingerprint,
                      "ctx": ctx, "id": lid.to_dict()}
    return lid


def _decide(results: list[ScoreResult], profiles: Profiles) -> LogId:
    specific = [r for r in results if not r.profile.generic]
    best = specific[0] if specific else None
    if best and best.score >= TENTATIVE:
        nxt = specific[1] if len(specific) > 1 and specific[1].score > 0 else None
        return LogId(best.profile.name, best.score, _status(best.score),
                     nxt.profile.name if nxt else None, nxt.score if nxt else 0.0)
    generics = [r for r in results if r.profile.generic and r.structure > 0]
    if generics:
        gname = generics[0].profile.name  # sorted by score, then format rank (jsonl, csv, text)
    else:
        gname = "generic_text" if "generic_text" in profiles.by_name else next(
            (n for n, p in profiles.by_name.items() if p.generic), "generic_text")
    guess = best if best and best.score > 0 else None
    gs = guess.score if guess else 0.0
    return LogId(gname, gs, "unknown", guess.profile.name if guess else None, gs)
