"""``log_parse`` step: parse a log source's members with its profile into standard event rows.

Every non-duplicate member is streamed through ``dfir.logs.reader.iter_records`` (flat memory) and
written to ``rows.jsonl`` as it goes.  A record that cannot be read (broken JSON, wrong column
count, binary junk) is counted as skipped, never a crash.  Timestamps follow the item's timezone and
year (analyst answer or hint); naive values are UTC and the row says ``assumed UTC``.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from dfir.activity import declare_file
from dfir.intake.manifest import EvidenceItem
from dfir.logs.profiles import Profile, load_profiles, map_value_lower
from dfir.logs.reader import LogTooLarge, Record, iter_records
from dfir.logs.timeparse import _resolve_tz, parse_ts
from dfir.pathsafe import fs_key
from dfir.pipeline.avblock import av_blocked, quarantine_note
from dfir.pipeline.base import StepContext, StepOutput, register

_STD = ("host", "user", "process", "parent_process", "src_ip", "dst_ip", "object_path", "action",
        "event_type", "message")
_REASONS = 5  # skip reasons quoted per member


def duplicate_keys(item: EvidenceItem, ctx: StepContext) -> set[str]:
    """fs_key of every member that is an identical copy of an earlier one."""
    dups = {fs_key(p) for p in (item.duplicates or {})}
    for a in ctx.dep_artifacts.values():
        if isinstance(a, dict):
            dups.update(fs_key(p) for p in (a.get("duplicates") or {}))
    return dups


def _is_gzip(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"\x1f\x8b"
    except OSError:
        return False


def _int_or_none(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _mtime(path: Path):
    try:
        return datetime.fromtimestamp(os.stat(path).st_mtime, timezone.utc)
    except OSError:
        return datetime.now(timezone.utc)


def _to_row(rec: Record, prof: Profile, item: EvidenceItem, member: Path, ts_hint) -> tuple[dict, str]:
    """(event row, ts state): state is 'ok', 'unparsed' (no usable timestamp) or 'inferred'."""
    lower = {k.lower(): v for k, v in rec.fields.items()}
    val = {k: map_value_lower(prof.fields.get(k), lower) for k in _STD}
    pid = map_value_lower(prof.fields.get("pid"), lower)
    ts_utc, tz_label, state = None, None, "unparsed"
    ts_fm = prof.fields.get("ts")
    if ts_fm is not None and prof.ts_spec:
        res = parse_ts(map_value_lower(ts_fm, lower), prof.ts_spec, tz=item.log_tz,
                       year=item.log_year, year_hint=ts_hint)
        if res.iso_utc is not None:
            ts_utc = res.iso_utc
            # the value's own offset first; the item's timezone only filled in a naive value
            tz_label = "assumed UTC" if res.naive else (res.src_tz or item.log_tz or "UTC")
            state = "inferred" if res.year_inferred else "ok"
    return {
        "kind": "event",
        "ts_utc": ts_utc,
        "ts_source_tz": tz_label,
        "host": val["host"] or item.host or "",
        "artifact": prof.name,
        "event_type": val["event_type"] or prof.name,
        "user": val["user"] or None,
        "process": val["process"] or None,
        "pid": _int_or_none(pid),
        "parent_process": val["parent_process"] or None,
        "src_ip": val["src_ip"] or None,
        "dst_ip": val["dst_ip"] or None,
        "object_path": val["object_path"] or None,
        "action": val["action"] or None,
        "message": val["message"] or rec.raw,
        "extra": rec.fields,
        "raw_ref": f"{item.evidence_id}:{prof.name}:{member.name}#{rec.line_no}",
        "source_file": str(member),
    }, state


@register
class LogParse:
    name = "log_parse"

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        cmd = ["dfir-log-parse", str(item.log_type), str(item.path)]
        kw = dict(tool="dfir", tool_version="1", command=cmd)
        prof = load_profiles(getattr(ctx.settings, "log_profiles_dir", None)).by_name.get(
            item.log_type or "")
        if prof is None or prof.format == "evtx":
            return StepOutput("failed", notes=[f"no log profile {item.log_type!r} to parse with"], **kw)
        try:
            _resolve_tz(item.log_tz)
        except ValueError:
            return StepOutput("failed", notes=[f"bad timezone {item.log_tz!r}: fix the answer or hint"],
                              **kw)
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        rows_file = ctx.work_dir / "rows.jsonl"
        log_file = ctx.work_dir / "log_parse.log"
        dups = duplicate_keys(item, ctx)
        notes: list[str] = []
        blocked: list[str] = []
        total = 0
        degraded = False
        with rows_file.open("w", encoding="utf-8", newline="\n") as out, \
                log_file.open("w", encoding="utf-8", errors="replace", newline="\n") as plog:
            for member in item.members or [Path(item.path)]:
                member = Path(member)
                if fs_key(member) in dups:
                    notes.append(f"{member.name}: duplicate member, parsed once")
                    plog.write(f"{member}: duplicate, skipped\n")
                    continue
                n, skipped, unparsed, inferred, reasons, err = 0, 0, 0, 0, [], None
                padded = 0
                try:
                    gz = member.suffix.lower() == ".gz" or _is_gzip(member)
                    hint = _mtime(member)
                    for rec in iter_records(
                            member, prof.format, gz=gz, delimiter=prof.delimiter,
                            header_regex=prof.header_regex, line_regex=prof.line_regex,
                            continuation_regex=prof.continuation_regex,
                            max_json_array_bytes=ctx.settings.log_json_array_max_bytes):
                        if not isinstance(rec, Record):
                            skipped += 1
                            if len(reasons) < _REASONS:
                                reasons.append(f"line {rec.line_no}: {rec.reason}")
                            continue
                        padded += rec.padded
                        row, state = _to_row(rec, prof, item, member, hint)
                        if state == "unparsed":
                            unparsed += 1
                        elif state == "inferred":
                            inferred += 1
                        out.write(json.dumps(row, ensure_ascii=True) + "\n")
                        n += 1
                except LogTooLarge as e:
                    err = f"too large to read as one JSON array ({e})"
                except Exception as e:  # noqa: BLE001 - one unreadable member must not stop the rest
                    if av_blocked(e, member):  # B1: antivirus blocked it: the limitation, rerun
                        err = quarantine_note(member.name)
                        blocked.append(member.name)
                    else:
                        err = f"{type(e).__name__}: {e}"
                total += n
                line = f"{member.name}: records {n}, skipped {skipped}"
                if reasons:
                    line += " (" + "; ".join(reasons) + ")"
                line += f", ts_unparsed {unparsed}, year_inferred {inferred}"
                if padded:
                    line += f", padded {padded} short row{'s' if padded != 1 else ''}"
                if err:
                    line += f", read failed: {err}"
                    degraded = True
                if skipped:
                    degraded = True
                notes.append(line)
                plog.write(line + "\n")
        status = "failed" if total == 0 and degraded else ("partial" if degraded else "done")
        if total == 0 and not degraded:  # an empty (cleared) log is a result, not a retry loop
            notes.append("no records")
        return StepOutput(status, rows_file, {"records": total}, notes,
                          outputs=[declare_file(rows_file, "jsonl", rows=total),
                                   declare_file(log_file, "text")],
                          log_file=log_file, blocked=blocked, **kw)
