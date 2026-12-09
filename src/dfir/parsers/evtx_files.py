"""``evtx_parse`` step: parse the loose EVTX members of a log source with ``dissect.eventlog``.

Each event becomes a row shaped exactly like the ``evtx`` plugin rows of ``dissect_windows``
(``record_to_row(..., plugin="evtx")``): same sanitised field names, ``ts`` from
``TimeCreated_SystemTime``, the channel in ``extra`` (the exporter splits ``03_parsed`` by it).
"""
from __future__ import annotations

import json
from pathlib import Path

from dissect.eventlog.evtx import Evtx
from dissect.target.plugins.os.windows.log.evtx import format_value, re_illegal_characters

from dfir.activity import declare_file
from dfir.intake.manifest import EvidenceItem
from dfir.parsers.dissect_windows import record_to_row
from dfir.parsers.log_parse import duplicate_keys
from dfir.pathsafe import fs_key
from dfir.pipeline.avblock import av_blocked, quarantine_note
from dfir.pipeline.base import StepContext, StepOutput, register


def _flat(event: dict, source: Path) -> dict:
    """An EVTX event as the dict ``record_to_row`` expects (keys as dissect's plugin names them)."""
    rec: dict = {}
    for key, value in sorted(event.items()):
        key = re_illegal_characters.sub("_", str(key)).strip("_")
        value = format_value(value)
        if not key or not key.isprintable():
            continue
        if key == "TimeCreated_SystemTime":
            rec["ts"] = value
            continue
        if isinstance(value, list):
            for i, v in enumerate(value):
                rec[f"{key}_{i}"] = format_value(v)
            continue
        if key == "EventID":
            try:
                value = int(value)
            except (TypeError, ValueError):
                pass
        if key[0].isdigit():
            key = f"unknown_{key}"
        while key in rec:
            key += "_dup"
        rec[key] = value
    rec["_source"] = str(source)
    rec["record_id"] = rec.get("EventRecordID")
    return rec


@register
class EvtxFiles:
    name = "evtx_parse"

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        cmd = ["dissect.eventlog", "Evtx", str(item.path)]
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        rows_file = ctx.work_dir / "rows.jsonl"
        log_file = ctx.work_dir / "evtx_parse.log"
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
                n = dropped = 0
                err = None
                try:
                    with open(member, "rb") as fh:
                        if fh.read(8) != b"ElfFile\x00":
                            raise ValueError("not an EVTX file (bad magic)")
                        fh.seek(0)
                        for event in Evtx(fh):
                            try:
                                rec = _flat(event, member)
                                row = record_to_row(rec, "evtx", item.evidence_id, "")
                                row["host"] = str(rec.get("Computer") or item.host or "")
                                out.write(json.dumps(row, ensure_ascii=True) + "\n")
                                n += 1
                            except Exception as e:  # noqa: BLE001 - one bad event
                                dropped += 1
                                err = err or f"event skipped: {type(e).__name__}: {e}"
                except Exception as e:  # noqa: BLE001 - bad header, truncated file, unreadable
                    if av_blocked(e, member):  # B1: antivirus blocked it: the limitation, rerun
                        err = quarantine_note(member.name)
                        blocked.append(member.name)
                    else:
                        err = f"{type(e).__name__}: {e}"
                total += n
                line = f"{member.name}: events {n}"
                if dropped:
                    line += f", {dropped} event(s) dropped"
                if err:
                    line += f", problem: {err}"
                    degraded = True
                notes.append(line)
                plog.write(line + "\n")
        status = "failed" if total == 0 and degraded else ("partial" if degraded else "done")
        if total == 0 and not degraded:
            notes.append("no records")
        return StepOutput(status, rows_file, {"events": total}, notes,
                          tool="dissect.eventlog", tool_version="", command=cmd,
                          outputs=[declare_file(rows_file, "jsonl", rows=total),
                                   declare_file(log_file, "text")],
                          log_file=log_file, blocked=blocked)
