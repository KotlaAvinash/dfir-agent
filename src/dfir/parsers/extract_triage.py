"""Copy the forensic triage files (registry hives, prefetch, MFT, browser DBs ...) out of a
Windows image into ``02_extracted/<label>/<drive>/<original path>``, hashed, read-only, indexed.

Only the evidence is read. Every file written is declared as an output; the index rows go to
``<work_dir>/index_part.csv`` and the runner merges them into ``_index.csv``.
"""
from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path

from dfir.activity import declare_file
from dfir.intake.manifest import EvidenceItem
from dfir.parsers.dissect_windows import _close_all, _open_windows, _rel, _version
from dfir.parsers.ntfs_streams import CapExceeded, copy_sparse_hashed, open_named_stream
from dfir.pathsafe import bad_path
from dfir.pipeline.base import StepContext, StepOutput, register
from dfir.store.artifacts import copy_hashed, stat_times, write_index_part

_MAX_DEPTH = 40
_HIVES = {"system", "software", "sam", "security", "default", "amcache.hve", "ntuser.dat",
          "usrclass.dat"}
_SQLITE = {"history", "cookies", "web data", "login data", "places.sqlite"}


def expand_braces(pattern: str) -> list[str]:
    m = re.search(r"\{([^{}]*)\}", pattern)
    if not m:
        return [pattern]
    out: list[str] = []
    for alt in m.group(1).split(","):
        out += expand_braces(pattern[:m.start()] + alt + pattern[m.end():])
    return out


def _fmt(name: str) -> str:
    low = name.lower()
    if low.endswith(".evtx"):
        return "evtx"
    if low.endswith(".pf"):
        return "prefetch"
    if low.endswith(".lnk"):
        return "lnk"
    if low in _HIVES or low.endswith(".hve"):
        return "registry_hive"
    if low in _SQLITE or low.endswith((".sqlite", ".db")):
        return "sqlite"
    return "binary"


def _walk(node, segs: list[str], rel: list[str], depth: int = 0):
    """Yield (path node, [names]) of files matching ``segs`` (case-insensitive, / separated)."""
    if depth > _MAX_DEPTH:
        return
    if not segs:
        if not node.is_dir():
            yield node, rel
        return
    seg, rest = segs[0], segs[1:]
    if seg == "**":
        yield from _walk(node, rest, rel, depth + 1)  # zero directories
        try:
            kids = list(node.iterdir())
        except Exception:  # noqa: BLE001
            return
        for k in kids:
            if k.is_dir() and not getattr(k, "is_symlink", lambda: False)():
                yield from _walk(k, segs, rel + [k.name], depth + 1)
            elif not rest:
                yield from _walk(k, [], rel + [k.name], depth + 1)
        return
    if not node.is_dir():
        return
    try:
        kids = list(node.iterdir())
    except Exception:  # noqa: BLE001
        return
    pat = seg.lower()
    for k in kids:
        if fnmatch.fnmatchcase(k.name.lower(), pat):
            yield from _walk(k, rest, rel + [k.name], depth + 1)


def _roots(target) -> list[tuple[str, object]]:
    """(drive folder, root path): the system volume as C, other drive-letter mounts by name."""
    roots = [("C", target.fs.path("sysvol"))]
    try:
        mounts = dict(getattr(target.fs, "mounts", {}) or {})
        sysfs = mounts.get("sysvol")
        for name, fs in mounts.items():
            n = str(name).rstrip(":").upper()
            if len(n) == 1 and n.isalpha() and n != "C" and fs is not sysfs:
                roots.append((n, target.fs.path(f"{name}/")))
    except Exception:  # noqa: BLE001
        pass
    return roots


def _cap(caps: dict[str, int], name: str) -> int | None:
    for k, v in caps.items():
        if k != "*" and k.lower() == name.lower():
            return v
    return caps.get("*")


def _bad_path(dest, rel):
    """Shared rules live in dfir.pathsafe; extraction writes through ``\\\\?\\`` long paths."""
    return bad_path(dest, rel, long_paths=True)


_NO_STREAM_CHARS = set("/\\*?[]:")
_NO_USN = "no $UsnJrnl:$J on {drive}: (journal absent or disabled); the file system journal was not examined"


def _split_stream(pat: str) -> tuple[str, str, str | None]:
    """(path, stream, why refused) of a triage target. ``file:stream`` (a named NTFS $DATA stream)
    is allowed in the last path segment only; any other ``:`` and any stream name that could
    leave its folder or is a glob is refused."""
    if ":" not in pat:
        return pat, "", None
    head, sep, last = pat.rpartition("/")
    name, _, stream = last.partition(":")
    if ":" in head or not name:
        return pat, "", "':' is allowed only as file:stream in the last path segment"
    if not stream or ".." in stream or _NO_STREAM_CHARS & set(stream):
        return pat, "", f"invalid stream name {stream!r}"
    return head + sep + name, stream, None


def _inside(p: Path, base: Path) -> bool:
    a, b = os.path.normcase(os.path.abspath(p)), os.path.normcase(os.path.abspath(base))
    try:
        return a != b and os.path.commonpath([a, b]) == b
    except ValueError:  # another drive
        return False


@register
class ExtractTriage:
    name = "extract_triage"
    emits_rows = False  # never writes rows.jsonl: takes no slot in the loader's order

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        holder: list = []
        command = ["dissect.target", "Target.open", str(item.path), "copy", "triage_targets"]
        try:
            return self._run(item, ctx, holder, command)
        finally:
            _close_all(holder)

    def _run(self, item, ctx, holder, command) -> StepOutput:
        target, host, failure = _open_windows(item, holder, command)
        if failure is not None:
            return failure
        extract_dir = ctx.extract_dir or ctx.work_dir / "extracted"
        caps = ctx.settings.extract_max_bytes
        patterns = [p for t in ctx.settings.triage_targets for p in expand_braces(t)]
        notes: list[str] = []
        specs: list[tuple[str, str]] = []  # (path glob, named stream or "")
        for p in patterns:
            path, stream, why = _split_stream(p)
            if why:
                notes.append(f"triage target {p} ignored: {why}")
            else:
                specs.append((path, stream))
        rows: list[dict] = []
        written: list[Path] = []
        seen: set[str] = set()
        counts = {"done": 0, "skipped": 0, "failed": 0}

        def add(row: dict) -> None:
            rows.append({"extracted_path": "", "size_bytes": "", "sha256": "", "reason": "",
                         "step": "extract_triage", **row})
            counts[row["status"]] += 1

        try:
            roots = _roots(target)
        except Exception as e:  # noqa: BLE001
            return StepOutput("failed", notes=notes + [f"system volume unreadable: {e}"],
                              tool="dissect.target", tool_version=_version(), command=command)
        for drive, root in roots:
            for pat, stream in specs:
                segs = [s for s in pat.split("/") if s]
                try:
                    hits = list(_walk(root, segs, []))
                except Exception as e:  # noqa: BLE001
                    notes.append(f"{drive}:/{pat} not searched: {e}")
                    continue
                if (stream == "$J" and not hits and pat.lower() == "$extend/$usnjrnl"
                        and _NO_USN.format(drive=drive) not in notes
                        and any(_walk(root, ["$MFT"], []))):  # NTFS volume without a journal
                    notes.append(_NO_USN.format(drive=drive))
                for node, rel in hits:
                    key = f"{drive}/{'/'.join(rel)}{':' + stream if stream else ''}".lower()
                    if key in seen:
                        continue
                    seen.add(key)
                    if stream:
                        self._copy_stream(target, root, node, rel, stream, drive, extract_dir, caps,
                                          ctx, add, written)
                    else:
                        self._copy(node, rel, drive, extract_dir, caps, ctx, add, written)
        part = ctx.work_dir / "index_part.csv"
        write_index_part(part, rows)
        if counts["skipped"]:
            notes.append(f"{counts['skipped']} file(s) skipped (see _index.csv for reasons)")
        if counts["failed"]:
            notes.append(f"{counts['failed']} file(s) could not be read")
        if not counts["done"]:
            notes.append("no triage files were extracted")
            status = "failed"
        else:
            status = "partial" if counts["failed"] else "done"
        return StepOutput(
            status, None,
            {"extracted_index": str(part), "count": counts["done"], "skipped": counts["skipped"],
             "host": host},
            notes, tool="dissect.target", tool_version=_version(), command=command,
            outputs=[declare_file(p, _fmt(p.name)) for p in written] + [declare_file(part, "csv")])

    @staticmethod
    def _copy(node, rel, drive, extract_dir, caps, ctx, add, written) -> None:
        name = rel[-1]
        in_image = f"{drive}:/" + "/".join(rel)
        dest = extract_dir.joinpath(drive, *rel)
        times = stat_times(node)
        reason = _bad_path(dest, rel)
        if reason:
            add({"path_in_image": in_image, "status": "skipped", "reason": reason, **times})
            return
        try:
            size = int(node.stat().st_size)
        except Exception:  # noqa: BLE001
            size = None
        cap = _cap(caps, name)
        if size is not None and cap is not None and size > cap:
            add({"path_in_image": in_image, "status": "skipped", "size_bytes": size, **times,
                 "reason": f"size {size} bytes exceeds the extract cap of {cap} bytes"})
            return
        try:
            sha, n, md5 = copy_hashed(node, dest)
        except Exception as e:  # noqa: BLE001 - one unreadable file must not stop the rest
            add({"path_in_image": in_image, "status": "failed", **times,
                 "reason": f"{type(e).__name__}: {e}"})
            return
        written.append(dest)
        add({"path_in_image": in_image, "extracted_path": _rel(dest, ctx.case_dir),
             "size_bytes": n, "sha256": sha, "md5": md5, "status": "done", **times})

    @staticmethod
    def _copy_stream(target, root, node, rel, stream, drive, extract_dir, caps, ctx, add, written) -> None:
        """``rel:stream`` (e.g. $Extend/$UsnJrnl:$J) -> ``<drive>/<folder of rel>/<stream>``, sparse.
        The cap (keyed by the stream name) counts the bytes written, not the holes."""
        in_image = f"{drive}:/" + "/".join(rel) + ":" + stream
        out_rel = [*rel[:-1], stream]
        dest = extract_dir.joinpath(drive, *out_rel)
        times = stat_times(node)
        reason = (None if _inside(dest, extract_dir) else "destination outside the extract folder"
                  ) or _bad_path(dest, out_rel)
        if reason:
            add({"path_in_image": in_image, "status": "skipped", "reason": reason, **times})
            return
        cap = _cap(caps, stream)
        try:
            with open_named_stream(target, root, rel, stream) as fh:
                sha, n, md5, _ = copy_sparse_hashed(fh, dest, cap)
        except CapExceeded:
            add({"path_in_image": in_image, "status": "skipped", **times,
                 "reason": f"data written exceeds the extract cap of {cap} bytes"})
            return
        except Exception as e:  # noqa: BLE001 - one unreadable stream must not stop the rest
            add({"path_in_image": in_image, "status": "failed", **times,
                 "reason": f"{type(e).__name__}: {e}"})
            return
        written.append(dest)
        add({"path_in_image": in_image, "extracted_path": _rel(dest, ctx.case_dir),
             "size_bytes": n, "sha256": sha, "md5": md5, "status": "done", **times})
