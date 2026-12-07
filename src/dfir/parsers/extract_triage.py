"""Copy the forensic triage files (registry hives, prefetch, MFT, browser DBs ...) out of a
Windows image into ``02_extracted/<label>/<drive>/<original path>``, hashed, read-only, indexed.
``ExtractTriageLinux`` does the same for Linux images (logs, configs, shell histories) under
``02_extracted/<label>/rootfs/<original path>``.

Only the evidence is read. Every file written is declared as an output; the index rows go to
``<work_dir>/index_part.csv`` and the runner merges them into ``_index.csv``.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

from dfir.activity import declare_file
from dfir.intake.manifest import LINUX_OSES, EvidenceItem
from dfir.parsers.dissect_windows import (
    _close_all, _open_target, _open_windows, _rel, _version)
from dfir.pathsafe import bad_path
from dfir.pipeline.base import StepContext, StepOutput, register
from dfir.store.artifacts import copy_hashed, stat_times, write_index_part

_MAX_DEPTH = 40
_HIVES = {"system", "software", "sam", "security", "default", "amcache.hve", "ntuser.dat",
          "usrclass.dat"}
_SQLITE = {"history", "cookies", "web data", "login data", "places.sqlite"}
_NOTE_USN = "$UsnJrnl:$J is not extracted (out of scope); the file system journal was not examined"
_NOTE_USN_PARSED = ("$UsnJrnl:$J is not copied as a file; its records are parsed by the usnjrnl "
                    "plugin group")


def _usn_note(settings) -> str:
    """True only if a configured Dissect plugin group parses the USN journal."""
    groups = getattr(settings, "dissect_plugin_groups", None) or {}
    parsed = any(str(p).split(".")[0].lower() == "usnjrnl"
                 for plugins in groups.values() for p in plugins)
    return _NOTE_USN_PARSED if parsed else _NOTE_USN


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


def _unreadable_link(node) -> str | None:
    """Skip reason for a symlink that does not lead to a regular file in the image (dangling, or
    to a device: a masked systemd unit -> /dev/null), else None. The link target is the evidence.
    Never raises: a check that fails leaves the file to the normal copy."""
    try:
        if not node.is_symlink():
            return None
    except Exception:  # noqa: BLE001 - not a link as far as we can tell
        return None
    try:
        if node.is_file():
            return None  # a link to a regular file is copied (its content)
    except Exception:  # noqa: BLE001 - an unresolvable link is not a regular file
        pass
    try:
        link = str(node.readlink())
    except Exception as e:  # noqa: BLE001
        link = f"<unreadable link: {type(e).__name__}>"
    return f"symlink -> {link} (not a regular file in the image)"


@register
class ExtractTriage:
    name = "extract_triage"
    emits_rows = False  # never writes rows.jsonl: takes no slot in the loader's order
    targets_setting = "triage_targets"
    root_what = "system volume"

    def _start_notes(self, ctx) -> list[str]:
        return [_usn_note(ctx.settings)]

    def _open(self, item, holder, command):
        return _open_windows(item, holder, command)

    def _roots(self, target) -> list[tuple[str, object]]:
        return _roots(target)

    @staticmethod
    def _in_image(drive: str, rel: list[str]) -> str:
        return f"{drive}:/" + "/".join(rel)

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        holder: list = []
        command = ["dissect.target", "Target.open", str(item.path), "copy", self.targets_setting]
        try:
            return self._run(item, ctx, holder, command)
        finally:
            _close_all(holder)

    def _run(self, item, ctx, holder, command) -> StepOutput:
        target, host, failure = self._open(item, holder, command)
        if failure is not None:
            return failure
        extract_dir = ctx.extract_dir or ctx.work_dir / "extracted"
        caps = ctx.settings.extract_max_bytes
        patterns = [p for t in getattr(ctx.settings, self.targets_setting)
                    for p in expand_braces(t)]
        notes: list[str] = self._start_notes(ctx)
        rows: list[dict] = []
        written: list[Path] = []
        matched: set[str] = set()  # exact paths already handled
        seen: dict[str, list[str]] = {}  # lowercased path -> rel of the copy that owns it
        counts = {"done": 0, "skipped": 0, "failed": 0}

        def add(row: dict) -> None:
            rows.append({"extracted_path": "", "size_bytes": "", "sha256": "", "reason": "",
                         "step": "extract_triage", **row})
            counts[row["status"]] += 1

        try:
            roots = self._roots(target)
        except Exception as e:  # noqa: BLE001
            return StepOutput("failed", notes=notes + [f"{self.root_what} unreadable: {e}"],
                              tool="dissect.target", tool_version=_version(), command=command)
        for drive, root in roots:
            for pat in patterns:
                segs = [s for s in pat.split("/") if s]
                try:
                    hits = list(_walk(root, segs, []))
                except Exception as e:  # noqa: BLE001
                    notes.append(f"{self._in_image(drive, [pat])} not searched: {e}")
                    continue
                for node, rel in hits:
                    exact = f"{drive}/{'/'.join(rel)}"
                    if exact in matched:  # same file matched by overlapping patterns
                        continue
                    matched.add(exact)
                    first = seen.get(exact.lower())
                    if first is not None:  # a case variant (distinct on a case-sensitive fs)
                        add({"path_in_image": self._in_image(drive, rel), "status": "skipped",
                             "reason": f"name differs only in case from "
                                       f"{self._in_image(drive, first)}; would collide on the "
                                       f"case-insensitive case folder", **stat_times(node)})
                        continue
                    seen[exact.lower()] = rel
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

    def _copy(self, node, rel, drive, extract_dir, caps, ctx, add, written) -> None:
        name = rel[-1]
        in_image = self._in_image(drive, rel)
        dest = extract_dir.joinpath(drive, *rel)
        times = stat_times(node)
        reason = _bad_path(dest, rel) or _unreadable_link(node)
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


@register
class ExtractTriageLinux(ExtractTriage):
    """Key Linux logs and configs, copied to ``02_extracted/<label>/rootfs/<original path>``."""

    name = "extract_triage_linux"
    targets_setting = "linux_triage_targets"
    root_what = "root file system"

    def _start_notes(self, ctx) -> list[str]:
        return []

    def _open(self, item, holder, command):
        return _open_target(item, holder, command, LINUX_OSES, "linux/unix")

    def _roots(self, target) -> list[tuple[str, object]]:
        return [("rootfs", target.fs.path("/"))]

    @staticmethod
    def _in_image(drive: str, rel: list[str]) -> str:
        return "/" + "/".join(rel)
