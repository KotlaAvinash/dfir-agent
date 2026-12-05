"""Safe unpacking of zip / 7z / tar triage packages into ``02_extracted/<label>/``.

The archive is only read. Members are streamed (never ``extractall``) through one gate that blocks
absolute paths, ``..``, drive letters, links, Windows-illegal or reserved names and case-insensitive
duplicates, and stops at the size / file-count / compression-ratio caps (zip-bomb guard). Every file
written is hashed while it is written and made read-only; the parent (single process) writes the
Plan D ``_index.csv`` (step ``unpack``), so there is no merge race. KAPE / Velociraptor layouts
(``C/...``, ``uploads/auto/C%3A/...``) keep their relative paths.
"""
from __future__ import annotations

import csv
import os
import re
import shutil
import stat as statmod
import subprocess
import tarfile
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from dfir.activity import ActivityLog, OutputFile, describe_file
from dfir.intake.manifest import EvidenceItem, Manifest, build_manifest
from dfir.pathsafe import bad_path
from dfir.settings import Settings
from dfir.store.artifacts import INDEX_COLUMNS, fmt_time, write_hashed, write_index_part

_ACTOR = "system:unpack"
_RATIO_FLOOR = 1024 * 1024  # a small file may compress extremely well without being a bomb
_DRIVE = re.compile(r"^[A-Za-z]:")
_EVENT_CHUNK = 500  # files declared per activity record
INDEX_NAME = "_index.csv"
NOT_INSTALLED = "7-Zip not installed"
PASSWORD = "password required"
WRONG_PASSWORD = "password not accepted"


@dataclass
class UnpackResult:
    files: list[Path] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    error: str | None = None
    limitation: str | None = None  # a cap stopped the unpack early (files so far are kept)
    rows: list[dict] = field(default_factory=list)  # _index.csv rows (done, skipped, failed)


class _Stop(Exception):
    """A cap was hit; the whole unpack stops."""


def _split(name: str) -> tuple[list[str] | None, str | None]:
    """(components, None) for a safe member name, else (None, reason)."""
    n = name.replace("\\", "/")
    if n.startswith("/"):
        return None, "absolute path"
    if _DRIVE.match(n):
        return None, "drive letter in path"
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if ".." in parts:
        return None, "parent directory (..) in path"
    if not parts:
        return None, "empty name"
    return parts, None


class _Sink:
    """Receives members from any archive format; applies every safety rule and cap."""

    def __init__(self, dest: Path, settings: Settings, archive_size: int):
        self.dest = dest
        self.settings = settings
        self.archive_size = max(archive_size, 1)
        self.res = UnpackResult()
        self.total = 0
        self.seen: set[str] = set()
        self.base = dest.parent.parent  # the case folder: extracted_path is stored relative to it

    def skip(self, name: str, reason: str) -> None:
        self.res.skipped.append((name, reason))
        self.res.rows.append({"path_in_image": name, "status": "skipped", "reason": reason,
                              "step": "unpack"})

    def _stop(self, reason: str) -> None:
        self.res.limitation = reason
        self.res.rows.append({"path_in_image": "", "status": "failed", "reason": reason,
                              "step": "unpack"})
        raise _Stop(reason)

    def add(self, name: str, opener, packed: int | None = None, mtime: str = "") -> None:
        """Write one member. ``opener()`` returns a binary file object. ``packed``: its compressed
        size (zip) for the per-member ratio; None -> the ratio is measured over the archive."""
        s = self.settings
        if len(self.res.files) >= s.archive_max_files:
            self._stop(f"file count cap of {s.archive_max_files} reached; the rest of the archive "
                       "was not unpacked")
        parts, why = _split(name)
        if parts is None:
            self.skip(name, why)
            return
        rel = "/".join(parts)
        if rel.lower() == INDEX_NAME:
            self.skip(name, f"a member named {INDEX_NAME} would overwrite the unpack index")
            return
        if rel.lower() in self.seen:
            self.skip(name, "duplicate name (names are case-insensitive on Windows)")
            return
        dest = self.dest.joinpath(*parts)
        why = bad_path(dest, parts)
        if why is None:
            try:
                dest.resolve().relative_to(self.dest.resolve())
            except ValueError:
                why = "path escapes the destination folder"
        if why:
            self.skip(name, why)
            return
        self.seen.add(rel.lower())
        so_far = self.total

        def check(n: int) -> None:
            if so_far + n > s.archive_max_total_bytes:
                self._stop(f"total size cap of {s.archive_max_total_bytes} bytes reached at {name}")
            if so_far + n > max(_RATIO_FLOOR, s.archive_max_ratio * self.archive_size):
                self._stop(f"compression ratio above {s.archive_max_ratio}:1 (possible zip bomb); "
                           "unpacking stopped")
            if packed is not None:  # header sizes are forgeable: never trust more than the file size
                if n > max(_RATIO_FLOOR, s.archive_max_ratio * max(min(packed, self.archive_size), 1)):
                    self._stop(f"compression ratio above {s.archive_max_ratio}:1 at {name} "
                               "(possible zip bomb); unpacking stopped")

        try:
            with opener() as fi:
                sha, n, md5 = write_hashed(fi, dest, check)
        except _Stop:
            raise
        except Exception as e:  # noqa: BLE001  one bad member must not stop the rest
            self.res.rows.append({"path_in_image": name, "status": "failed", "step": "unpack",
                                  "reason": f"{type(e).__name__}: {e}"})
            return
        self.total += n
        self.res.files.append(dest)
        try:
            ext = dest.relative_to(self.base).as_posix()
        except ValueError:
            ext = str(dest)
        self.res.rows.append({"path_in_image": rel, "extracted_path": ext, "size_bytes": n,
                              "sha256": sha, "md5": md5, "mtime_utc": mtime, "status": "done", "reason": "",
                              "step": "unpack"})


def _unpack_zip(path: Path, sink: _Sink, password: str | None = None) -> str | None:
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        return f"not a readable zip: {e}"
    with z:
        infos = z.infolist()
        encrypted = [i for i in infos if not i.is_dir() and i.flag_bits & 0x1]
        if encrypted:
            if not password:
                return PASSWORD
            pwd = password.encode("utf-8")
            try:  # the traditional (ZipCrypto) header check; AES zips need 7-Zip
                with z.open(encrypted[0], pwd=pwd) as fh:
                    fh.read(1)
            except RuntimeError:
                return WRONG_PASSWORD
            except NotImplementedError:
                return "unsupported zip encryption (AES): unpack it with 7-Zip first"
            except Exception:  # noqa: BLE001  a damaged member is reported per member below
                pass
            z.setpassword(pwd)
        for zi in infos:
            if zi.is_dir():
                continue
            mode = zi.external_attr >> 16
            if statmod.S_ISLNK(mode):
                sink.skip(zi.filename, "symbolic link not unpacked")
                continue
            if statmod.S_IFMT(mode) not in (0, statmod.S_IFREG):
                sink.skip(zi.filename, "special file not unpacked")
                continue
            try:
                mt = fmt_time(datetime(*zi.date_time))
            except (ValueError, TypeError):
                mt = ""
            sink.add(zi.filename, lambda zi=zi: z.open(zi), packed=zi.compress_size, mtime=mt)
    return None


def _unpack_tar(path: Path, sink: _Sink) -> str | None:
    try:
        tf = tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError, EOFError) as e:
        return f"not a readable tar: {e}"
    with tf:
        try:
            for m in tf:
                if m.isdir():
                    continue
                if m.issym() or m.islnk():
                    sink.skip(m.name, "link not unpacked")
                    continue
                if not m.isfile():
                    sink.skip(m.name, "special file not unpacked")
                    continue
                sink.add(m.name, lambda m=m: tf.extractfile(m), mtime=fmt_time(m.mtime))
        except (tarfile.TarError, OSError, EOFError) as e:
            return f"tar read error: {e}"
    return None


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill the process and its children (a .cmd wrapper would otherwise leave 7z running)."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
    proc.kill()
    try:
        proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def _tree_size(root: Path) -> int:
    total = 0
    for dp, _dn, fn in os.walk(root):
        for f in fn:
            try:
                total += os.lstat(os.path.join(dp, f)).st_size
            except OSError:
                pass
    return total


def _run7z(exe: Path, args: list[str], timeout: int = 3600) -> subprocess.CompletedProcess:
    return subprocess.run([str(exe), *args], capture_output=True, text=True, errors="replace",
                          stdin=subprocess.DEVNULL, timeout=timeout)


def _unpack_7z(path: Path, sink: _Sink, exe: Path, password: str | None = None) -> str | None:
    s = sink.settings
    pw = [f"-p{password}"] if password else []
    bad_pw = WRONG_PASSWORD if password else PASSWORD
    try:
        lst = _run7z(exe, ["l", "-slt", *pw, "--", str(path)], timeout=600)
    except (OSError, subprocess.SubprocessError) as e:
        return f"7-Zip failed: {type(e).__name__}"  # never format e: it can carry the command line
    text = (lst.stdout or "") + (lst.stderr or "")
    if lst.returncode != 0:
        if "password" in text.lower() or "encrypted" in text.lower():
            return bad_pw
        return f"7-Zip could not list the archive (exit {lst.returncode})"
    entries: list[dict] = []
    cur: dict = {}
    after = False
    for line in text.splitlines():
        if line.startswith("----------"):
            after = True
            continue
        if not after:
            continue
        if not line.strip():
            if cur.get("Path"):
                entries.append(cur)
            cur = {}
        elif " = " in line:
            k, _, v = line.partition(" = ")
            cur[k.strip()] = v.strip()
    if cur.get("Path"):
        entries.append(cur)
    files = [e for e in entries if e.get("Folder") != "+" and not e.get("Attributes", "").startswith("D")]
    if any(e.get("Encrypted") == "+" for e in files) and not password:
        return PASSWORD
    if len(files) > s.archive_max_files:
        sink.res.limitation = (f"file count {len(files)} exceeds the cap of {s.archive_max_files}; "
                               "archive not unpacked")
        sink.res.rows.append({"path_in_image": "", "status": "failed", "step": "unpack",
                              "reason": sink.res.limitation})
        return None
    declared = sum(int(e["Size"]) for e in files if e.get("Size", "").isdigit())
    if declared > s.archive_max_total_bytes or declared > max(_RATIO_FLOOR,
                                                              s.archive_max_ratio * sink.archive_size):
        sink.res.limitation = (f"declared unpacked size {declared} bytes exceeds the size or "
                               f"{s.archive_max_ratio}:1 ratio cap; archive not unpacked")
        sink.res.rows.append({"path_in_image": "", "status": "failed", "step": "unpack",
                              "reason": sink.res.limitation})
        return None
    work = sink.base / "_system" / "work"  # a short path; never inside the evidence or 02_extracted
    work.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix="u7-", dir=work))
    try:
        limit = min(s.archive_max_total_bytes,
                    max(_RATIO_FLOOR, s.archive_max_ratio * sink.archive_size))
        try:
            proc = subprocess.Popen([str(exe), "x", f"-o{stage}", "-y", "-aoa", *pw, "--", str(path)],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, errors="replace")
        except OSError as e:
            return f"7-Zip failed: {type(e).__name__}"  # never format e: it can carry the command line
        exceeded = None
        deadline = time.monotonic() + 3600
        while True:
            try:
                out, _ = proc.communicate(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                if _tree_size(stage) > limit:
                    exceeded = (f"unpacked size passed the cap while extracting "
                                f"(limit {limit} bytes: size cap or {s.archive_max_ratio}:1 ratio); "
                                "archive not fully unpacked")
                elif time.monotonic() > deadline:
                    exceeded = "7-Zip timed out; archive not unpacked"
                if exceeded:
                    _kill_tree(proc)
                    break
        if exceeded:
            sink.res.limitation = exceeded
            sink.res.rows.append({"path_in_image": "", "status": "failed", "step": "unpack",
                                  "reason": exceeded})
            return None
        if proc.returncode not in (0, 1):  # 1 = warnings
            return bad_pw if "password" in (out or "").lower() else f"7-Zip failed (exit {proc.returncode})"
        for p in sorted(stage.rglob("*")):
            if p.is_symlink():
                sink.skip(p.relative_to(stage).as_posix(), "link not unpacked")
            elif p.is_file():
                sink.add(p.relative_to(stage).as_posix(), lambda p=p: p.open("rb"))
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return None


def unpack_archive(item: EvidenceItem, dest: Path, settings: Settings,
                   password: str | None = None) -> UnpackResult:
    """Unpack ``item.path`` into ``dest``. Never raises: failures are ``error`` / ``limitation``.
    ``password`` (an analyst's answer, used for this call only) opens zip (ZipCrypto) and 7z."""
    dest = Path(dest)
    path = Path(item.path)
    try:
        size = path.stat().st_size
    except OSError as e:
        return UnpackResult(error=f"archive unreadable: {e}")
    sink = _Sink(dest, settings, size)
    low = path.name.lower()
    try:
        with path.open("rb") as fh:
            magic = fh.read(6)
        if magic[:4] == b"PK\x03\x04" or magic[:4] in (b"PK\x05\x06", b"PK\x07\x08"):
            err = _unpack_zip(path, sink, password)
        elif magic[:6] == b"7z\xbc\xaf\x27\x1c":
            exe = settings.tools.get("7z")
            if exe is None or not Path(exe).exists():
                return UnpackResult(error=NOT_INSTALLED)
            dest.mkdir(parents=True, exist_ok=True)
            err = _unpack_7z(path, sink, Path(exe), password)
        elif magic[:2] == b"\x1f\x8b" or low.endswith(".tar"):
            err = _unpack_tar(path, sink)  # .tar.gz / .tgz (a plain .gz of one file is not a tar)
        else:
            err = "unsupported archive format"
    except _Stop:
        err = None
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
    if password:  # the password is on the 7z command line: no error, note or index row may carry it
        def scrub(t):
            return t.replace(password, "***") if isinstance(t, str) else t
        err = scrub(err)
        sink.res.limitation = scrub(sink.res.limitation)
        sink.res.skipped = [(scrub(a), scrub(b)) for a, b in sink.res.skipped]
        for r in sink.res.rows:  # text only: member paths must never be rewritten
            r["reason"] = scrub(r.get("reason", ""))
    sink.res.error = err
    if err and not sink.res.files:
        sink.res.rows = []
    elif err:  # keep (and index) what was already written; the error travels with the index
        sink.res.rows.append({"path_in_image": "", "status": "failed", "step": "unpack",
                              "reason": f"unpacking stopped early: {err}"})
    return sink.res


# --- intake integration ------------------------------------------------------------------

def _read_index(index: Path) -> list[dict]:
    with index.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _out(dest_file: Path, row: dict) -> OutputFile:
    p = dest_file
    if not row.get("md5") and p.is_file():  # an index from before md5 was recorded: hash it now
        return describe_file(p, p.suffix.lstrip(".").lower() or "binary")
    size = int(row["size_bytes"]) if str(row.get("size_bytes", "")).isdigit() else None
    return OutputFile(str(p), str(p.parent), p.name, p.suffix.lstrip(".").lower() or "binary",
                      size, row.get("sha256") or None, md5=row.get("md5") or None)


def expand_archives(manifest: Manifest, case, settings: Settings, activity: ActivityLog | None,
                    limitations: list[str], passwords: dict[str, str] | None = None
                    ) -> list[EvidenceItem]:
    """Unpack every archive item (once; resumed runs reuse the index), then identify the unpacked
    files as ordinary items with ``parent_evidence``. ``manifest`` is updated in place.
    Returns the child items dropped because their archive changed (the caller clears their rows).
    An unpacked archive item becomes ``unpacked`` and its other children ``listed`` (neither is a
    report limitation); one that could not be unpacked stays ``unsupported``."""
    dropped: list[EvidenceItem] = []
    archives = [i for i in manifest.items
                if i.kind == "archive" and i.parent_evidence is None and i.label]
    for a in archives:
        dest = case.extracted_dir / a.label
        index = dest / INDEX_NAME
        if a.evidence_id in manifest.changed:
            stale = [i for i in manifest.items if i.parent_evidence == a.evidence_id]
            dropped += stale
            manifest.items = [i for i in manifest.items if i.parent_evidence != a.evidence_id]
        rows: list[dict] | None = None
        if index.is_file() and a.evidence_id not in manifest.changed:
            try:
                rows = _read_index(index)  # resume: the archive is unchanged and was unpacked
            except (OSError, csv.Error):
                rows = None
        if rows is None:
            res = unpack_archive(a, dest, settings, (passwords or {}).get(a.evidence_id))
            if res.error and not res.files:
                reason = f"archive not unpacked: {res.error}"
                a.notes.append(reason)
                limitations.append(f"{a.path.name}: {reason}")
                _log(activity, a, "failed", reason, [], error=res.error)
                continue
            rows = res.rows
            try:
                write_index_part(index, rows)
            except OSError as e:
                limitations.append(f"{a.path.name}: unpack index not written: {e}")
            outs = [_out(dest.joinpath(*r["path_in_image"].split("/")), r)
                    for r in rows if r["status"] == "done"]
            for k in range(0, len(outs), _EVENT_CHUNK):
                _log(activity, a, "done", f"unpacked {a.path.name}", outs[k:k + _EVENT_CHUNK])
            if index.is_file():
                _log(activity, a, "done", f"unpack index for {a.path.name}",
                     [describe_file(index, "csv", rows=len(rows))])
        done = [r for r in rows if r["status"] == "done"]
        skipped = [r for r in rows if r["status"] == "skipped"]
        cap = [r["reason"] for r in rows if r["status"] == "failed" and not r["path_in_image"]]
        failed = [r for r in rows if r["status"] == "failed" and r["path_in_image"]]
        if failed:
            a.notes.append(f"{len(failed)} archive member(s) could not be unpacked (see _index.csv)")
            limitations.append(f"{a.path.name}: {len(failed)} archive member(s) could not be "
                               "unpacked (corrupt or unreadable; see _index.csv)")
        a.notes.append(f"unpacked {len(done)} file(s) to 02_extracted/{a.label}")
        if skipped:
            a.notes.append(f"{len(skipped)} archive member(s) skipped (see _index.csv)")
            limitations.append(f"{a.path.name}: {len(skipped)} archive member(s) skipped "
                               "(unsafe or unwritable names; see _index.csv)")
        for c in cap:
            a.notes.append(c)
            limitations.append(f"{a.path.name}: {c}")
        if not (failed and not done):
            a.status = "unpacked"  # the content is what gets parsed: not an unsupported item
            a.notes = [n for n in a.notes if n != f"no M1 playbook for {a.kind}"]
        if not dest.is_dir():
            continue
        existing = Manifest(list(manifest.items))
        existing.log_ids = manifest.log_ids
        built = build_manifest([dest], existing=existing, exclude={index.resolve()})
        under = {i.path for i in built.items if _inside(i.path, dest)}
        for it in built.items:
            if it.path in under and not it.source_key:  # sources: set by dfir.intake.log_sources
                it.parent_evidence = a.evidence_id
                rel = it.path.relative_to(dest.resolve()).as_posix()
                if not any(n.startswith("path_in_archive:") for n in it.notes):
                    it.notes.append(f"path_in_archive:{rel}")
                if it.kind == "archive":
                    it.notes.append("nested archive not unpacked")
                elif it.status == "unsupported" and it.kind in _LISTED_KINDS:
                    it.status = "listed"  # an unparsed child of a triage package: listed, not a limitation
        manifest.items = built.items
        manifest.changed = list(dict.fromkeys([*manifest.changed, *built.changed]))
    return dropped


_LISTED_KINDS = {"unknown", "text_document"}  # plain/unrecognised files; other kinds stay limitations


def _inside(p: Path, root: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _log(activity: ActivityLog | None, a: EvidenceItem, status: str, message: str,
         outputs: list[OutputFile], error: str | None = None) -> None:
    if activity is None:
        return
    try:
        activity.event("identification", "artifact_written", _ACTOR, "unpack", status=status,
                       evidence_id=a.evidence_id, outputs=outputs, message=message, error=error,
                       inputs=[{"path": str(a.path), "evidence_id": a.evidence_id}])
    except Exception:  # noqa: BLE001  logging never raises into a run
        pass
