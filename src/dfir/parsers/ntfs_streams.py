"""Named NTFS ``$DATA`` streams (``$Extend/$UsnJrnl:$J``) out of a dissect.target image, copied
sparse-aware: all-zero chunks are hashed but left as holes, so a journal whose logical size is
tens of GB of zeros costs only its real records on disk.

dissect 3.22: ``TargetPath.get()`` returns a layered ``RootFilesystemEntry`` whose ``entries``
hold the per-filesystem entries; the NTFS one (``entry.fs.__type__ == "ntfs"``, a
``NtfsFilesystemEntry``) carries the ``dissect.ntfs`` ``MftRecord`` as ``entry.entry``, and
``MftRecord.open(name)`` opens the named ``$DATA`` stream (``FileNotFoundError`` if absent).
"""
from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from pathlib import Path

from dfir.pathsafe import long_path


class CapExceeded(Exception):
    """More bytes would be written than the extract cap allows (the partial file is deleted)."""


def _ntfs_record(entry):
    for e in getattr(entry, "entries", None) or [entry]:
        if getattr(getattr(e, "fs", None), "__type__", None) == "ntfs" and getattr(e, "entry", None) is not None:
            return e.entry
    return None


def open_named_stream(target, drive_root, rel: list[str], stream: str):
    """Binary file object of the named ``$DATA`` stream ``stream`` of the file ``rel`` (names under
    ``drive_root``). Raises when the file is missing, is not on NTFS, or has no such stream.
    ``target`` is the open dissect Target (the resolution itself goes through ``drive_root``)."""
    record = _ntfs_record(drive_root.joinpath(*rel).get())
    if record is None:
        raise ValueError(f"{'/'.join(rel)} is not on an NTFS file system: no named streams")
    return record.open(stream)


def _set_sparse(dest: Path) -> bool:
    """Flag ``dest`` sparse so skipped ranges stay unallocated. False if that is not possible."""
    if os.name != "nt":
        return True  # POSIX file systems leave holes where a write seeks past the end
    fsutil = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "fsutil.exe")
    try:
        r = subprocess.run([fsutil, "sparse", "setflag", str(dest)], capture_output=True,
                           stdin=subprocess.DEVNULL,
                           timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def copy_sparse_hashed(src, dest: Path, cap_bytes: int | None,
                       chunk: int = 1 << 20) -> tuple[str, int, str, int]:
    """Stream the binary file object ``src`` into ``dest``; return (sha256 of all logical bytes,
    logical size, md5, bytes written). All-zero chunks are hashed but not written when ``dest``
    could be flagged sparse (otherwise the zeros are written). Raises ``CapExceeded`` once the bytes
    written pass ``cap_bytes``. An existing read-only ``dest`` is overwritten; the result is
    read-only; a failed copy leaves no partial file."""
    dest = long_path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        os.chmod(dest, stat.S_IWRITE | stat.S_IREAD)
    h, m, n, written = hashlib.sha256(), hashlib.md5(), 0, 0
    zero = bytes(chunk)
    try:
        with dest.open("wb"):
            pass  # create (and truncate) first: fsutil needs an existing file
        sparse = _set_sparse(dest)
        with dest.open("r+b") as fo:
            while data := src.read(chunk):
                h.update(data)
                m.update(data)
                is_zero = data == zero if len(data) == chunk else data.count(0) == len(data)
                if is_zero and sparse:
                    n += len(data)
                    continue
                written += len(data)
                if cap_bytes is not None and written > cap_bytes:
                    raise CapExceeded(f"more than the extract cap of {cap_bytes} bytes would be written")
                fo.seek(n)
                fo.write(data)
                n += len(data)
            if fo.seek(0, os.SEEK_END) < n:
                # a trailing hole: one zero byte at the end gives the logical size (with truncate()
                # `fsutil sparse queryrange` reported the whole extension as allocated)
                fo.seek(n - 1)
                fo.write(b"\0")
        os.chmod(dest, stat.S_IREAD)  # inside the cleanup scope: a failure here leaves no file
    except BaseException:
        try:
            os.chmod(dest, stat.S_IWRITE | stat.S_IREAD)
            dest.unlink()
        except OSError:
            pass
        raise
    return h.hexdigest(), n, m.hexdigest(), written
