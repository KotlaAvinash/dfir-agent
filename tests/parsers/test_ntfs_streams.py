import hashlib
import io
import os
import stat
from types import SimpleNamespace

import pytest

from dfir.parsers import ntfs_streams as ns
from dfir.parsers.ntfs_streams import CapExceeded, copy_sparse_hashed, open_named_stream

CH = 16


def _data():
    # zero chunks before, between and after the data, and a short zero tail
    return (bytes(CH * 3) + b"A" * CH + bytes(CH * 2) + b"B" * 5 + bytes(CH - 5)
            + bytes(CH * 4) + bytes(7))


def _writable(p):
    if p.exists():
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)


@pytest.mark.parametrize("sparse_ok", [True, False])
def test_copy_sparse_hashed_hashes_zero_chunks(tmp_path, monkeypatch, sparse_ok):
    calls = []
    monkeypatch.setattr(ns, "_set_sparse", lambda p: calls.append(p) or sparse_ok)
    data = _data()
    dest = tmp_path / "out dir" / "$Extend" / "$J"
    try:
        sha, size, md5, written = copy_sparse_hashed(io.BytesIO(data), dest, None, chunk=CH)
        assert sha == hashlib.sha256(data).hexdigest() and md5 == hashlib.md5(data).hexdigest()
        assert size == len(data)
        assert dest.read_bytes() == data  # the holes read back as zeros, the size is the logical size
        assert written == (2 * CH if sparse_ok else len(data))  # only non-zero chunks when sparse
        assert len(calls) == 1
        assert not os.access(dest, os.W_OK)
    finally:
        _writable(dest)


def test_copy_sparse_hashed_real_sparse_flag(tmp_path):
    """Whatever the platform does with the sparse flag, the content and hashes are the same."""
    data = _data()
    dest = tmp_path / "j"
    try:
        sha, size, md5, written = copy_sparse_hashed(io.BytesIO(data), dest, None, chunk=CH)
        assert dest.read_bytes() == data and sha == hashlib.sha256(data).hexdigest()
        assert written in (2 * CH, len(data))
    finally:
        _writable(dest)


@pytest.mark.skipif(os.name != "nt", reason="NTFS sparse allocation")
def test_copy_sparse_leaves_holes_unallocated(tmp_path):
    import ctypes
    dest = tmp_path / "j"
    data = bytes(8 << 20) + b"R" * (1 << 20) + bytes(8 << 20)  # one 1 MiB data chunk between holes
    try:
        sha, size, md5, written = copy_sparse_hashed(io.BytesIO(data), dest, None)
        if written == len(data):
            pytest.skip("the sparse flag could not be set here")
        hi = ctypes.c_ulong(0)
        on_disk = ctypes.windll.kernel32.GetCompressedFileSizeW(str(dest), ctypes.byref(hi)) + (hi.value << 32)
        assert dest.stat().st_size == len(data)
        assert written == 1 << 20
        assert on_disk <= (1 << 20) + (256 << 10), on_disk  # the data and the last byte's unit, not the holes
        assert dest.read_bytes() == data
    finally:
        _writable(dest)


def test_copy_sparse_hashed_overwrites_read_only(tmp_path, monkeypatch):
    monkeypatch.setattr(ns, "_set_sparse", lambda p: True)
    dest = tmp_path / "j"
    try:
        copy_sparse_hashed(io.BytesIO(b"old" * 100), dest, None, chunk=CH)
        copy_sparse_hashed(io.BytesIO(bytes(CH) + b"new"), dest, None, chunk=CH)
        assert dest.read_bytes() == bytes(CH) + b"new"
    finally:
        _writable(dest)


def test_copy_sparse_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(ns, "_set_sparse", lambda p: True)
    dest = tmp_path / "j"
    # mostly zeros: the logical size is far over the cap, the bytes written are not
    big_hole = bytes(CH * 100) + b"x" * CH
    try:
        sha, size, md5, written = copy_sparse_hashed(io.BytesIO(big_hole), dest, CH, chunk=CH)
        assert size == len(big_hole) and written == CH
    finally:
        _writable(dest)
    with pytest.raises(CapExceeded):
        copy_sparse_hashed(io.BytesIO(b"x" * CH * 3), dest, CH * 2, chunk=CH)
    assert not dest.exists()


def test_copy_sparse_cap_counts_zeros_when_not_sparse(tmp_path, monkeypatch):
    monkeypatch.setattr(ns, "_set_sparse", lambda p: False)
    dest = tmp_path / "j"
    with pytest.raises(CapExceeded):
        copy_sparse_hashed(io.BytesIO(bytes(CH * 10)), dest, CH * 2, chunk=CH)
    assert not dest.exists()


def test_copy_sparse_read_error_leaves_no_file(tmp_path, monkeypatch):
    monkeypatch.setattr(ns, "_set_sparse", lambda p: True)

    class Bad(io.BytesIO):
        def read(self, n=-1):
            if self.tell() >= CH:
                raise OSError("unreadable sector")
            return super().read(n)

    dest = tmp_path / "j"
    with pytest.raises(OSError):
        copy_sparse_hashed(Bad(b"y" * CH * 4), dest, None, chunk=CH)
    assert not dest.exists()


def test_copy_sparse_read_only_failure_leaves_no_file(tmp_path, monkeypatch):
    monkeypatch.setattr(ns, "_set_sparse", lambda p: True)
    real = os.chmod

    def chmod(p, mode):
        if mode == stat.S_IREAD:
            raise PermissionError("denied")
        return real(p, mode)

    monkeypatch.setattr(ns.os, "chmod", chmod)
    dest = tmp_path / "j"
    with pytest.raises(PermissionError):
        copy_sparse_hashed(io.BytesIO(b"z" * CH), dest, None, chunk=CH)
    assert not dest.exists()


@pytest.mark.skipif(os.name != "nt", reason="fsutil is Windows only")
def test_set_sparse_runs_fsutil_without_stdin(tmp_path, monkeypatch):
    seen = {}

    def run(argv, **kw):
        seen.update(argv=argv, **kw)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(ns.subprocess, "run", run)
    assert ns._set_sparse(tmp_path / "a b" / "j") is True
    assert isinstance(seen["argv"], list) and seen["argv"][0].lower().endswith("fsutil.exe")
    assert seen["argv"][1:3] == ["sparse", "setflag"] and seen["stdin"] is ns.subprocess.DEVNULL


class _Rec:
    """Imitates dissect.ntfs MftRecord.open(name): a named $DATA stream, FileNotFoundError if absent."""

    def __init__(self, streams):
        self.streams = streams

    def open(self, name=""):
        if name not in self.streams:
            raise FileNotFoundError(f"no $DATA stream {name!r}")
        return io.BytesIO(self.streams[name])


class _Path:
    def __init__(self, entries, kids=None):
        self.entries, self.kids = entries, kids or {}

    def joinpath(self, *parts):
        cur = self
        for p in parts:
            cur = cur.kids[p]
        return cur

    def get(self):  # a dissect RootFilesystemEntry: .entries lists the layered entries
        return SimpleNamespace(entries=self.entries)


def _ntfs_entry(streams):
    return SimpleNamespace(fs=SimpleNamespace(__type__="ntfs"), entry=_Rec(streams))


def test_open_named_stream_opens_the_record_stream():
    usn = _Path([SimpleNamespace(fs=SimpleNamespace(__type__="virtual")), _ntfs_entry({"$J": b"jj", "$Max": b"m"})])
    root = _Path([], {"$Extend": _Path([], {"$UsnJrnl": usn})})
    with open_named_stream(None, root, ["$Extend", "$UsnJrnl"], "$J") as fh:
        assert fh.read() == b"jj"
    with pytest.raises(FileNotFoundError):
        open_named_stream(None, root, ["$Extend", "$UsnJrnl"], "$Nope")


def test_open_named_stream_not_ntfs_raises():
    root = _Path([], {"f": _Path([SimpleNamespace(fs=SimpleNamespace(__type__="fat"), entry=None)])})
    with pytest.raises(ValueError, match="NTFS"):
        open_named_stream(None, root, ["f"], "$J")
