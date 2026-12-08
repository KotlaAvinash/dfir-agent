import csv
import hashlib
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from dfir.intake.manifest import EvidenceItem
from dfir.parsers import dissect_windows as dw
from dfir.parsers.extract_triage import ExtractTriage
from dfir.pipeline.base import StepContext
from dfir.settings import Settings

T0 = 1709287200.0  # 2024-03-01T10:00:00Z


class _N:
    """Minimal in-memory dissect-like path: name, is_dir, iterdir, open, stat."""

    def __init__(self, name, children=None, data=None, bad=False, streams=None):
        self.name, self.children, self.data, self.bad = name, children, data, bad
        self.streams = streams or {}  # named $DATA streams of the record

    def is_dir(self):
        return self.children is not None

    def joinpath(self, *parts):
        cur = self
        for p in parts:
            cur = next(k for k in cur.children.values() if k.name.lower() == p.lower())
        return cur

    def get(self):
        """Imitates TargetPath.get(): a RootFilesystemEntry whose ``entries`` hold the layered entries;
        the NTFS one has ``fs.__type__ == "ntfs"`` and ``entry`` (the MftRecord) with ``open(name)``."""
        rec = SimpleNamespace(open=self._open_stream)
        return SimpleNamespace(entries=[SimpleNamespace(fs=SimpleNamespace(__type__="ntfs"), entry=rec)])

    def _open_stream(self, name=""):
        import io
        if name not in self.streams:
            raise FileNotFoundError(f"no $DATA stream named {name}")
        return io.BytesIO(self.streams[name])

    def iterdir(self):
        return iter(self.children.values())

    def open(self, mode="rb"):
        import io
        if self.bad:
            raise OSError("unreadable sector")
        return io.BytesIO(self.data)

    def stat(self):
        return SimpleNamespace(st_size=len(self.data or b""), st_mtime=T0, st_atime=T0 + 1,
                               st_ctime=T0 + 2)


def _tree(files: dict, bad=(), streams=None):
    root = _N("sysvol", {})
    for path, data in files.items():
        cur = root
        parts = path.split("/")
        for p in parts[:-1]:
            cur = cur.children.setdefault(p, _N(p, {}))
        cur.children[parts[-1]] = _N(parts[-1], None, data, bad=path in bad,
                                     streams=(streams or {}).get(path))
    return root


class _Target:
    os = "windows"
    hostname = "HOST1"
    root = None

    @classmethod
    def open(cls, path):
        t = cls()
        t.fs = SimpleNamespace(path=lambda p: cls.root if p == "sysvol" else _N("none", None, b""))
        return t

    def __getattr__(self, attr):
        from dissect.target.exceptions import PluginNotFoundError
        raise PluginNotFoundError(attr)


def _clear_ro(root: Path):
    for dp, _, fns in os.walk(root):
        for f in fns:
            try:
                os.chmod(Path(dp) / f, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(dw, "Target", _Target)
    yield tmp_path
    _clear_ro(tmp_path)


def _run(tmp_path, files, targets=None, caps=None, bad=(), extract_dir=None, streams=None):
    _Target.root = _tree(files, bad, streams)
    kw = {}
    if targets is not None:
        kw["triage_targets"] = targets
    if caps is not None:
        kw["extract_max_bytes"] = caps
    st = Settings(workers=1, tools={}, **kw)
    ex = extract_dir or tmp_path / "02_extracted" / "E001_HOST1"
    ctx = StepContext(case_dir=tmp_path, work_dir=tmp_path / "work", settings=st, extract_dir=ex)
    item = EvidenceItem(evidence_id="E001", path=tmp_path / "x.E01")
    return ExtractTriage().run(item, ctx), ctx, ex


def _part(ctx):
    with (ctx.work_dir / "index_part.csv").open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def test_mirrors_original_paths(env):
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"hive",
                              "Windows/Prefetch/A.EXE-1.pf": b"pf",
                              "Users/bob/NTUSER.DAT": b"nt", "Other/ignored.txt": b"no"})
    assert out.status == "done"
    assert (ex / "C/Windows/System32/config/SYSTEM").read_bytes() == b"hive"
    assert (ex / "C/Windows/Prefetch/A.EXE-1.pf").read_bytes() == b"pf"
    assert (ex / "C/Users/bob/NTUSER.DAT").read_bytes() == b"nt"
    assert not (ex / "C/Other").exists()
    assert out.artifacts["count"] == 3 and out.artifacts["skipped"] == 0
    assert out.artifacts["extracted_index"] == str(ctx.work_dir / "index_part.csv")
    fmts = {o.file: o.format for o in out.outputs}
    assert fmts["SYSTEM"] == "registry_hive" and fmts["NTUSER.DAT"] == "registry_hive"
    assert fmts["A.EXE-1.pf"] == "prefetch"


def test_index_has_hash_and_times(env):
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"hive"})
    (row,) = _part(ctx)
    assert row["path_in_image"] == "C:/Windows/System32/config/SYSTEM"
    assert row["sha256"] == hashlib.sha256(b"hive").hexdigest() and row["size_bytes"] == "4"
    assert row["md5"] == hashlib.md5(b"hive").hexdigest()
    assert row["mtime_utc"] == "2024-03-01T10:00:00Z" and row["atime_utc"] == "2024-03-01T10:00:01Z"
    assert row["ctime_utc"] == "2024-03-01T10:00:02Z" and row["btime_utc"] == ""
    assert row["status"] == "done" and row["step"] == "extract_triage"
    assert Path(row["extracted_path"]) == ex / "C/Windows/System32/config/SYSTEM" or \
        row["extracted_path"].endswith("C/Windows/System32/config/SYSTEM")


def test_files_read_only(env):
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"hive"})
    assert not os.access(ex / "C/Windows/System32/config/SYSTEM", os.W_OK)


def test_rerun_overwrites_read_only_without_duplicates(env):
    files = {"Windows/System32/config/SYSTEM": b"hive", "Windows/Prefetch/A.pf": b"pf"}
    _run(env, files)
    out, ctx, ex = _run(env, {**files, "Windows/System32/config/SYSTEM": b"hive2"})
    assert out.status == "done"
    assert (ex / "C/Windows/System32/config/SYSTEM").read_bytes() == b"hive2"
    rows = _part(ctx)
    assert len(rows) == 2 and len({r["path_in_image"] for r in rows}) == 2


def test_long_or_illegal_path_skipped_with_reason(env):
    long_name = "x" * 200 + ".pf"
    out, ctx, ex = _run(env, {f"Windows/Prefetch/{long_name}": b"1",
                              "Windows/System32/Tasks/a|b": b"2",
                              "Windows/System32/Tasks/trail.": b"3",
                              "Windows/System32/Tasks/ok": b"4"})
    rows = {r["path_in_image"].rsplit("/", 1)[1]: r for r in _part(ctx)}
    assert rows[long_name]["status"] == "done"  # past 259 characters: written through \\?\ (Plan H2 M4)
    assert rows["a|b"]["status"] == "skipped" and "illegal" in rows["a|b"]["reason"]
    assert rows["trail."]["status"] == "skipped"
    assert rows["ok"]["status"] == "done"
    assert out.status == "done" and out.artifacts["count"] == 2 and out.artifacts["skipped"] == 2
    assert not (ex / "C/Windows/System32/Tasks/a|b").exists()


def test_size_cap_skipped(env):
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"x" * 10,
                              "Windows/System32/config/SAM": b"y" * 3},
                        caps={"*": 5})
    rows = {r["path_in_image"].rsplit("/", 1)[1]: r for r in _part(ctx)}
    assert rows["SYSTEM"]["status"] == "skipped" and "size" in rows["SYSTEM"]["reason"]
    assert rows["SAM"]["status"] == "done"
    assert not (ex / "C/Windows/System32/config/SYSTEM").exists()


def test_brace_and_star_globs_expand(env):
    files = {"Users/a/AppData/Local/Google/Chrome/User Data/Default/History": b"h",
             "Users/a/AppData/Local/Google/Chrome/User Data/Default/Cookies": b"c",
             "Users/a/AppData/Local/Google/Chrome/User Data/Default/Other": b"o",
             "Windows/System32/Tasks/Microsoft/Windows/Foo/Bar": b"t",
             "Users/a/AppData/Roaming/Mozilla/Firefox/Profiles/p.default/places.sqlite": b"s"}
    out, ctx, ex = _run(env, files, targets=[
        "Users/*/AppData/Local/Google/Chrome/User Data/*/{History,Cookies}",
        "Windows/System32/Tasks/**",
        "Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite"])
    got = {r["path_in_image"].split("/", 1)[1] for r in _part(ctx)}
    assert got == {"Users/a/AppData/Local/Google/Chrome/User Data/Default/History",
                   "Users/a/AppData/Local/Google/Chrome/User Data/Default/Cookies",
                   "Windows/System32/Tasks/Microsoft/Windows/Foo/Bar",
                   "Users/a/AppData/Roaming/Mozilla/Firefox/Profiles/p.default/places.sqlite"}
    assert {o.format for o in out.outputs if o.file == "History"} == {"sqlite"}


def test_matching_is_case_insensitive_and_deduplicated(env):
    out, ctx, ex = _run(env, {"windows/system32/config/system": b"h"},
                        targets=["Windows/System32/config/SYSTEM", "Windows/System32/config/{SYSTEM,SAM}"])
    assert len(_part(ctx)) == 1 and out.artifacts["count"] == 1


def test_one_unreadable_file_does_not_stop_others(env):
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"h",
                              "Windows/System32/config/SAM": b"s"},
                        bad=("Windows/System32/config/SYSTEM",))
    rows = {r["path_in_image"].rsplit("/", 1)[1]: r for r in _part(ctx)}
    assert rows["SYSTEM"]["status"] == "failed" and "unreadable" in rows["SYSTEM"]["reason"]
    assert rows["SAM"]["status"] == "done"
    assert out.status == "partial"
    assert not (ex / "C/Windows/System32/config/SYSTEM").exists()


def test_nothing_found_is_failed(env):
    out, ctx, ex = _run(env, {"Other/x": b"1"})
    assert out.status == "failed" and _part(ctx) == []
    assert not any("UsnJrnl" in n for n in out.notes)  # $J is extracted now: no "out of scope" note


def test_bad_path_skips_reserved_names_and_deep_folders(tmp_path):
    from dfir.parsers.extract_triage import _bad_path
    base = tmp_path / "x"
    for name in ("NUL", "con.txt", "COM1", "aux.dat"):
        why = _bad_path(base / name, [name])
        assert why and "reserved" in why, name
    assert _bad_path(base / "nullable.txt", ["nullable.txt"]) is None
    deep = Path("C:/" + "/".join(["d" * 49] * 5))  # 253 chars: file path still <= 259
    assert 247 < len(str(deep)) and len(str(deep / "f")) <= 259
    assert _bad_path(deep / "f", ["f"]) is None  # long paths are written through \\?\
    from dfir.pathsafe import MAX_LONG
    why = _bad_path(Path("C:/" + "/".join(["d" * 100] * 400)) / "f", ["f"])
    assert why and f"longer than {MAX_LONG}" in why
    from dfir.pathsafe import bad_path
    assert "folder path longer than 247" in bad_path(deep / "f", ["f"])  # the plain rule is unchanged


@pytest.mark.skipif(os.name != "nt", reason="\\\\?\\ long paths are a Windows feature")
def test_destination_between_260_and_32k_is_extracted_via_long_path(env):
    import shutil
    from dfir.pathsafe import long_path
    base = env / "/".join(["d" * 50] * 6)  # ~300 characters before the file even starts
    ex = base / "02_extracted" / "E001_HOST1"
    try:
        out, ctx, _ = _run(env, {"Windows/System32/config/SYSTEM": b"hive"}, extract_dir=ex)
        dest = ex / "C/Windows/System32/config/SYSTEM"
        assert len(str(dest)) > 260
        assert out.status == "done" and out.artifacts["skipped"] == 0
        (row,) = _part(ctx)
        assert row["status"] == "done" and row["sha256"] == hashlib.sha256(b"hive").hexdigest()
        assert long_path(dest).read_bytes() == b"hive"
        assert str(long_path(dest)).startswith("\\\\?\\")
        assert [o.file for o in out.outputs if o.file == "SYSTEM"] == ["SYSTEM"]
    finally:
        def onexc(func, p, exc):
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        top = env / ("d" * 50)
        if top.exists():
            shutil.rmtree(long_path(top), onexc=onexc)


# --- EZ inputs and $UsnJrnl:$J (task 4) ---------------------------------------------------------

def _seg_overlap(a: str, b: str) -> bool:
    """Some file name matches both single-segment globs (enough for the shapes the catalog uses)."""
    import fnmatch
    a, b = a.lower(), b.lower()
    return (fnmatch.fnmatchcase(a.replace("*", "x"), b) or fnmatch.fnmatchcase(b.replace("*", "x"), a)
            or fnmatch.fnmatchcase(a.replace("*", ""), b) or fnmatch.fnmatchcase(b.replace("*", ""), a))


def _overlap(a: list[str], b: list[str]) -> bool:
    """Some path matches both segment lists; ``**`` stands for zero or more folders."""
    if not a and not b:
        return True
    if a and a[0] == "**":
        return _overlap(a[1:], b) or (bool(b) and _overlap(a, b[1:]))
    if b and b[0] == "**":
        return _overlap(a, b[1:]) or (bool(a) and _overlap(a[1:], b))
    if not a or not b:
        return False
    return _seg_overlap(a[0], b[0]) and _overlap(a[1:], b[1:])


def test_default_targets_cover_ez_inputs():
    from dfir.eztools.catalog import cli_tools
    from dfir.parsers.extract_triage import expand_braces
    from dfir.settings import DEFAULT_TRIAGE_TARGETS
    targets = [t.split("/") for p in DEFAULT_TRIAGE_TARGETS for t in expand_braces(p)]
    checked = 0
    for tool in cli_tools():
        for glob in tool.inputs:
            if glob == "$Extend/$J" or glob.lower().endswith(".evtx"):
                continue  # $J comes from $Extend/$UsnJrnl:$J; event logs from the evtx step
            for one in expand_braces(glob):
                checked += 1
                assert any(_overlap(one.split("/"), t) for t in targets), f"{tool.name}: {one}"
    assert checked >= 10
    assert "$Extend/$UsnJrnl:$J" in DEFAULT_TRIAGE_TARGETS


def test_default_targets_and_caps_values():
    from dfir.settings import DEFAULT_TRIAGE_TARGETS
    st = Settings(workers=1, tools={})
    assert st.extract_max_bytes["$J"] == 4294967296 and st.extract_max_bytes["$MFT"] == 4294967296
    for t in ("Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}{,.LOG1,.LOG2}",
              "Windows/AppCompat/Programs/{Amcache.hve,Amcache.hve.LOG1,Amcache.hve.LOG2,RecentFileCache.bcf}",
              "Users/*/{NTUSER.DAT,NTUSER.DAT.LOG1,NTUSER.DAT.LOG2}",
              "Users/*/AppData/Local/Microsoft/Windows/{UsrClass.dat,UsrClass.dat.LOG1,UsrClass.dat.LOG2}",
              "Windows/System32/sru/*", "$LogFile", "$Extend/$UsnJrnl:$J", "$Recycle.Bin/*/$I*",
              "Users/*/AppData/Local/ConnectedDevicesPlatform/*/{ActivitiesCache.db,ActivitiesCache.db-wal}"):
        assert t in DEFAULT_TRIAGE_TARGETS, t
    assert DEFAULT_TRIAGE_TARGETS.index("Windows/Prefetch/*.pf") < DEFAULT_TRIAGE_TARGETS.index("$MFT")
    assert not any(t in DEFAULT_TRIAGE_TARGETS for t in (
        "Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}", "Users/*/NTUSER.DAT",
        "Windows/System32/sru/SRUDB.dat", "Windows/AppCompat/Programs/Amcache.hve"))


@pytest.fixture
def sparse_ok(monkeypatch):
    from dfir.parsers import ntfs_streams
    monkeypatch.setattr(ntfs_streams, "_set_sparse", lambda p: True)


def test_extract_usnjrnl_stream(env, sparse_ok):
    import dfir.parsers.extract_triage as et
    assert not hasattr(et, "_NOTE_USN")
    j = bytes(3 << 20) + b"USN-record" * 10  # a sparse head of zeros, then records
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"hive",
                              "Windows/System32/config/SYSTEM.LOG1": b"log1",
                              "$Extend/$UsnJrnl": b"", "$LogFile": b"lf",
                              "$Recycle.Bin/S-1-5-21-1/$IABC.txt": b"i"},
                        streams={"$Extend/$UsnJrnl": {"$J": j, "$Max": b"m"}})
    assert out.status == "done"
    dest = ex / "C" / "$Extend" / "$J"  # MFTECmd's $Extend/$J input
    assert dest.read_bytes() == j
    assert not (ex / "C" / "$Extend" / "$UsnJrnl").exists()
    rows = {r["path_in_image"]: r for r in _part(ctx)}
    row = rows["C:/$Extend/$UsnJrnl:$J"]
    assert row["status"] == "done" and row["size_bytes"] == str(len(j))
    assert row["sha256"] == hashlib.sha256(j).hexdigest() and row["md5"] == hashlib.md5(j).hexdigest()
    assert row["mtime_utc"] == "2024-03-01T10:00:00Z" and row["step"] == "extract_triage"
    assert row["extracted_path"].replace("\\", "/").endswith("C/$Extend/$J")
    assert {"C:/Windows/System32/config/SYSTEM.LOG1", "C:/$LogFile",
            "C:/$Recycle.Bin/S-1-5-21-1/$IABC.txt"} <= set(rows)
    assert {o.file: o.format for o in out.outputs}["$J"] == "binary"
    assert not any("UsnJrnl" in n for n in out.notes)


def test_extract_usnjrnl_stream_failure_is_a_failed_row(env, sparse_ok):
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"hive", "$Extend/$UsnJrnl": b""},
                        streams={"$Extend/$UsnJrnl": {"$Max": b"m"}})  # the record has no $J stream
    rows = {r["path_in_image"]: r for r in _part(ctx)}
    row = rows["C:/$Extend/$UsnJrnl:$J"]
    assert row["status"] == "failed" and "FileNotFoundError" in row["reason"] and "$J" in row["reason"]
    assert rows["C:/Windows/System32/config/SYSTEM"]["status"] == "done"  # the extraction went on
    assert out.status == "partial"
    assert not (ex / "C" / "$Extend" / "$J").exists()


_NO_J = "no $UsnJrnl:$J on C: (journal absent or disabled); the file system journal was not examined"


def test_extract_usnjrnl_absent_on_ntfs_is_a_note(env, sparse_ok):
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"hive", "$MFT": b"m"})
    assert out.status == "done" and sorted(r["path_in_image"] for r in _part(ctx)) == [
        "C:/$MFT", "C:/Windows/System32/config/SYSTEM"]  # no row for the absent journal
    assert out.notes.count(_NO_J) == 1


def test_extract_usnjrnl_absent_not_ntfs_is_silent(env, sparse_ok):
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"hive"})  # no $MFT: not NTFS
    assert out.status == "done" and [r["path_in_image"] for r in _part(ctx)] == [
        "C:/Windows/System32/config/SYSTEM"]
    assert not any("UsnJrnl" in n for n in out.notes)


# --- stream routing is confined to the last path segment (fix round 1) ----------------------------

def _files_under(root: Path) -> set[str]:
    return {f for _, _, fns in os.walk(root) for f in fns}


def test_split_stream_rules():
    from dfir.parsers.extract_triage import _split_stream
    assert _split_stream("Windows/System32/config/SAM") == ("Windows/System32/config/SAM", "", None)
    assert _split_stream("$Extend/$UsnJrnl:$J") == ("$Extend/$UsnJrnl", "$J", None)
    assert _split_stream("$Secure:$SDS") == ("$Secure", "$SDS", None)
    for bad in ("C:/Windows/System32/config/SAM", "Users/*/a:b/c", "a:../../x", "$Extend/$UsnJrnl:a/b",
                "$Extend/$UsnJrnl:..", "$Extend/$UsnJrnl:", "$Extend/:$J", "x:a\\b", "x:..\\..\\y",
                "x:$J*", "x:a?", "x:[ab]", "x:a:b"):
        path, stream, why = _split_stream(bad)
        assert why and stream == "", bad


def test_drive_letter_target_is_not_routed(env, sparse_ok):
    out, ctx, ex = _run(env, {"Windows/System32/config/SAM": b"s"},
                        targets=["C:/Windows/System32/config/SAM"])
    assert _part(ctx) == []
    assert any("C:/Windows/System32/config/SAM" in n for n in out.notes)
    assert _files_under(env) == {"index_part.csv"}


def test_colon_in_middle_segment_is_not_routed(env, sparse_ok):
    out, ctx, ex = _run(env, {"Users/u/a": b""}, targets=["Users/*/a:b/c"],
                        streams={"Users/u/a": {"b/c": b"x"}})
    assert _part(ctx) == [] and any("Users/*/a:b/c" in n for n in out.notes)
    assert _files_under(env) == {"index_part.csv"}


def test_stream_dotdot_is_rejected(env, sparse_ok):
    out, ctx, ex = _run(env, {"a": b""}, targets=["a:../../escaped"],
                        streams={"a": {"../../escaped": b"x"}})
    assert _part(ctx) == [] and any("a:../../escaped" in n for n in out.notes)
    assert "escaped" not in _files_under(env)


def test_stream_with_slash_is_rejected(env, sparse_ok):
    out, ctx, ex = _run(env, {"$Extend/$UsnJrnl": b""}, targets=["$Extend/$UsnJrnl:a/b"],
                        streams={"$Extend/$UsnJrnl": {"a/b": b"x"}})
    assert _part(ctx) == [] and any("$Extend/$UsnJrnl:a/b" in n for n in out.notes)
    assert _files_under(env) == {"index_part.csv"}


def test_copy_stream_destination_must_stay_inside_extract_dir(env, sparse_ok):
    """The last guard, below the name rules: a destination outside extract_dir is skipped."""
    root = _tree({"a": b""}, streams={"a": {"../../x": b"x"}})
    rows, written = [], []
    ex = env / "02_extracted" / "E001_HOST1"
    ctx = SimpleNamespace(case_dir=env)
    ExtractTriage._copy_stream(None, root, root.children["a"], ["a"], "../../x", "C", ex, {}, ctx,
                               rows.append, written)
    (row,) = rows
    assert row["status"] == "skipped" and "outside" in row["reason"] and written == []
    assert "x" not in _files_under(env)


def test_extract_usnjrnl_cap_skips(env, sparse_ok):
    j = bytes(1 << 20) + b"r" * 100
    out, ctx, ex = _run(env, {"$Extend/$UsnJrnl": b""}, targets=["$Extend/$UsnJrnl:$J"],
                        caps={"$J": 50, "*": 1 << 30}, streams={"$Extend/$UsnJrnl": {"$J": j}})
    (row,) = _part(ctx)
    assert row["status"] == "skipped" and "cap" in row["reason"] and "50" in row["reason"]
    assert not (ex / "C" / "$Extend" / "$J").exists()
    # the cap is on bytes written, not on the (sparse) logical size
    out, ctx, ex = _run(env, {"$Extend/$UsnJrnl": b""}, targets=["$Extend/$UsnJrnl:$J"],
                        caps={"$J": 1 << 20, "*": 10}, streams={"$Extend/$UsnJrnl": {"$J": j}})
    (row,) = _part(ctx)
    assert row["status"] == "done" and row["size_bytes"] == str(len(j))
