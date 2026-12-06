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

    def __init__(self, name, children=None, data=None, bad=False):
        self.name, self.children, self.data, self.bad = name, children, data, bad

    def is_dir(self):
        return self.children is not None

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


def _tree(files: dict, bad=()):
    root = _N("sysvol", {})
    for path, data in files.items():
        cur = root
        parts = path.split("/")
        for p in parts[:-1]:
            cur = cur.children.setdefault(p, _N(p, {}))
        cur.children[parts[-1]] = _N(parts[-1], None, data, bad=path in bad)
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


def _run(tmp_path, files, targets=None, caps=None, bad=(), extract_dir=None):
    _Target.root = _tree(files, bad)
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


def test_nothing_found_is_failed_and_mentions_usnjrnl(env):
    out, ctx, ex = _run(env, {"Other/x": b"1"})
    assert out.status == "failed" and _part(ctx) == []
    assert any("UsnJrnl" in n for n in out.notes)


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
