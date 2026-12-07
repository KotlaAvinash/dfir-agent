import csv
import hashlib
import os
import stat
from pathlib import Path, PurePosixPath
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


def _run(tmp_path, files, targets=None, caps=None, bad=(), extract_dir=None, groups=None):
    _Target.root = _tree(files, bad)
    kw = {}
    if targets is not None:
        kw["triage_targets"] = targets
    if caps is not None:
        kw["extract_max_bytes"] = caps
    if groups is not None:
        kw["dissect_plugin_groups"] = groups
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


class _LinuxTarget:
    os = "linux"
    hostname = "linhost"
    root = None

    @classmethod
    def open(cls, path):
        t = cls()
        t.fs = SimpleNamespace(path=lambda p: cls.root)
        return t


@pytest.fixture
def linux_env(tmp_path, monkeypatch):
    monkeypatch.setattr(dw, "Target", _LinuxTarget)
    yield tmp_path
    _clear_ro(tmp_path)


def _run_linux(tmp_path, files, osname="linux", targets=None, root=None):
    from dfir.parsers.extract_triage import ExtractTriageLinux
    _LinuxTarget.os = osname
    _LinuxTarget.root = root if root is not None else _tree(files)
    st = Settings(workers=1, tools={})
    if targets is not None:
        st.linux_triage_targets = targets
    ex = tmp_path / "02_extracted" / "E001_linhost"
    ctx = StepContext(case_dir=tmp_path, work_dir=tmp_path / "work", settings=st, extract_dir=ex)
    item = EvidenceItem(evidence_id="E001", path=tmp_path / "x.E01")
    return ExtractTriageLinux().run(item, ctx), ctx, ex


def test_linux_triage_extracts_logs_and_configs(linux_env):
    files = {"var/log/auth.log": b"a", "var/log/auth.log.1": b"b", "etc/passwd": b"p",
             "home/bob/.bash_history": b"h", "home/bob/.ssh/authorized_keys": b"k",
             "etc/unrelated.conf": b"u"}
    out, ctx, ex = _run_linux(linux_env, files)
    assert out.status == "done" and out.artifacts["count"] == 5
    for path in files:
        assert (ex / "rootfs" / path).exists() == (path != "etc/unrelated.conf")
    assert (ex / "rootfs/var/log/auth.log").read_bytes() == b"a"
    rows = {r["path_in_image"]: r for r in _part(ctx)}
    assert set(rows) == {"/var/log/auth.log", "/var/log/auth.log.1", "/etc/passwd",
                         "/home/bob/.bash_history", "/home/bob/.ssh/authorized_keys"}
    r = rows["/var/log/auth.log"]
    assert r["sha256"] == hashlib.sha256(b"a").hexdigest()
    assert r["md5"] == hashlib.md5(b"a").hexdigest()
    assert r["step"] == "extract_triage" and r["status"] == "done"
    assert not any("UsnJrnl" in n for n in out.notes)
    assert out.artifacts["host"] == "linhost"


def test_linux_case_variant_is_indexed_as_skipped_not_dropped(linux_env):
    files = {"home/bob/.bash_history": b"real", "home/Bob/.bash_history": b"other",
             "root/.bash_history": b"r", "root/.BASH_HISTORY": b"decoy"}
    # the second and third patterns overlap the first: the same exact file is deduped silently
    targets = ["{root,home/*}/.bash_history", "home/bob/.bash_history", "root/**"]
    out, ctx, ex = _run_linux(linux_env, files, targets=targets)
    assert out.status == "done" and out.artifacts["count"] == 2
    assert out.artifacts["skipped"] == 2
    rows = _part(ctx)
    assert len(rows) == 4  # one row per distinct file, none silently dropped
    by_path = {r["path_in_image"]: r for r in rows}
    assert by_path["/home/bob/.bash_history"]["status"] == "done"
    assert by_path["/root/.bash_history"]["status"] == "done"
    for variant, first in [("/home/Bob/.bash_history", "/home/bob/.bash_history"),
                           ("/root/.BASH_HISTORY", "/root/.bash_history")]:
        r = by_path[variant]
        assert r["status"] == "skipped" and not r["extracted_path"]
        assert f"name differs only in case from {first}" in r["reason"]
        assert "case-insensitive case folder" in r["reason"]
    assert (ex / "rootfs/home/bob/.bash_history").read_bytes() == b"real"
    assert any("2 file(s) skipped" in n for n in out.notes)


def test_linux_triage_refuses_windows_target(linux_env):
    out, ctx, ex = _run_linux(linux_env, {"etc/passwd": b"p"}, osname="windows")
    assert out.status == "failed"
    assert any("supports linux/unix only" in n for n in out.notes)
    assert not ex.exists()


def _guard_writes(monkeypatch, ex):
    """Refuse (and record) any copy whose destination lies outside the extract dir ``ex``, so a
    regression can never write outside the pytest tmp dir."""
    from dfir.parsers import extract_triage as et
    real, escaped = et.copy_hashed, []

    def guarded(src, dest):
        try:
            Path(os.path.abspath(dest)).relative_to(os.path.abspath(ex))
        except ValueError:
            escaped.append(str(dest))
            raise OSError("test guard: destination outside the extract dir")
        return real(src, dest)

    monkeypatch.setattr(et, "copy_hashed", guarded)
    return escaped


def _files_under(root: Path) -> set[Path]:
    return {Path(dp) / f for dp, _, fns in os.walk(root) for f in fns}


def test_linux_names_with_backslashes_are_skipped_not_written_elsewhere(linux_env, monkeypatch):
    # F1: ext4 allows "\" in a file name; on Windows it is a path separator
    ex = linux_env / "02_extracted" / "E001_linhost"
    escaped = _guard_writes(monkeypatch, ex)
    hostile = {"etc/cron.d/..\\..\\x": b"up", "etc/cron.d/\\abs\\x": b"rooted",
               "etc/cron.d/..\\..\\..\\..\\..\\escape.txt": b"far",
               "etc/systemd/system/a\\x2db.mount": b"unit", "etc/cron.d/ok": b"fine",
               "etc/cron.d/ctl\x01name": b"ctl"}
    out, ctx, ex = _run_linux(linux_env, hostile)
    assert escaped == []
    assert out.status == "done" and out.artifacts["count"] == 1 and out.artifacts["skipped"] == 5
    rows = {r["path_in_image"]: r for r in _part(ctx)}
    for path in hostile:
        r = rows["/" + path]  # path_in_image is kept exact
        if path == "etc/cron.d/ok":
            assert r["status"] == "done"
            continue
        assert r["status"] == "skipped" and not r["extracted_path"], path
        assert "path separator" in r["reason"] or "control character" in r["reason"], r["reason"]
    # only the one good copy (plus the work files) exist: nothing anywhere else under tmp_path
    written = _files_under(linux_env)
    assert {p for p in written if ctx.work_dir not in p.parents} == {ex / "rootfs/etc/cron.d/ok"}


class _Link(_N):
    """A symlink node: ``target`` is what readlink returns; ``resolved`` the node it reaches in the
    image (None: dangling, e.g. a masked unit -> /dev/null that is absent from the image)."""

    def __init__(self, name, target, resolved=None):
        super().__init__(name, None, None if resolved is None else resolved.data)
        self.target, self.resolved = target, resolved

    def is_symlink(self):
        return True

    def is_file(self):
        return self.resolved is not None

    def readlink(self):
        return PurePosixPath(self.target)

    def open(self, mode="rb"):
        if self.resolved is None:
            raise FileNotFoundError(self.target)
        return self.resolved.open(mode)

    def stat(self):
        if self.resolved is None:
            raise FileNotFoundError(self.target)
        return self.resolved.stat()


def test_masked_unit_symlink_is_skipped_not_failed(linux_env):
    # F5: a masked unit is a symlink to /dev/null, dangling in the image
    root = _tree({"etc/systemd/system/real.service": b"[Unit]"})
    units = root.children["etc"].children["systemd"].children["system"]
    units.children["masked.service"] = _Link("masked.service", "/dev/null")
    real = units.children["real.service"]
    units.children["alias.service"] = _Link("alias.service", "real.service", resolved=real)
    out, ctx, ex = _run_linux(linux_env, {}, root=root)
    assert out.status == "done", out.notes
    assert not any("could not be read" in n for n in out.notes)
    rows = {r["path_in_image"]: r for r in _part(ctx)}
    m = rows["/etc/systemd/system/masked.service"]
    assert m["status"] == "skipped" and not m["extracted_path"]
    assert m["reason"] == "symlink -> /dev/null (not a regular file in the image)"
    a = rows["/etc/systemd/system/alias.service"]  # a link to a regular file is copied
    assert a["status"] == "done" and (ex / "rootfs/etc/systemd/system/alias.service").read_bytes() == b"[Unit]"
    assert out.artifacts["count"] == 2 and out.artifacts["skipped"] == 1


def test_symlink_whose_checks_raise_never_stops_the_step(linux_env):
    class Hostile(_N):
        def is_symlink(self):
            raise OSError("broken inode")

        def readlink(self):
            raise OSError("broken inode")

    root = _tree({"etc/passwd": b"p"})
    root.children["etc"].children["shadow"] = Hostile("shadow", None, b"s")
    out, ctx, ex = _run_linux(linux_env, {}, root=root)
    rows = {r["path_in_image"]: r for r in _part(ctx)}
    assert rows["/etc/shadow"]["status"] == "done" and rows["/etc/passwd"]["status"] == "done"
    assert out.status == "done"


def test_usnjrnl_note_true_when_the_usnjrnl_group_is_configured(env):
    # F3: the default plugin groups parse $UsnJrnl:$J, so the note must not say it was not examined
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"h"})
    note = next(n for n in out.notes if "UsnJrnl" in n)
    assert "not examined" not in note
    assert note == ("$UsnJrnl:$J is not copied as a file; its records are parsed by the usnjrnl "
                    "plugin group")


def test_usnjrnl_note_says_not_examined_without_the_usnjrnl_group(env):
    from dfir.parsers import extract_triage as et
    out, ctx, ex = _run(env, {"Windows/System32/config/SYSTEM": b"h"},
                        groups={"evtx": ["evtx"], "mft": ["mft.records"]})
    assert et._NOTE_USN in out.notes and "not examined" in et._NOTE_USN
    assert not any("parsed by the usnjrnl" in n for n in out.notes)


def test_linux_step_is_registered_with_default_targets():
    from dfir.parsers.extract_triage import ExtractTriageLinux
    from dfir.pipeline.base import get_parser
    from dfir.settings import DEFAULT_LINUX_TRIAGE_TARGETS
    assert isinstance(get_parser("extract_triage_linux"), ExtractTriageLinux)
    assert Settings(workers=1, tools={}).linux_triage_targets == DEFAULT_LINUX_TRIAGE_TARGETS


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
