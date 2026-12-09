import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

import pytest

from dfir.intake.manifest import EvidenceItem
from dfir.parsers import dissect_windows as dw
from dfir.parsers.dissect_windows import DissectEvtxExtract, DissectWindows, record_to_row
from dfir.pipeline.base import StepContext
from dfir.settings import Settings

FIX = json.loads((Path(__file__).parent.parent / "fixtures" / "dissect_records.json")
                 .read_text(encoding="utf-8"))


def test_prefetch_row():
    r = record_to_row(FIX["prefetch"], "prefetch", "E001", "WS01")
    assert r["kind"] == "event"
    assert r["ts_utc"] == "2024-03-01T10:00:00+00:00" and r["process"] == "EVIL.EXE"
    assert r["raw_ref"].startswith("E001:prefetch:") and r["host"] == "WS01"
    assert r["artifact"] == "prefetch"
    assert r["object_path"].endswith("evil.exe")
    assert "_classification" not in r["extra"] and "_version" not in r["extra"]
    assert r["extra"]["_source"].endswith(".pf")
    # F2: a record's own path field wins; Dissect's _source (on real records the image path) is
    # only the fallback for a record that carries no artifact path at all
    assert r["source_file"] == FIX["prefetch"]["path"]
    r = record_to_row({k: v for k, v in FIX["prefetch"].items() if k != "path"}, "prefetch", "E1", "H")
    assert r["source_file"] == FIX["prefetch"]["_source"]


def test_evtx_row_tz_converted_and_fields():
    r = record_to_row(FIX["evtx"], "evtx", "E001", "WS01")
    assert r["ts_utc"] == "2024-03-01T08:05:00+00:00"
    assert r["user"] == "WS01\\bob" and r["pid"] == 4321
    assert r["process"] is None
    assert r["raw_ref"].endswith("Security.evtx#777")
    assert r["source_file"].endswith("Security.evtx")


def test_runkeys_and_users_rows():
    r = record_to_row(FIX["runkeys"], "runkeys", "E001", "WS01")
    assert r["object_path"] == "C:\\ProgramData\\upd.exe" and r["process"] is None
    u = record_to_row(FIX["users"], "users", "E001", "WS01")
    assert u["ts_utc"] is None and u["user"] == "S-1-5-21-1-2-3-1001"
    assert u["message"].startswith("users: ")


def test_naive_datetime_is_utc_and_first_datetime_used():
    rec = {"_generated": datetime(2030, 1, 1), "other": "x",
           "when": datetime(2024, 3, 1, 10, 0, 0), "later": datetime(2025, 1, 1)}
    r = record_to_row(rec, "amcache", "E1", "H")
    assert r["ts_utc"] == "2024-03-01T10:00:00+00:00"
    aware = {"ts": datetime(2024, 3, 1, 12, 0, tzinfo=timezone(timedelta(hours=2)))}
    assert record_to_row(aware, "x", "E1", "H")["ts_utc"] == "2024-03-01T10:00:00+00:00"


class _Weird:
    def __str__(self):
        return "weird!"


def test_bytes_and_datetimes_json_safe():
    rec = {"ts": datetime(2024, 3, 1, 10), "blob": b"\x00\xff", "p": PurePosixPath("/a/b"),
           "lst": [b"\x01", datetime(2024, 1, 1), _Weird()], "d": {"k": b"\x02"},
           "f": float("nan"), "w": _Weird(), "s": "bad\ud800"}
    r = record_to_row(rec, "x", "E", "H")
    json.dumps(r)  # no TypeError
    assert r["extra"]["blob"] == "00ff"
    assert r["extra"]["p"] == "/a/b" and r["extra"]["w"] == "weird!"
    assert r["extra"]["lst"][0] == "01" and r["extra"]["lst"][1].startswith("2024-01-01")


def test_message_truncated_to_8_fields():
    rec = {f"k{i}": i for i in range(12)}
    rec["nullf"] = None
    r = record_to_row(rec, "x", "E", "H")
    assert r["message"].count("=") == 8 and r["message"].startswith("x: k0=0")
    assert len(r["extra"]) == 12 + 1


IMG = "F:/ev/disk.E01"  # Dissect sets _source = target.path (the image) on every real record


def test_new_windows_records_map():
    dt1, dt2 = datetime(2024, 3, 1, 10), datetime(2024, 3, 2, 11)
    sb = record_to_row({"ts_mtime": None, "ts_atime": dt1, "regf_mtime": dt2, "path": "C:\\x",
                        "username": "bob", "regf_hive_path": "sysvol/users/bob/ntuser.dat",
                        "_source": IMG}, "shellbags", "E1", "H")
    assert sb["ts_utc"] == "2024-03-01T10:00:00+00:00" and sb["user"] == "bob"
    assert sb["source_file"] == "sysvol/users/bob/ntuser.dat"
    assert sb["raw_ref"] == "E1:shellbags:sysvol/users/bob/ntuser.dat#"
    us = record_to_row({"ts": dt1, "usn": 0, "path": "c:/a.txt", "reason": "FILE_CREATE",
                        "source": "DATA_MANAGEMENT", "_source": IMG}, "usnjrnl", "E1", "H")
    assert us["raw_ref"].endswith("#0") and us["source_file"] == "c:/a.txt"
    mp = record_to_row({"ts": dt1, "source_log": "sysvol/programdata/x/MPLog-1.log", "threat": "x",
                        "_source": IMG}, "defender.mplog", "E1", "H")
    assert mp["source_file"] == "sysvol/programdata/x/MPLog-1.log"
    assert mp["extra"]["_source"] == IMG  # kept, only no longer the source file


def test_source_flag_string_is_never_a_path():
    # usnjrnl's `source` is a flag string: neither the source file nor the object path
    us = record_to_row({"ts": datetime(2024, 3, 1), "usn": 5, "source": "DATA_MANAGEMENT",
                        "_source": IMG}, "usnjrnl", "E1", "H")
    assert us["object_path"] is None
    assert us["source_file"] == IMG and us["raw_ref"] == f"E1:usnjrnl:{IMG}#5"
    # a path-typed `source` (flow.record path fields are not str) is used for both
    r = record_to_row({"ts": datetime(2024, 3, 1), "source": PurePosixPath("/root/.bash_history"),
                       "_source": IMG}, "commandhistory", "E1", "H")
    assert r["source_file"] == "/root/.bash_history" and r["object_path"] == "/root/.bash_history"
    # no artifact path at all: the image (Dissect's _source) is the fallback
    r = record_to_row({"ts": datetime(2024, 3, 1), "name": "x", "_source": IMG}, "users", "E1", "H")
    assert r["source_file"] == IMG


def test_message_field_record_message():
    r = record_to_row({"ts": datetime(2024, 3, 1), "service": "sshd", "pid": 42,
                       "message": "Accepted password for bob from 192.0.2.7",
                       "source": "/var/log/auth.log", "_source": IMG}, "authlog", "E1", "H")
    assert r["message"] == "authlog: sshd[42]: Accepted password for bob from 192.0.2.7"
    assert r["pid"] == 42 and r["source_file"] == "/var/log/auth.log"
    r = record_to_row({"ts": datetime(2024, 3, 1), "service": "cron", "message": "job ran"},
                      "syslog", "E1", "H")
    assert r["message"] == "syslog: cron: job ran"


def test_src_ip_from_utmp():
    dt = datetime(2024, 3, 1)
    r = record_to_row({"ts": dt, "ut_user": "bob", "ut_addr": "192.0.2.9", "ut_host": "x"},
                      "wtmp", "E1", "H")
    assert r["user"] == "bob" and r["src_ip"] == "192.0.2.9"
    r = record_to_row({"ts": dt, "ut_user": "bob", "ut_addr": "not-an-ip", "ut_host": "198.51.100.1"},
                      "wtmp", "E1", "H")
    assert r["src_ip"] == "198.51.100.1"


def test_default_plugin_names_exist_in_installed_dissect(known_dissect_names):
    from dissect.target.plugins.os.windows._os import WindowsPlugin
    known = known_dissect_names(WindowsPlugin)  # OS-plugin exports such as users
    groups = Settings(workers=1, tools={}).dissect_plugin_groups
    missing = [p for ps in groups.values() for p in ps if p not in known]
    assert not missing, missing
    assert {"mft", "usnjrnl", "registry_activity", "defender", "sru"} <= set(groups)


def test_mft_runs_with_macb_aggregation(tmp_path, monkeypatch):
    calls = []

    def mft(**kw):
        calls.append(kw)
        yield _Rec({"ts": datetime(2024, 1, 1), "path": "c:/a.txt", "macb": "M.C."})

    item, ctx = _setup(tmp_path, {"mft.records": mft}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert calls == [{"macb": True}]
    assert out.status == "done"
    assert len(out.rows_file.read_text(encoding="utf-8").splitlines()) == 1


# ---- run() control flow with a fake target ----

class _P:
    def __init__(self, name, files=None, children=None, is_dir=True):
        self.name, self._files, self._children, self._dir = name, files, children or [], is_dir

    def is_dir(self):
        return self._dir

    def iterdir(self):
        return iter(self._children)

    @property
    def suffix(self):
        return PurePosixPath(self.name).suffix

    def open(self, mode="rb"):
        import io
        return io.BytesIO(self._files)


class _FS:
    def __init__(self, with_logs=True):
        self.with_logs = with_logs

    def path(self, p):
        if self.with_logs and p.lower().endswith("winevt/logs"):
            return _P("logs", children=[_P("Security.evtx", b"EVTXDATA", is_dir=False),
                                        _P("note.txt", b"x", is_dir=False)])
        return _P("none", is_dir=False)


class _Rec:
    def __init__(self, d):
        self.d = d

    def _asdict(self):
        return dict(self.d)


class _FakeTarget:
    os = "windows"
    hostname = "FAKEHOST"
    plugins = {}
    with_logs = True

    @classmethod
    def open(cls, path):
        t = cls()
        t.fs = _FS(cls.with_logs)
        return t

    def __getattr__(self, attr):
        # Mirror dissect.target.Target: unknown attributes are resolved as plugin
        # functions and raise PluginNotFoundError (not AttributeError).
        from dissect.target.exceptions import PluginNotFoundError
        raise PluginNotFoundError(f"Can't find plugin with function `{attr}`")

    def get_function(self, name):
        from dissect.target.exceptions import UnsupportedPluginError
        spec = self.plugins[name]
        if spec == "unsupported":
            raise UnsupportedPluginError("nope")
        return object(), lambda **kw: spec(**kw)


def _gen_ok():
    yield _Rec({"ts": datetime(2024, 1, 1), "name": "A.EXE"})
    yield _Rec({"ts": datetime(2024, 1, 2), "name": "B.EXE"})


def _gen_boom():
    yield _Rec({"ts": datetime(2024, 1, 3), "name": "C"})
    raise RuntimeError("corrupt hive")


def _setup(tmp_path, plugins, monkeypatch, osname="windows", logs=True, engine="dissect"):
    """``engine``: artifact_engine for every key (these tests exercise the Dissect plugin machinery,
    so by default Dissect owns every artifact; the EZ composition tests pass their own)."""
    from dfir.eztools.catalog import DEFAULT_ARTIFACT_ENGINE
    _FakeTarget.plugins = plugins
    _FakeTarget.os = osname
    _FakeTarget.with_logs = logs
    monkeypatch.setattr(dw, "Target", _FakeTarget)
    engines = engine if isinstance(engine, dict) else {k: engine for k in DEFAULT_ARTIFACT_ENGINE}
    st = Settings(workers=1, tools={}, dissect_plugin_groups={"all": list(plugins)} if plugins else {},
                  artifact_engine=engines)
    ctx = StepContext(case_dir=tmp_path, work_dir=tmp_path / "work", settings=st,
                      params={"group": "all", "plugins": list(plugins)})
    item = EvidenceItem(evidence_id="E001", path=tmp_path / "x.E01")
    return item, ctx


def test_target_without_close_does_not_fail_step(tmp_path, monkeypatch):
    # Regression: real dissect Targets raise PluginNotFoundError for unknown
    # attributes such as `close`; cleanup must not turn a good parse into a failure.
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert out.status == "done", out.notes


def test_run_partial_with_skips_and_midstream_errors(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok, "evtx": "unsupported", "runkeys": _gen_boom},
                       monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert out.status == "partial"
    lines = [json.loads(x) for x in out.rows_file.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 3 and {r["artifact"] for r in lines} == {"prefetch", "runkeys"}
    assert lines[0]["host"] == "FAKEHOST"
    assert "evtx: not present on this image" in out.notes  # B2: not a skip, a note
    assert any(n.startswith("plugin runkeys stopped after 1 records:") for n in out.notes)
    assert out.artifacts == {"host": "FAKEHOST"}  # I5: EVTX extraction is its own step now
    assert not (ctx.work_dir / "evtx").exists()
    assert out.tool == "dissect.target" and out.tool_version
    assert out.command == ["dissect.target", "Target.open", str(item.path),
                           "plugins=prefetch,evtx,runkeys"]


def test_evtx_extract_step(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {}, monkeypatch)
    out = DissectEvtxExtract().run(item, ctx)
    assert out.status == "done" and out.rows_file is None
    evtx_dir = Path(out.artifacts["evtx_dir"])
    assert out.artifacts["host"] == "FAKEHOST" and out.artifacts["count"] == 1
    assert (evtx_dir / "Security.evtx").read_bytes() == b"EVTXDATA"
    assert not (evtx_dir / "note.txt").exists()
    assert out.tool == "dissect.target" and out.command[:3] == ["dissect.target", "Target.open", str(item.path)]


def test_evtx_extract_independent_of_plugins(tmp_path, monkeypatch):
    # I5: a crashing artifact plugin can no longer cost Hayabusa its EVTX input.
    def crash():
        raise SystemError("plugin blew up")
    item, ctx = _setup(tmp_path, {"prefetch": crash}, monkeypatch)
    assert DissectEvtxExtract().run(item, ctx).status == "done"


def test_run_done_when_all_ok_and_failed_when_no_rows(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok}, monkeypatch)
    assert DissectWindows().run(item, ctx).status == "done"

    def crash():
        raise SystemError("plugin blew up")
    item, ctx = _setup(tmp_path / "b", {"prefetch": crash}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert out.status == "failed" and out.notes


def test_group_with_only_unsupported_plugins_is_done_no_data(tmp_path, monkeypatch):
    # "unsupported" makes the fake Target.get_function raise dissect.target's real
    # UnsupportedPluginError, as Target.get_function does when no plugin fits the image
    item, ctx = _setup(tmp_path, {"browser.history": "unsupported", "lnk": "unsupported"}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert out.status == "done"
    assert out.notes == ["no data: browser.history, lnk not present on this image"]
    assert out.rows_file.read_text(encoding="utf-8") == ""
    log = (ctx.work_dir / "dissect.log").read_text(encoding="utf-8").splitlines()
    assert log[0].startswith("plugin=browser.history records=0 status=unsupported reason=nope")
    # the same when the unsupported error is raised by the record iterator (namespace plugins)

    def lazy():
        from dissect.target.exceptions import UnsupportedPluginError
        raise UnsupportedPluginError("No browser history found")
        yield  # noqa: unreachable - makes this a generator
    item, ctx = _setup(tmp_path / "b", {"browser.history": lazy}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert (out.status, out.notes) == ("done", ["no data: browser.history not present on this image"])


def test_zero_rows_with_any_other_error_still_fails(tmp_path, monkeypatch):
    from dissect.target.exceptions import PluginError
    for other in (_gen_boom_first, lambda: (_ for _ in ()).throw(PluginError("broken"))):
        item, ctx = _setup(tmp_path / str(id(other)), {"lnk": "unsupported", "users": other}, monkeypatch)
        out = DissectWindows().run(item, ctx)
        assert out.status == "failed", out.notes
        assert not any(n.startswith("no data:") for n in out.notes)
    # a bad record (skipped) in an otherwise empty group is not "no data" either
    item, ctx = _setup(tmp_path / "c", {"lnk": "unsupported", "users": _gen_only_bad}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert out.status == "failed" and not any(n.startswith("no data:") for n in out.notes)


def _gen_empty():
    return
    yield  # noqa: unreachable - makes this a generator


def test_unsupported_plugin_beside_good_ones_is_a_note_not_partial(tmp_path, monkeypatch):
    # benchmark2 B2: prefetch is off on Windows Server; Dissect raises UnsupportedPluginError.
    # The artifact is not on the image: a note, and the step stays done.
    item, ctx = _setup(tmp_path, {"prefetch": "unsupported", "runkeys": _gen_ok}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert out.status == "done", out.notes
    assert "prefetch: not present on this image" in out.notes
    assert not any("skipped" in n for n in out.notes)
    log = (ctx.work_dir / "dissect.log").read_text(encoding="utf-8")
    assert "plugin=prefetch records=0 status=unsupported reason=nope" in log
    # the same when the record iterator raises it (namespace plugins)

    def lazy():
        from dissect.target.exceptions import UnsupportedPluginError
        raise UnsupportedPluginError("No prefetch files found")
        yield  # noqa: unreachable - makes this a generator
    item, ctx = _setup(tmp_path / "b", {"prefetch": lazy, "runkeys": _gen_ok}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert (out.status, out.notes) == ("done", ["prefetch: not present on this image"])


def test_unsupported_plugin_with_a_real_error_is_still_partial(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"prefetch": "unsupported", "runkeys": _gen_boom, "users": _gen_ok},
                       monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert out.status == "partial"
    assert "prefetch: not present on this image" in out.notes
    assert any(n.startswith("plugin runkeys stopped after 1 records:") for n in out.notes)


def test_group_whose_plugins_ran_but_found_nothing_is_done_no_data(tmp_path, monkeypatch):
    # benchmark2 B3: every defender plugin ran fine with 0 records -> the step was "failed" with
    # no note at all. Nothing failed: it is "no data", with the reason said.
    plugins = {"defender.quarantine": _gen_empty, "defender.exclusions": _gen_empty}
    item, ctx = _setup(tmp_path, plugins, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert (out.status, out.notes) == (
        "done", ["no data: defender.quarantine, defender.exclusions returned no records"])
    # some ran empty, some are not on the image: both said
    plugins = {"defender.quarantine": _gen_empty, "defender.mplog": "unsupported"}
    item, ctx = _setup(tmp_path / "b", plugins, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert out.status == "done"
    assert out.notes == ["defender.mplog: not present on this image",
                         "no data: defender.quarantine returned no records"]


def _gen_boom_first():
    raise RuntimeError("corrupt hive")
    yield  # noqa: unreachable - makes this a generator


def _gen_only_bad():
    yield _UnconvertibleRec()


# ---- B2: the real failure is raised INSIDE Dissect's generator by flow.record's `command` type ----

def _run_key_record():
    """A record descriptor with a real flow.record `command` field, as RunKeyRecord has."""
    from flow.record import RecordDescriptor
    return RecordDescriptor("test/windows/registry/run", [
        ("datetime", "ts"), ("wstring", "name"), ("command", "command"), ("string", "key")])


_B2_VALUES = ["C:\\Windows\\a.exe -x", 'C:\\Program Files\\bad.exe "unclosed arg', "C:\\Windows\\c.exe /q"]


def _gen_b2():
    """Like dissect's RunKeysPlugin.runkeys: the record (and its command field) is built inside
    the generator, so shlex's "No closing quotation" is raised by the generator itself."""
    Rec = _run_key_record()
    for i, v in enumerate(_B2_VALUES):
        yield Rec(ts=datetime(2024, 1, 1 + i), name=f"k{i}", command=v, key="HKLM\\...\\Run")


def test_b2_fixture_really_dies_inside_the_generator():
    it = _gen_b2()
    next(it)
    with pytest.raises(ValueError, match="No closing quotation"):
        next(it)


def test_b2_unbalanced_quotes_keep_the_rest_of_the_plugin(tmp_path, monkeypatch):
    from flow.record.fieldtypes import command
    original = command.__dict__["_split"]
    item, ctx = _setup(tmp_path, {"runkeys": _gen_b2, "prefetch": _gen_ok}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    rows = [json.loads(x) for x in out.rows_file.read_text(encoding="utf-8").splitlines()]
    assert [r["extra"]["name"] for r in rows if r["artifact"] == "runkeys"] == ["k0", "k1", "k2"]
    assert 'bad.exe "unclosed arg' in rows[1]["extra"]["command"]  # the value is kept, not split
    assert "runkeys: 1 command value(s) not split (unbalanced quotes)" in out.notes
    assert not any("stopped" in n for n in out.notes)
    assert command.__dict__["_split"] is original  # only patched while the parse runs
    with pytest.raises(ValueError):  # and really restored
        list(_gen_b2())


def test_dead_iterator_after_only_bad_records_does_not_say_stopped_after_0(tmp_path, monkeypatch):
    def gen():
        yield _UnconvertibleRec()
        raise RuntimeError("corrupt hive")
    item, ctx = _setup(tmp_path, {"runkeys": gen}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert not any("after 0 records" in n for n in out.notes), out.notes
    assert any(n.startswith("plugin runkeys stopped before any row was written: corrupt hive")
               for n in out.notes)


def test_describe_gives_tool_version_and_command(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok}, monkeypatch)
    ctx.params = {"group": "execution", "plugins": ["prefetch", "shimcache"]}
    info = DissectWindows().describe(item, ctx)
    assert info["tool"] == "dissect.target" and info["tool_version"]
    assert info["command"] == ["dissect.target", "Target.open", str(item.path), "plugins=prefetch,shimcache"]


def test_run_non_windows_and_no_logs_dir(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok}, monkeypatch, osname="linux")
    out = DissectWindows().run(item, ctx)
    assert out.status == "failed"
    assert out.notes == ["OS detected: linux; this step supports windows only"]
    assert DissectEvtxExtract().run(item, ctx).notes == [
        "OS detected: linux; this step supports windows only"]
    item, ctx = _setup(tmp_path / "c", {"prefetch": _gen_ok}, monkeypatch, logs=False)
    out = DissectEvtxExtract().run(item, ctx)
    assert out.status == "failed"
    assert Path(out.artifacts["evtx_dir"]).is_dir()
    assert list(Path(out.artifacts["evtx_dir"]).iterdir()) == []
    assert any("evtx" in n.lower() for n in out.notes)


def test_evtx_hostile_and_colliding_names(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok}, monkeypatch)

    class FS2(_FS):
        def path(self, p):
            if p.lower().endswith("winevt/logs"):
                return _P("logs", children=[
                    _P(r"..\..\x.evtx", b"EVIL", is_dir=False),
                    _P("../y.evtx", b"EVIL2", is_dir=False),
                    _P("..", b"", is_dir=False),
                    _P("App.evtx", b"A", is_dir=False),
                    _P("APP.evtx", b"B", is_dir=False)])
            return _P("none", is_dir=False)

    monkeypatch.setattr(_FakeTarget, "open", classmethod(
        lambda cls, path: (lambda t: (setattr(t, "fs", FS2()), t)[1])(cls())))
    out = DissectEvtxExtract().run(item, ctx)
    d = Path(out.artifacts["evtx_dir"])
    names = sorted(p.name for p in d.iterdir())
    assert names == ["APP_1.evtx", "App.evtx", "x.evtx", "y.evtx"]
    assert not (ctx.work_dir / "x.evtx").exists() and not (tmp_path / "x.evtx").exists()
    assert (d / "App.evtx").read_bytes() == b"A" and (d / "APP_1.evtx").read_bytes() == b"B"


@pytest.mark.slow
def test_real_image(tmp_path):
    img = os.environ.get("DFIR_TEST_E01")
    if not img:
        pytest.skip("DFIR_TEST_E01 not set")
    from dfir.settings import load_settings
    st = load_settings(Path(__file__).parents[2] / "config" / "settings.yaml")
    ctx = StepContext(case_dir=tmp_path, work_dir=tmp_path / "w", settings=st)
    out = DissectWindows().run(EvidenceItem(evidence_id="E001", path=Path(img)), ctx)
    assert out.status in {"done", "partial"}
    assert out.rows_file and out.rows_file.stat().st_size > 0
    ex = DissectEvtxExtract().run(EvidenceItem(evidence_id="E001", path=Path(img)),
                                  StepContext(case_dir=tmp_path, work_dir=tmp_path / "x", settings=st))
    assert list(Path(ex.artifacts["evtx_dir"]).glob("*.evtx"))


def test_dissect_declares_rows_and_plugin_log(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok, "evtx": "unsupported", "runkeys": _gen_boom},
                       monkeypatch)
    out = DissectWindows().run(item, ctx)
    assert {o.format for o in out.outputs} == {"jsonl", "text"}
    rows = [o for o in out.outputs if o.format == "jsonl"][0]
    assert rows.file == "rows.jsonl" and rows.rows == 3
    log = ctx.work_dir / "dissect.log"
    assert out.log_file == log and any(Path(o.path) == log.resolve() for o in out.outputs)
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert lines[0] == "plugin=prefetch records=2 status=ok reason=-"
    assert lines[1].startswith("plugin=evtx records=0 status=unsupported reason=") and "nope" in lines[1]
    assert lines[2].startswith("plugin=runkeys records=1 status=stopped reason=corrupt hive")


class _UnconvertibleRec:
    """A record that Dissect yielded fine but that our conversion to a row cannot handle (the
    failure happens in OUR code, after the iterator returned it). Not B2: see the real B2 test."""

    def _asdict(self):
        raise ValueError("record cannot be converted to a row")


def _gen_one_bad():
    yield _Rec({"ts": datetime(2024, 1, 1), "name": "BEFORE"})
    yield _UnconvertibleRec()
    yield _Rec({"ts": datetime(2024, 1, 2), "name": "AFTER1"})
    yield _UnconvertibleRec()
    yield _Rec({"ts": datetime(2024, 1, 3), "name": "AFTER2"})


def test_rf3_unconvertible_record_skipped_and_plugin_continues(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"runkeys": _gen_one_bad, "prefetch": _gen_ok}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    rows = [json.loads(x) for x in out.rows_file.read_text(encoding="utf-8").splitlines()]
    names = [r["extra"].get("name") for r in rows]
    assert names == ["BEFORE", "AFTER1", "AFTER2", "A.EXE", "B.EXE"]  # before AND after the bad one
    assert out.status == "partial"
    assert "runkeys: 2 record(s) skipped (ValueError: record cannot be converted to a row)" in out.notes
    log = (ctx.work_dir / "dissect.log").read_text(encoding="utf-8").splitlines()
    assert log[0].startswith("plugin=runkeys records=3 status=records_skipped reason=2 record(s) skipped")
    assert log[1] == "plugin=prefetch records=2 status=ok reason=-"


def test_rf3_dead_iterator_keeps_rows_before_and_other_plugins_run(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"runkeys": _gen_boom, "prefetch": _gen_ok}, monkeypatch)
    out = DissectWindows().run(item, ctx)
    rows = [json.loads(x) for x in out.rows_file.read_text(encoding="utf-8").splitlines()]
    assert [r["artifact"] for r in rows] == ["runkeys", "prefetch", "prefetch"]
    assert out.status == "partial"
    note = next(n for n in out.notes if n.startswith("plugin runkeys stopped after 1 records:"))
    assert "corrupt hive" in note and "remaining records of this plugin are lost" in note


def test_group_params_choose_the_plugins(tmp_path, monkeypatch):
    # each group step runs only its own plugin list (ctx.params), not every configured plugin
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok, "runkeys": _gen_boom}, monkeypatch)
    ctx.params = {"group": "execution", "plugins": ["prefetch"]}
    out = DissectWindows().run(item, ctx)
    assert out.status == "done"
    assert out.command[-1] == "plugins=prefetch"
    assert {json.loads(x)["artifact"] for x in out.rows_file.read_text(encoding="utf-8").splitlines()} \
        == {"prefetch"}


def test_rows_are_flushed_while_the_plugin_runs(tmp_path, monkeypatch):
    # R2: rows written before a timeout must be on disk while the step is still running
    seen = []

    def gen():
        yield _Rec({"ts": datetime(2024, 1, 1), "name": "A"})
        dw._FLUSH_S = 0  # force the time-based flush on the next record
        yield _Rec({"ts": datetime(2024, 1, 2), "name": "B"})
        seen.append((ctx.work_dir / "rows.jsonl").read_text(encoding="utf-8"))

    monkeypatch.setattr(dw, "_FLUSH_S", 3600.0)
    item, ctx = _setup(tmp_path, {"prefetch": gen}, monkeypatch)
    DissectWindows().run(item, ctx)
    assert seen and seen[0].count("\n") == 2 and seen[0].endswith("\n")


def test_evtx_extract_declares_evtx_outputs(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {}, monkeypatch)
    out = DissectEvtxExtract().run(item, ctx)
    assert [(o.file, o.format) for o in out.outputs] == [("Security.evtx", "evtx"),
                                                         ("index_part.csv", "csv")]


def test_evtx_extract_writes_into_extract_dir(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {}, monkeypatch)
    ctx.extract_dir = tmp_path / "02_extracted" / "E001_FAKEHOST"
    try:
        out = DissectEvtxExtract().run(item, ctx)
        evtx_dir = ctx.extract_dir / "C" / "Windows" / "System32" / "winevt" / "Logs"
        assert Path(out.artifacts["evtx_dir"]) == evtx_dir
        assert (evtx_dir / "Security.evtx").read_bytes() == b"EVTXDATA"
        import csv
        with (ctx.work_dir / "index_part.csv").open(encoding="utf-8", newline="") as fh:
            (row,) = list(csv.DictReader(fh))
        assert row["path_in_image"] == "C:/Windows/System32/winevt/Logs/Security.evtx"
        assert row["status"] == "done" and len(row["sha256"]) == 64 and row["size_bytes"] == "8"
        assert row["md5"] == __import__("hashlib").md5(b"EVTXDATA").hexdigest()
        assert any(o.file == "index_part.csv" for o in out.outputs)
        # a rerun over the read-only copy works and does not duplicate the index row
        out2 = DissectEvtxExtract().run(item, ctx)
        assert out2.status == "done"
        with (ctx.work_dir / "index_part.csv").open(encoding="utf-8", newline="") as fh:
            assert len(list(csv.DictReader(fh))) == 1
    finally:
        for p in ctx.extract_dir.rglob("*"):
            if p.is_file():
                os.chmod(p, 0o600)


# ---- composition with the EZ steps (settings.artifact_engine) ----

def test_group_skips_ez_owned_plugins(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok, "users": _gen_ok}, monkeypatch,
                       engine={"prefetch": "ez"})
    out = DissectWindows().run(item, ctx)
    assert out.status == "done", out.notes
    rows = [json.loads(x) for x in out.rows_file.read_text(encoding="utf-8").splitlines()]
    assert {r["artifact"] for r in rows} == {"users"}
    assert "prefetch parsed by step ez_pecmd (artifact_engine prefetch: ez)" in out.notes
    log = (ctx.work_dir / "dissect.log").read_text(encoding="utf-8")
    assert "plugin=prefetch records=0 status=owned_by_ez" in log
    assert DissectWindows().describe(item, ctx)["command"][-1] == "plugins=users"
    # a group left with no plugins is done with no rows, without opening the image
    item, ctx = _setup(tmp_path / "b", {"prefetch": _gen_ok}, monkeypatch, engine={"prefetch": "ez"})
    monkeypatch.setattr(_FakeTarget, "open", classmethod(lambda cls, p: (_ for _ in ()).throw(
        AssertionError("image opened"))))
    out = DissectWindows().run(item, ctx)
    assert (out.status, out.notes) == ("done", ["prefetch parsed by step ez_pecmd (artifact_engine prefetch: ez)"])
    assert out.rows_file.read_text(encoding="utf-8") == ""


def test_group_runs_plugins_when_engine_both(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok}, monkeypatch, engine={"prefetch": "both"})
    out = DissectWindows().run(item, ctx)
    assert out.status == "done" and not any("parsed by step" in n for n in out.notes)
    assert len(out.rows_file.read_text(encoding="utf-8").splitlines()) == 2


def test_group_keeps_keys_whose_ez_step_is_not_registered(tmp_path, monkeypatch):
    # an EZ tool without a registered step yet keeps its artifact with Dissect (nothing is lost)
    monkeypatch.setattr(dw, "_ez_step_registered", lambda step: step != "ez_pecmd")
    item, ctx = _setup(tmp_path, {"prefetch": _gen_ok}, monkeypatch, engine={"prefetch": "ez"})
    out = DissectWindows().run(item, ctx)
    assert out.status == "done" and len(out.rows_file.read_text(encoding="utf-8").splitlines()) == 2
