import json
from datetime import datetime, timedelta, timezone

import pytest

from dfir.intake.manifest import LINUX_OSES, EvidenceItem
from dfir.parsers import dissect_windows as dw
from dfir.parsers.dissect_linux import DissectLinux
from dfir.parsers.dissect_windows import DissectWindows, record_to_row
from dfir.pipeline.base import StepContext, get_parser
from dfir.settings import DEFAULT_ARTIFACT_CATEGORIES, Settings


class _Rec:
    def __init__(self, d):
        self.d = d

    def _asdict(self):
        return dict(self.d)


class _FakeTarget:
    os = "linux"
    hostname = "LINHOST"
    plugins = {}

    @classmethod
    def open(cls, path):
        return cls()

    def __getattr__(self, attr):
        from dissect.target.exceptions import PluginNotFoundError
        raise PluginNotFoundError(f"Can't find plugin with function `{attr}`")

    def get_function(self, name):
        spec = self.plugins[name]
        return object(), lambda **kw: spec(**kw)


def _authlog():
    yield _Rec({"ts": datetime(2024, 3, 1, 12, 0, tzinfo=timezone(timedelta(hours=2))),
                "service": "sshd", "pid": 42, "message": "Accepted publickey for bob",
                "source": "/var/log/auth.log"})


def _users():
    yield _Rec({"name": "bob", "uid": 1000, "home": "/home/bob"})


def _setup(tmp_path, monkeypatch, osname="linux", plugins=None):
    plugins = plugins if plugins is not None else {"authlog": _authlog, "users": _users}
    _FakeTarget.plugins = plugins
    _FakeTarget.os = osname
    monkeypatch.setattr(dw, "Target", _FakeTarget)
    st = Settings(workers=1, tools={}, linux_plugin_groups={"all": list(plugins)})
    ctx = StepContext(case_dir=tmp_path, work_dir=tmp_path / "work", settings=st,
                      params={"group": "all", "plugins": list(plugins)})
    return EvidenceItem(evidence_id="E001", path=tmp_path / "x.E01"), ctx


def test_default_linux_plugin_names_exist_in_installed_dissect(known_dissect_names):
    from dissect.target.plugins.os.unix._os import UnixPlugin
    from dissect.target.plugins.os.unix.linux._os import LinuxPlugin
    known = known_dissect_names(UnixPlugin, LinuxPlugin)
    groups = Settings(workers=1, tools={}).linux_plugin_groups
    missing = [p for ps in groups.values() for p in ps if p not in known]
    assert not missing, missing
    assert {"auth", "syslog", "journal", "audit", "logins", "shell_history", "accounts",
            "persistence", "ssh", "packages"} == set(groups)
    for k, v in {"authlog": "auth", "messages": "syslog", "journal": "syslog", "audit": "auth",
                 "wtmp": "auth", "btmp": "auth", "lastlog": "auth", "commandhistory": "execution",
                 "cronjobs": "persistence", "ssh": "persistence", "dpkg": "other",
                 "packagemanager": "other"}.items():
        assert DEFAULT_ARTIFACT_CATEGORIES[k] == v


def test_dissect_linux_registered_and_attributes():
    assert get_parser("dissect_linux") is not None
    assert DissectLinux.name == "dissect_linux"
    assert DissectLinux.groups_setting == "linux_plugin_groups"
    assert DissectWindows.groups_setting == "dissect_plugin_groups"
    assert {"linux", "unix", "proxmox", "vyos"} == set(LINUX_OSES)


def test_dissect_linux_runs_on_linux_target(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, monkeypatch)
    out = DissectLinux().run(item, ctx)
    assert out.status == "done", out.notes
    rows = [json.loads(x) for x in out.rows_file.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2 and {r["artifact"] for r in rows} == {"authlog", "users"}
    assert all(r["host"] == "LINHOST" for r in rows)
    assert out.artifacts == {"host": "LINHOST"}


def test_dissect_linux_no_params_uses_linux_groups(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, monkeypatch)
    ctx.params = {}
    ctx.settings.linux_plugin_groups = {"a": ["authlog"], "b": ["users"]}
    ctx.settings.dissect_plugin_groups = {"w": ["prefetch"]}
    info = DissectLinux().describe(item, ctx)
    assert info["command"][-1] == "plugins=authlog,users"


def test_dissect_linux_refuses_windows_target(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, monkeypatch, osname="windows")
    out = DissectLinux().run(item, ctx)
    assert out.status == "failed"
    assert any("supports linux/unix only" in n for n in out.notes)


@pytest.mark.parametrize("osname", ["proxmox", "unix", "vyos"])
def test_dissect_linux_unix_flavours(tmp_path, monkeypatch, osname):
    item, ctx = _setup(tmp_path, monkeypatch, osname=osname)
    assert DissectLinux().run(item, ctx).status == "done"


def test_dissect_windows_still_refuses_linux(tmp_path, monkeypatch):
    item, ctx = _setup(tmp_path, monkeypatch, osname="linux")
    out = DissectWindows().run(item, ctx)
    assert out.status == "failed"
    assert out.notes == ["OS detected: linux; this step supports windows only"]


def test_linux_log_record_row():
    rec = {"ts": datetime(2024, 3, 1, 12, 0, tzinfo=timezone(timedelta(hours=2))),
           "service": "CRON", "pid": 7, "message": "(root) CMD (x)", "source": "/var/log/syslog"}
    r = record_to_row(rec, "messages", "E1", "H")
    assert r["ts_utc"] == "2024-03-01T10:00:00+00:00"
    assert r["message"] == "messages: CRON[7]: (root) CMD (x)"
    assert record_to_row({"name": "bob", "uid": 1000}, "users", "E1", "H")["ts_utc"] is None


def test_linux_plugin_groups_setting_validated():
    with pytest.raises(ValueError, match="linux_plugin_groups"):
        Settings(workers=1, tools={}, linux_plugin_groups={"bad name": ["x"]})
