import json
import os

import pytest

from dfir.toolreg import status
from dfir.toolreg.status import (LOCK_NAME, ToolStatus, find_exe, load_lock, rule_files, runtime_need,
                                 runtime_ok, tool_status)

from .fakes import EZ_SIGNERS, fake_builtin_registry, settings_for, sha256, spaced, write_lock

RUNTIMES_8_9 = {"Microsoft.NETCore.App": ["8.0.34", "9.0.23"],
                "Microsoft.WindowsDesktop.App": ["8.0.34", "9.0.23"]}


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    status.clear_caches()
    monkeypatch.setattr(status, "dotnet_runtimes", lambda: RUNTIMES_8_9)
    yield
    status.clear_caches()


def _ez(name, **install):
    return {"name": name, "kind": "cli",
            "source": {"url": f"https://download.ericzimmermanstools.com/net/{name}.zip"},
            "authenticode": EZ_SIGNERS, "install": {"dir": f"eztools/{name}", "exe": f"{name}.exe", **install}}


def _runtimeconfig(exe, tfm="net10.0", name="Microsoft.NETCore.App", version="10.0.0"):
    exe.with_suffix(".runtimeconfig.json").write_text(json.dumps(
        {"runtimeOptions": {"tfm": tfm, "framework": {"name": name, "version": version}}}), encoding="utf-8")


def _lock_entry(name, exe_bytes, *, path, exe, signature="Valid", runs=True, **extra):
    return {"name": name, "kind": "cli", "version": "2026.11.0.0", "source": "url", "path": path,
            "exe": exe, "exe_sha256": sha256(exe_bytes), "verified_by": "authenticode:ZimTech LLC",
            "signature": signature, "runs": runs, "runs_detail": "", **extra}


@pytest.fixture
def world(tmp_path, monkeypatch):
    d = spaced(tmp_path)
    fake_builtin_registry(monkeypatch, d / "builtin", [
        _ez("Present"), _ez("Gone"), _ez("NeverInstalled"), _ez("Changed"), _ez("Net10"),
        _ez("NoRun"), _ez("Unsigned"), _ez("WithMaps", data_dirs=["Maps"]),
        {**_ez("Extra"), "optional": True},
        {"name": "rules-a", "version": "20261206", "kind": "rules",
         "source": {"url": "https://example.invalid/rules-a.zip", "sha256": "a" * 64},
         "install": {"dir": "yara/rules-a", "rules_glob": "**/*.yar"}},
        {"name": "rules-opt", "version": "1", "kind": "rules", "optional": True,
         "source": {"url": "https://example.invalid/rules-opt.zip", "sha256": "b" * 64},
         "install": {"dir": "yara/rules-opt", "rules_glob": "**/*.yar"}},
        {"name": "pyjson", "kind": "pip", "package": "pyjson>=1,<2", "module": "json"},
        {"name": "pynothing", "kind": "pip", "package": "pynothing>=1,<2", "module": "no_such_module_xyz"},
    ])
    root = d / "tools root"
    locks = {}
    for name in ("Present", "Gone", "Changed", "Net10", "NoRun", "Unsigned", "WithMaps"):
        data = f"MZ fake {name}".encode()
        if name != "Gone":
            exe = root / "eztools" / name / "nested dir" / f"{name}.exe"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(data if name != "Changed" else b"MZ tampered")
        locks[name] = _lock_entry(name, data, path=f"eztools/{name}", exe=f"nested dir/{name}.exe",
                                  signature="NotSigned" if name == "Unsigned" else "Valid",
                                  runs=name != "NoRun")
    _runtimeconfig(root / "eztools" / "Net10" / "nested dir" / "Net10.exe")
    maps = root / "eztools" / "WithMaps" / "nested dir" / "Maps"
    maps.mkdir()
    (maps / "a.map").write_text("map", encoding="utf-8")
    # present on disk but never recorded
    (root / "eztools" / "NeverInstalled").mkdir(parents=True)
    (root / "eztools" / "NeverInstalled" / "NeverInstalled.exe").write_bytes(b"MZ")
    rules = root / "yara" / "rules-a" / "packages" / "core"
    rules.mkdir(parents=True)
    (rules / "rules-core.yar").write_text("rule a { condition: true }", encoding="utf-8")
    locks["rules-a"] = {"name": "rules-a", "kind": "rules", "version": "20261206", "path": "yara/rules-a",
                        "rules_files": 1, "verified_by": "sha256"}
    write_lock(root, locks)
    return settings_for(root), root


def test_status_reasons(world):
    settings, root = world
    st = tool_status("Present", settings)
    assert isinstance(st, ToolStatus)
    assert (st.available, st.reason) == (True, "ok")
    assert st.version == "2026.11.0.0" and st.exe_sha256 == sha256(b"MZ fake Present")
    assert st.exe == root / "eztools" / "Present" / "nested dir" / "Present.exe"
    assert st.path == root / "eztools" / "Present"
    assert st.data_fingerprint == ""

    assert tool_status("Gone", settings).reason == "missing"
    st = tool_status("NeverInstalled", settings)
    assert (st.available, st.reason) == (False, "not_installed")
    assert "--adopt" in st.detail
    assert tool_status("Extra", settings).reason == "optional_absent"
    assert tool_status("Changed", settings).reason == "changed"
    assert tool_status("Unsigned", settings).reason == "bad_signature"

    st = tool_status("Net10", settings)
    assert (st.available, st.reason) == (False, "runtime_missing")
    assert "Microsoft.DotNet.Runtime.10" in st.detail
    st = tool_status("NoRun", settings)
    assert (st.available, st.reason) == (False, "runtime_missing")

    st = tool_status("WithMaps", settings)
    assert st.reason == "ok" and len(st.data_fingerprint) == 64
    before = st.data_fingerprint
    (root / "eztools" / "WithMaps" / "nested dir" / "Maps" / "b.map").write_text("m2", encoding="utf-8")
    status.clear_caches()
    assert tool_status("WithMaps", settings).data_fingerprint != before

    st = tool_status("rules-a", settings)
    assert (st.available, st.reason) == (True, "ok")
    assert st.path == root / "yara" / "rules-a" and len(st.data_fingerprint) == 64
    assert [p.name for p in rule_files("rules-a", settings)] == ["rules-core.yar"]
    assert tool_status("rules-opt", settings).reason == "optional_absent"

    assert tool_status("pyjson", settings).available is True
    st = tool_status("pynothing", settings)
    assert (st.available, st.reason) == (False, "not_installed")
    assert "pynothing>=1,<2" in st.detail

    st = tool_status("no-such-tool", settings)
    assert st.available is False and st.reason == "missing"


def test_status_changed_detected_after_cache(world):
    settings, root = world
    assert tool_status("Present", settings).reason == "ok"
    exe = root / "eztools" / "Present" / "nested dir" / "Present.exe"
    exe.write_bytes(b"MZ replaced, different size")
    assert tool_status("Present", settings).reason == "changed"


def test_runtime_detail_names_winget_command(tmp_path):
    d = spaced(tmp_path)
    exe = d / "Tool.exe"
    exe.write_bytes(b"MZ")
    assert runtime_need(exe) is None
    assert runtime_ok(exe, RUNTIMES_8_9)[0] is True
    _runtimeconfig(exe)
    assert runtime_need(exe) == ("Microsoft.NETCore.App", 10)
    ok, detail = runtime_ok(exe, RUNTIMES_8_9)
    assert ok is False
    assert detail == ("needs .NET 10 runtime (Microsoft.NETCore.App 10.x): "
                      "winget install Microsoft.DotNet.Runtime.10")
    assert runtime_ok(exe, {"Microsoft.NETCore.App": ["10.0.1"]})[0] is True
    _runtimeconfig(exe, tfm="net10.0-windows", name="Microsoft.WindowsDesktop.App")
    ok, detail = runtime_ok(exe, RUNTIMES_8_9)
    assert ok is False and "winget install Microsoft.DotNet.DesktopRuntime.10" in detail
    _runtimeconfig(exe, tfm="net9.0", version="9.0.0")
    assert runtime_ok(exe, RUNTIMES_8_9) == (True, "Microsoft.NETCore.App 9.x present")


def test_find_exe_shortest_case_insensitive(tmp_path):
    d = spaced(tmp_path)
    (d / "a" / "b").mkdir(parents=True)
    (d / "a" / "b" / "evtxecmd.EXE").write_bytes(b"x")
    (d / "a" / "EvtxECmd.exe").write_bytes(b"x")
    assert find_exe(d, "EvtxECmd.exe") == d / "a" / "EvtxECmd.exe"
    assert find_exe(d, "Other.exe") is None
    assert find_exe(d / "missing", "EvtxECmd.exe") is None


def test_load_lock_absent_or_bad(tmp_path):
    d = spaced(tmp_path)
    assert load_lock(d) == {}
    (d / LOCK_NAME).write_text("{not json", encoding="utf-8")
    assert load_lock(d) == {}
    (d / LOCK_NAME).write_text(json.dumps({"schema": 1, "tools": {"x": {}}}), encoding="utf-8")
    assert load_lock(d)["tools"] == {"x": {}}


@pytest.mark.skipif(os.name != "nt", reason="windows only")
def test_dotnet_runtimes_parses(monkeypatch):
    monkeypatch.undo()
    status.clear_caches()
    rt = status.dotnet_runtimes()
    assert isinstance(rt, dict)
