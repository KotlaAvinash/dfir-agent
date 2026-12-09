"""dfir doctor: the tool-registry section (one line per registry tool, the .NET line, registry
problems), the exit code (registry tools never fail doctor) and `--fix --offline`."""
import hashlib
import json
from pathlib import Path

import pytest
import yaml

from dfir import deps, doctor
from dfir.deps import Dependency, ToolCheck
from dfir.toolreg import registry, status
from dfir.toolreg.install import InstallResult

EZ_SIGNERS = ["ZimTech LLC", "Eric R. Zimmerman"]
RUNTIMES_8_9 = {"Microsoft.NETCore.App": ["8.0.34", "9.0.23"],
                "Microsoft.WindowsDesktop.App": ["8.0.34", "9.0.23"]}
SHA = "b" * 64
_REAL_REGISTRY = list(deps.REGISTRY)


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    status.clear_caches()
    monkeypatch.setattr(status, "dotnet_runtimes", lambda: RUNTIMES_8_9)
    monkeypatch.setattr(doctor, "defender_lines", lambda settings: [])
    # core dependencies all pass: only the registry section is under test
    monkeypatch.setattr(deps, "REGISTRY", [Dependency("python", lambda s: ToolCheck("python", True, "3.12"))])
    yield
    status.clear_caches()


def _ez(name):
    return {"name": name, "kind": "cli",
            "source": {"url": f"https://download.ericzimmermanstools.com/net/{name}.zip"},
            "authenticode": EZ_SIGNERS, "install": {"dir": f"eztools/{name}", "exe": f"{name}.exe"}}


def _pinned(name, kind="cli", optional=False):
    install = {"dir": name, "exe": f"{name}.exe"} if kind == "cli" else {"dir": name, "rules_glob": "*.yar"}
    return {"name": name, "version": "1.0.0", "kind": kind, "optional": optional,
            "source": {"github": {"repo": f"example/{name}", "tag": "v1.0.0", "asset": f"{name}.zip"},
                       "sha256": SHA},
            "install": install}


def _exe(root: Path, rel: str, data: bytes) -> str:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def _lock(name, path, exe, sha, *, signature="Valid", version="2026.11.0.0"):
    return {"name": name, "kind": "cli", "version": version, "source": "url", "path": path, "exe": exe,
            "exe_sha256": sha, "signature": signature, "runs": True, "runs_detail": ""}


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A fake built-in registry, a tools root with a lockfile, a user folder with a broken entry
    and a config folder pointing at all of it (paths with spaces)."""
    base = tmp_path / "dfir tools"
    builtin, root, user, cfg = base / "builtin", base / "tools root", base / "user tools", base / "config"
    builtin.mkdir(parents=True)
    entries = [_ez("PECmd"), _ez("WxTCmd"), _ez("AmcacheParser"), _ez("BadSig"), _pinned("capa"),
               _pinned("extra-rules", kind="rules", optional=True)]
    (builtin / "tools.yaml").write_text(yaml.safe_dump({"tools": entries}, sort_keys=False), encoding="utf-8")
    monkeypatch.setattr(registry, "BUILTIN_DIR", builtin)
    user.mkdir(parents=True)
    (user / "bad.yaml").write_text(yaml.safe_dump({"tools": [{"name": "nosig", "kind": "cli",
                                                              "source": {"url": "https://x/y.zip"},
                                                              "install": {"exe": "y.exe"}}]}),
                                   encoding="utf-8")
    pe = _exe(root, "eztools/PECmd/PECmd.exe", b"MZ pecmd")
    am = _exe(root, "eztools/AmcacheParser/AmcacheParser.exe", b"MZ amcache")
    (root / "eztools/AmcacheParser/AmcacheParser.runtimeconfig.json").write_text(json.dumps(
        {"runtimeOptions": {"tfm": "net10.0", "framework": {"name": "Microsoft.NETCore.App",
                                                            "version": "10.0.0"}}}), encoding="utf-8")
    bs = _exe(root, "eztools/BadSig/BadSig.exe", b"MZ badsig")
    _exe(root, "capa/capa.exe", b"MZ capa changed")
    lock = {"PECmd": _lock("PECmd", "eztools/PECmd", "PECmd.exe", pe),
            "AmcacheParser": _lock("AmcacheParser", "eztools/AmcacheParser", "AmcacheParser.exe", am),
            "BadSig": _lock("BadSig", "eztools/BadSig", "BadSig.exe", bs, signature="HashMismatch"),
            "capa": _lock("capa", "capa", "capa.exe", hashlib.sha256(b"MZ capa original").hexdigest(),
                          signature=None, version="1.0.0")}
    (root / "tools-lock.json").write_text(json.dumps({"schema": 1, "tools": lock}), encoding="utf-8")
    cfg.mkdir(parents=True)
    (cfg / "settings.yaml").write_text(yaml.safe_dump(
        {"workers": 1, "tools": {}, "tools_dir": str(root), "user_tools_dir": str(user),
         "yara_rule_sets": []}), encoding="utf-8")
    return cfg, root


def test_doctor_lists_every_registry_tool(world, capsys):
    cfg, _root = world
    assert doctor.main(["--config", str(cfg)]) == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    for name in ("PECmd", "WxTCmd", "AmcacheParser", "BadSig", "capa", "extra-rules"):
        assert sum(1 for ln in lines if f" tool:{name}" in ln) == 1, (name, out)
    assert "[OK] tool:PECmd 2026.11.0.0" in lines
    assert any(ln.startswith("[MISSING] tool:WxTCmd") for ln in lines), out
    runtime = next(ln for ln in lines if "tool:AmcacheParser" in ln)
    assert runtime.startswith("[RUNTIME] tool:AmcacheParser 2026.11.0.0: needs .NET 10 runtime")
    assert runtime.endswith("winget install Microsoft.DotNet.Runtime.10")
    assert any(ln.startswith("[BAD-SIGNATURE] tool:BadSig") for ln in lines), out
    assert any(ln.startswith("[HASH] tool:capa") for ln in lines), out
    assert any(ln.startswith("[OPTIONAL] tool:extra-rules") for ln in lines), out
    assert any(ln.startswith("[WARN] registry: user:bad.yaml: nosig:") for ln in lines), out
    dotnet = next(ln for ln in lines if ln.split("] ", 1)[-1].startswith("dotnet:"))
    assert dotnet.startswith("[WARN] dotnet:")
    assert "Microsoft.NETCore.App 8, 9" in dotnet                     # installed
    assert "Microsoft.NETCore.App 10 (AmcacheParser)" in dotnet       # needed by
    assert "winget install Microsoft.DotNet.Runtime.10" in dotnet     # missing + the fix
    assert "[OK] python: 3.12" in lines


def test_doctor_exit_zero_when_only_tools_fail(world, capsys, monkeypatch):
    cfg, root = world
    (root / "tools-lock.json").unlink()   # every registry tool is now missing or unrecorded
    assert doctor.main(["--config", str(cfg)]) == 0
    out = capsys.readouterr().out
    assert "[MISSING] tool:PECmd" in out and "[OK] tool:" not in out
    # a required core dependency still fails doctor
    monkeypatch.setattr(deps, "REGISTRY", [Dependency("yara-python", lambda s: ToolCheck(
        "yara-python", False, "import failed: No module named 'yara'"))])
    assert doctor.main(["--config", str(cfg)]) == 1


def test_doctor_registers_yara_and_tool_dependencies():
    names = {d.name: d for d in _REAL_REGISTRY}
    assert names["yara-python"].required is True
    assert names["dotnet"].required is False
    assert names["tool:PECmd"].required is False and names["tool:PECmd"].install is not None
    assert names["tool:capa"].required is False


def _fix_world(monkeypatch, calls):
    def hb_check(s):
        return ToolCheck("hayabusa", "hb" in calls, "help exit 0")
    monkeypatch.setattr(deps, "REGISTRY", [Dependency("hayabusa", hb_check, lambda s: calls.append("hb"))])

    def fake_install_all(settings, **kw):
        calls.append(("install_all", kw))
        return [InstallResult("PECmd", True, "installed", "2026.11.0.0; verified by authenticode:ZimTech LLC"),
                InstallResult("WxTCmd", False, "rejected", "WxTCmd.exe: Authenticode status NotSigned")]

    def fake_record(settings):
        calls.append("record")
        return InstallResult("hayabusa", True, "installed", "4.5.1")
    monkeypatch.setattr(doctor, "install_all", fake_install_all)
    monkeypatch.setattr(doctor, "record_hayabusa", fake_record)


def test_doctor_fix_line_names_windows_curl_for_hayabusa(monkeypatch, tmp_path):
    """The real record_hayabusa: when deps fetched the zip through the Windows curl fallback, the
    `[fix] hayabusa` line says so."""
    from dfir.settings import Settings
    from dfir.toolreg import install as inst
    root = tmp_path / "tools root"
    exe = root / "hayabusa" / "hayabusa.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ hayabusa")
    (root / ".cache" / "hayabusa").mkdir(parents=True)
    (root / ".cache" / "hayabusa" / "install.json").write_text(
        json.dumps({"source": "url", "transport": "curl", "archive": "hayabusa-4.5.1-win-x64.zip"}),
        encoding="utf-8")
    monkeypatch.setattr(inst, "_hayabusa_version", lambda exe: "4.5.1")
    monkeypatch.setattr(doctor, "install_all", lambda settings, **kw: [])
    settings = Settings(workers=1, tools={"hayabusa": exe}, tools_dir=root)
    lines = doctor._fix_tools(settings, None)
    assert lines[0].startswith("[fix] hayabusa: installed 4.5.1") and "via Windows curl" in lines[0]


def test_doctor_fix_passes_offline(world, capsys, monkeypatch, tmp_path):
    cfg, _root = world
    calls = []
    _fix_world(monkeypatch, calls)
    offline = tmp_path / "my zips"
    offline.mkdir()
    assert doctor.main(["--config", str(cfg), "--fix", "--offline", str(offline)]) == 0
    assert calls[0] == "hb" and calls[1] == "record"           # record_hayabusa after its install
    name, kw = calls[2]
    assert name == "install_all" and kw["offline_dir"] == offline
    out = capsys.readouterr().out
    assert "tool:WxTCmd: rejected" in out and "hayabusa: installed" in out

    # a bundle folder: the archives are in its archives/ sub-folder
    calls.clear()
    bundle = tmp_path / "bundle dir"
    (bundle / "archives").mkdir(parents=True)
    (bundle / "archives" / "PECmd.zip").write_bytes(b"PK")
    assert doctor.main(["--config", str(cfg), "--fix", "--offline", str(bundle)]) == 0
    assert calls[-1][1]["offline_dir"] == bundle / "archives"

    # without --offline: downloads (offline_dir None)
    calls.clear()
    assert doctor.main(["--config", str(cfg), "--fix"]) == 0
    assert calls[-1][1]["offline_dir"] is None


def test_doctor_fix_offline_installs_hayabusa_and_rules_from_the_folder(world, monkeypatch, tmp_path, capsys):
    """--fix --offline: the built-in Hayabusa and rules installers take the offline folder, then
    record_hayabusa, then the registry tools from its archives/ folder."""
    cfg, _root = world
    calls = []
    state = {"hb": False, "rules": False}
    monkeypatch.setattr(deps, "install_hayabusa",
                        lambda s, offline_dir=None: calls.append(("hb", offline_dir)) or state.update(hb=True))
    monkeypatch.setattr(deps, "install_hayabusa_rules",
                        lambda s, offline_dir=None: calls.append(("rules", offline_dir)) or state.update(rules=True))
    real_hb = next(d for d in _REAL_REGISTRY if d.name == "hayabusa")
    real_rules = next(d for d in _REAL_REGISTRY if d.name == "hayabusa_rules")
    monkeypatch.setattr(deps, "REGISTRY", [
        Dependency("hayabusa", lambda s: ToolCheck("hayabusa", state["hb"], "x"), real_hb.install),
        Dependency("hayabusa_rules", lambda s: ToolCheck("hayabusa_rules", state["rules"], "y"),
                   real_rules.install)])
    monkeypatch.setattr(doctor, "record_hayabusa",
                        lambda s: calls.append("record") or InstallResult("hayabusa", True, "installed", "4.5.1"))
    monkeypatch.setattr(doctor, "install_all", lambda s, **kw: calls.append(("install_all", kw["offline_dir"])) or [])
    bundle = tmp_path / "expanded bundle"
    (bundle / "archives").mkdir(parents=True)
    assert doctor.main(["--config", str(cfg), "--fix", "--offline", str(bundle)]) == 0
    assert calls == [("hb", bundle), ("rules", bundle), "record", ("install_all", bundle / "archives")]
    out = capsys.readouterr().out
    assert "[OK] hayabusa: x" in out and "[OK] hayabusa_rules: y" in out


def test_cli_doctor_forwards_offline(world, monkeypatch, tmp_path):
    from typer.testing import CliRunner

    from dfir.cli import app
    cfg, _root = world
    calls = []
    _fix_world(monkeypatch, calls)
    offline = tmp_path / "zips here"
    offline.mkdir()
    res = CliRunner().invoke(app, ["doctor", "--config", str(cfg), "--fix", "--offline", str(offline)])
    assert res.exit_code == 0, res.output
    assert calls[-1][1]["offline_dir"] == offline
