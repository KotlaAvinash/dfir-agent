import io
import json
import re
import tomllib
import zipfile
from pathlib import Path

import pytest

from dfir import deps, doctor
from dfir.deps import (Dependency, REGISTRY, ToolCheck, fix_missing, install_hayabusa_into,
                       register_dependency)
from dfir.settings import Settings

_REAL_PINS = dict(getattr(deps, "HAYABUSA_ZIP_SHA256", {}))


@pytest.fixture
def settings(tmp_path):
    return Settings(workers=1, tools={"hayabusa": tmp_path / "tools" / "hayabusa" / "hayabusa.exe"})


def test_fix_missing_installs_and_rechecks(settings):
    state = {"ok": False}
    dep = Dependency("thing", check=lambda s: ToolCheck("thing", state["ok"], "x"),
                     install=lambda s: state.update(ok=True))
    assert fix_missing(settings, [dep], allow_install=True)[0].ok is True


def test_fix_missing_installer_error_reported(settings):
    def boom(s):
        raise RuntimeError("no network")
    dep = Dependency("t", check=lambda s: ToolCheck("t", False, ""), install=boom)
    r = fix_missing(settings, [dep], allow_install=True)[0]
    assert r.ok is False and "install failed: no network" in r.detail


def test_fix_missing_skips_passing_and_no_installer(settings):
    called = []
    ok = Dependency("ok", check=lambda s: ToolCheck("ok", True, ""), install=lambda s: called.append(1))
    bad = Dependency("bad", check=lambda s: ToolCheck("bad", False, "nope"))
    res = fix_missing(settings, [ok, bad])
    assert called == [] and [r.ok for r in res] == [True, False]


def _pin(monkeypatch, zip_bytes, os_name="windows"):
    """Stub zips are not the real release: pin the stub's own hash for this OS."""
    import hashlib
    monkeypatch.setattr(deps, "HAYABUSA_ZIP_SHA256",
                        {**deps.HAYABUSA_ZIP_SHA256, os_name: hashlib.sha256(zip_bytes).hexdigest()})


def _stub_opener(zip_bytes, asset_name):
    release = {"assets": [
        {"name": "hayabusa-4.5.1-win-aarch64.zip", "browser_download_url": "https://x/aarch.zip"},
        {"name": asset_name, "browser_download_url": "https://x/asset.zip"},
    ]}

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.close()

    def opener(req, timeout=None):
        url = getattr(req, "full_url", req)
        opener.timeouts.append(timeout)
        if url.endswith(f"/releases/tags/{deps.HAYABUSA_TAG}"):
            return Resp(json.dumps(release).encode())
        assert url == "https://x/asset.zip"
        return Resp(zip_bytes)
    opener.timeouts = []
    return opener


def _zip(names):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n in names:
            zf.writestr(zipfile.ZipInfo(n, (2020, 1, 1, 0, 0, 0)), "x")
    return buf.getvalue()


def test_download_release_asset_renames_exe(tmp_path, monkeypatch):
    z = _zip(["hayabusa-4.5.1-win-x64.exe", "rules/a.yml", "config/c.txt"])
    _pin(monkeypatch, z)
    stub = _stub_opener(z, "hayabusa-4.5.1-win-x64.zip")
    p = install_hayabusa_into(tmp_path / "tools" / "hayabusa", opener=stub, os_name="windows")
    assert p.name == "hayabusa.exe" and p.exists()
    assert (p.parent / "rules" / "a.yml").exists()
    assert not (p.parent / "hayabusa-4.5.1-win-x64.exe").exists()


def test_install_hayabusa_linux(tmp_path, monkeypatch):
    z = _zip(["hayabusa-4.5.1-lin-x64-gnu", "rules/a.yml"])
    _pin(monkeypatch, z, "linux")
    stub = _stub_opener(z, "hayabusa-4.5.1-lin-x64-gnu.zip")
    p = install_hayabusa_into(tmp_path / "h", opener=stub, os_name="linux")
    assert p.name == "hayabusa" and p.exists()


def test_install_hayabusa_no_matching_asset(tmp_path):
    stub = _stub_opener(b"", "something-else.zip")
    with pytest.raises(RuntimeError, match="no asset"):
        install_hayabusa_into(tmp_path / "h", opener=stub, os_name="windows")


def test_doctor_exit_code(monkeypatch, tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "settings.yaml").write_text("workers: 1\ntools: {}\n", encoding="utf-8")
    fail = lambda s: ToolCheck("x", False, "bad")  # noqa: E731
    monkeypatch.setattr(deps, "REGISTRY", [Dependency("x", fail, required=True)])
    assert doctor.main(["--config", str(cfg)]) == 1
    monkeypatch.setattr(deps, "REGISTRY", [Dependency("x", fail, required=False)])
    assert doctor.main(["--config", str(cfg)]) == 0


def test_doctor_missing_settings_is_clear_error(tmp_path, capsys):
    assert doctor.main(["--config", str(tmp_path / "nope")]) == 1
    assert "settings file not found" in capsys.readouterr().err


def test_register_dependency_adds_and_replaces(monkeypatch):
    monkeypatch.setattr(deps, "REGISTRY", [])
    register_dependency(Dependency("a", lambda s: ToolCheck("a", True, "")))
    register_dependency(Dependency("a", lambda s: ToolCheck("a", False, ""), required=False))
    assert len(deps.REGISTRY) == 1 and deps.REGISTRY[0].required is False


def test_registry_covers_pyproject_runtime_deps():
    root = Path(__file__).resolve().parents[1]
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    names = {re.split(r"[<>=!~\[ ;]", d, 1)[0].lower() for d in data["project"]["dependencies"]}
    assert names <= {d.name for d in REGISTRY}


def test_hayabusa_release_is_pinned_and_downloads_time_out(tmp_path, monkeypatch):
    # I6: a pinned release tag, not "latest"; I9: every request has a timeout.
    assert deps.HAYABUSA_TAG == "v4.5.1"
    z = _zip(["hayabusa-4.5.1-win-x64.exe"])
    _pin(monkeypatch, z)
    stub = _stub_opener(z, "hayabusa-4.5.1-win-x64.zip")
    install_hayabusa_into(tmp_path / "h", opener=stub, os_name="windows")
    assert len(stub.timeouts) == 2 and all(t and t <= 120 for t in stub.timeouts)


def test_pyproject_runtime_deps_are_bounded():
    root = Path(__file__).resolve().parents[1]
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    for d in data["project"]["dependencies"] + data["project"]["optional-dependencies"]["dev"]:
        assert ">=" in d and "<" in d, d
    pins = {re.split(r"[<>=!~\[ ;]", d, 1)[0].lower(): d for d in data["project"]["dependencies"]}
    assert pins == deps.PINS


def test_package_installer_installs_pinned_spec(monkeypatch):
    import subprocess
    seen = []
    monkeypatch.setattr(deps.subprocess, "run",
                        lambda argv, **kw: seen.append(argv) or subprocess.CompletedProcess(argv, 0, "", ""))
    dep = next(d for d in REGISTRY if d.name == "duckdb")
    dep.install(Settings(workers=1, tools={}))
    assert seen[0][-1] == deps.PINS["duckdb"] and "<" in seen[0][-1]


# ---- Task 4: pinned download, check-only default, rules fingerprint

def _win_stub():
    z = _zip(["hayabusa-4.5.1-win-x64.exe", "rules/a.yml"])
    return z, _stub_opener(z, "hayabusa-4.5.1-win-x64.zip")


def test_real_pins_are_sha256_hex_for_both_oses():
    for k in ("windows", "linux"):
        assert re.fullmatch(r"[0-9a-f]{64}", _REAL_PINS[k])


def test_tampered_zip_refused(tmp_path, monkeypatch):
    z, stub = _win_stub()
    _pin(monkeypatch, b"something else")
    dest = tmp_path / "h"
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        install_hayabusa_into(dest, opener=stub, os_name="windows")
    assert not list(dest.rglob("*.exe")) and not list(dest.rglob("*.zip"))


def _hb_dep():
    return next(d for d in deps.REGISTRY if d.name == "hayabusa")


def test_fix_missing_default_does_not_install(settings):
    called = []
    dep = Dependency("thing", check=lambda s: ToolCheck("thing", False, "missing"),
                     install=lambda s: called.append(1))
    res = fix_missing(settings, [dep])
    assert called == [] and res[0].ok is False


def test_fix_missing_allow_install_installs(settings):
    state = {"ok": False}
    dep = Dependency("thing", check=lambda s: ToolCheck("thing", state["ok"], "x"),
                     install=lambda s: state.update(ok=True))
    assert fix_missing(settings, [dep], allow_install=True)[0].ok is True


def test_doctor_fix_installs(monkeypatch, tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "settings.yaml").write_text("workers: 1\ntools: {}\n", encoding="utf-8")
    state = {"ok": False}
    dep = Dependency("thing", check=lambda s: ToolCheck("thing", state["ok"], "x"),
                     install=lambda s: state.update(ok=True))
    monkeypatch.setattr(deps, "REGISTRY", [dep])
    assert doctor.run_doctor(cfg, fix=False) == 1 and state["ok"] is False
    assert doctor.run_doctor(cfg, fix=True) == 0 and state["ok"] is True


def test_rules_fingerprint_files(tmp_path):
    r = tmp_path / "rules"
    (r / "sub").mkdir(parents=True)
    (r / "a.yml").write_text("a", encoding="utf-8")
    (r / "sub" / "b.yml").write_text("b", encoding="utf-8")
    (r / "ignored.txt").write_text("zzz", encoding="utf-8")
    f1 = deps.rules_fingerprint(r)
    assert re.fullmatch(r"[0-9a-f]{64}", f1) and deps.rules_fingerprint(r) == f1
    (r / "ignored.txt").write_text("changed", encoding="utf-8")
    assert deps.rules_fingerprint(r) == f1
    (r / "sub" / "b.yml").write_text("B", encoding="utf-8")
    assert deps.rules_fingerprint(r) != f1


def test_rules_fingerprint_git(tmp_path):
    r = tmp_path / "rules"
    (r / ".git").mkdir(parents=True)
    (r / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (r / ".git" / "refs" / "heads").mkdir(parents=True)
    sha = "ab" * 20
    (r / ".git" / "refs" / "heads" / "main").write_text(sha + "\n", encoding="utf-8")
    assert deps.rules_fingerprint(r) == sha
    (r / ".git" / "HEAD").write_text("cd" * 20 + "\n", encoding="utf-8")  # detached
    assert deps.rules_fingerprint(r) == "cd" * 20


def test_rules_fingerprint_missing_dir(tmp_path):
    assert deps.rules_fingerprint(tmp_path / "nope") == "none"


def test_memory_pcap_deps_registered_and_optional_tools():
    names = {d.name: d for d in deps.REGISTRY}
    assert {"volatility3", "dpkt", "volatility_symbols", "tshark", "zeek"} <= set(names)
    assert not names["volatility_symbols"].required and not names["tshark"].required and not names["zeek"].required
    assert deps.PINS["volatility3"] == "volatility3>=2.28.2,<2.29" and deps.PINS["dpkt"] == "dpkt>=1.9.8,<1.10"


def test_keyring_is_pinned_registered_and_locked():
    assert deps.PINS["keyring"] == "keyring>=25.7,<26"
    assert "keyring" in {d.name for d in deps.REGISTRY}
    lock = (Path(__file__).resolve().parents[1] / "requirements.lock").read_text(encoding="utf-8")
    assert "keyring==25.7.0" in lock.splitlines()


def test_volatility_symbols_check(tmp_path, monkeypatch):
    monkeypatch.setattr(deps, "_volatility_default_symbol_dirs", lambda: [])
    s = Settings(workers=1, tools={}, volatility_symbols_dir=tmp_path, volatility_offline=True)
    r = deps._volatility_symbols_check(s)
    assert not r.ok and str(tmp_path) in r.detail          # offline, no pack: names the dir to fill
    (tmp_path / "windows.zip").write_bytes(b"PK\x05\x06" + bytes(18))
    assert deps._volatility_symbols_check(s).ok
    s2 = Settings(workers=1, tools={}, volatility_symbols_dir=tmp_path / "none")
    r2 = deps._volatility_symbols_check(s2)
    assert r2.ok and "internet" in r2.detail               # online, no pack: downloads on first use


def test_volatility_symbols_check_finds_windows_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(deps, "_volatility_default_symbol_dirs", lambda: [])
    (tmp_path / "windows" / "ntkrnlmp.pdb").mkdir(parents=True)
    (tmp_path / "windows" / "ntkrnlmp.pdb" / "x.json.xz").write_bytes(b"x")
    s = Settings(workers=1, tools={}, volatility_symbols_dir=tmp_path, volatility_offline=True)
    assert deps._volatility_symbols_check(s).ok


def test_volatility_symbols_check_ignores_helper_jsons(tmp_path, monkeypatch):
    monkeypatch.setattr(deps, "_volatility_default_symbol_dirs", lambda: [])
    (tmp_path / "windows" / "bigpools").mkdir(parents=True)
    (tmp_path / "windows" / "bigpools" / "x.json").write_text("{}")
    (tmp_path / "windows" / "callbacks-x64.json").write_text("{}")
    s = Settings(workers=1, tools={}, volatility_symbols_dir=tmp_path, volatility_offline=True)
    assert not deps._volatility_symbols_check(s).ok


def test_volatility_symbols_check_real_default_dirs_offline(tmp_path):
    if any(deps._has_windows_symbols(d) for d in deps._volatility_default_symbol_dirs()):
        pytest.skip("a real Windows kernel symbol pack is installed on this machine")
    s = Settings(workers=1, tools={}, volatility_symbols_dir=tmp_path, volatility_offline=True)
    r = deps._volatility_symbols_check(s)
    assert not r.ok and str(tmp_path) in r.detail


def test_optional_tool_check_reports_absence(monkeypatch):
    monkeypatch.setattr(deps.shutil, "which", lambda n: None)
    r = deps._optional_tool_check("tshark")(Settings(workers=1, tools={}))
    assert not r.ok and "optional" in r.detail
