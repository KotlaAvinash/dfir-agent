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


@pytest.fixture
def settings(tmp_path):
    return Settings(workers=1, tools={"hayabusa": tmp_path / "tools" / "hayabusa" / "hayabusa.exe"})


def test_fix_missing_installs_and_rechecks(settings):
    state = {"ok": False}
    dep = Dependency("thing", check=lambda s: ToolCheck("thing", state["ok"], "x"),
                     install=lambda s: state.update(ok=True))
    assert fix_missing(settings, [dep])[0].ok is True


def test_fix_missing_installer_error_reported(settings):
    def boom(s):
        raise RuntimeError("no network")
    dep = Dependency("t", check=lambda s: ToolCheck("t", False, ""), install=boom)
    r = fix_missing(settings, [dep])[0]
    assert r.ok is False and "install failed: no network" in r.detail


def test_fix_missing_skips_passing_and_no_installer(settings):
    called = []
    ok = Dependency("ok", check=lambda s: ToolCheck("ok", True, ""), install=lambda s: called.append(1))
    bad = Dependency("bad", check=lambda s: ToolCheck("bad", False, "nope"))
    res = fix_missing(settings, [ok, bad])
    assert called == [] and [r.ok for r in res] == [True, False]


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

    def opener(req):
        url = getattr(req, "full_url", req)
        if url.endswith("/releases/latest"):
            return Resp(json.dumps(release).encode())
        assert url == "https://x/asset.zip"
        return Resp(zip_bytes)
    return opener


def _zip(names):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n in names:
            zf.writestr(n, "x")
    return buf.getvalue()


def test_download_release_asset_renames_exe(tmp_path):
    z = _zip(["hayabusa-4.5.1-win-x64.exe", "rules/a.yml", "config/c.txt"])
    stub = _stub_opener(z, "hayabusa-4.5.1-win-x64.zip")
    p = install_hayabusa_into(tmp_path / "tools" / "hayabusa", opener=stub, os_name="windows")
    assert p.name == "hayabusa.exe" and p.exists()
    assert (p.parent / "rules" / "a.yml").exists()
    assert not (p.parent / "hayabusa-4.5.1-win-x64.exe").exists()


def test_install_hayabusa_linux(tmp_path):
    z = _zip(["hayabusa-4.5.1-lin-x64-gnu", "rules/a.yml"])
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
