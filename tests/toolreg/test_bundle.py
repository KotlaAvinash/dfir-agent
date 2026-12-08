"""dfir.toolreg.bundle: one offline zip of the installed tools' archives, the wheels of
requirements.lock and a manifest. The wheels runner is always faked (no real pip download)."""
import hashlib
import io
import json
import subprocess
import zipfile
from pathlib import Path

import pytest

from dfir.case_folder import repo_root
from dfir.toolreg import bundle, status
from dfir.toolreg.bundle import build_bundle, check_out_path

from .fakes import (EZ_SIGNERS, fake_builtin_registry, make_zip, md5, settings_for, sha256, spaced,
                    write_lock, write_zip)

RUNTIMES_8_9 = {"Microsoft.NETCore.App": ["8.0.34", "9.0.23"]}


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    status.clear_caches()
    monkeypatch.setattr(status, "dotnet_runtimes", lambda: RUNTIMES_8_9)
    yield
    status.clear_caches()


def _ez(name):
    return {"name": name, "kind": "cli",
            "source": {"url": f"https://download.ericzimmermanstools.com/net/{name}.zip"},
            "authenticode": EZ_SIGNERS, "install": {"dir": f"eztools/{name}", "exe": f"{name}.exe"}}


def _pinned(name, sha, *, kind="cli", optional=False):
    install = {"dir": name, "exe": f"{name}.exe"} if kind == "cli" else {"dir": name, "rules_glob": "*.yar"}
    return {"name": name, "version": "1.0.0", "kind": kind, "optional": optional,
            "source": {"github": {"repo": f"example/{name}", "tag": "v1.0.0",
                                  "asset": f"{name}-v1.0.0-windows.zip"}, "sha256": sha},
            "install": install}


class FakePip:
    """Stands in for subprocess.run: `pip download ... -d DIR` writes two fake wheels into DIR."""

    def __init__(self, fail_only_binary=False):
        self.calls = []
        self.fail_only_binary = fail_only_binary

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        if self.fail_only_binary and "--only-binary" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "ERROR: Could not find a version that "
                                                            "satisfies the requirement fusepy==3.0.1")
        dest = Path(argv[argv.index("-d") + 1])
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "PyYAML-6.0.4-cp312-cp312-win_amd64.whl").write_bytes(b"fake wheel yaml")
        (dest / "typer-0.29.3-py3-none-any.whl").write_bytes(b"fake wheel typer")
        if not self.fail_only_binary:
            return subprocess.CompletedProcess(argv, 0, "Saved", "")
        (dest / "fusepy-3.0.1.tar.gz").write_bytes(b"fake sdist")
        return subprocess.CompletedProcess(argv, 0, "Saved", "")


def _exe(root, rel, data):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return sha256(data)


@pytest.fixture
def world(tmp_path, monkeypatch):
    d = spaced(tmp_path)
    root = d / "tools root"
    capa_zip = make_zip({"capa.exe": b"MZ capa"})
    floss_zip = make_zip({"floss.exe": b"MZ floss"})
    wxt_zip = make_zip({"WxTCmd.exe": b"MZ wxt"})
    fake_builtin_registry(monkeypatch, d / "builtin", [
        _ez("PECmd"), _ez("WxTCmd"), _ez("RECmd"),
        _pinned("capa", sha256(capa_zip)), _pinned("floss", sha256(floss_zip)),
        _pinned("extra-rules", "d" * 64, kind="rules", optional=True)])
    # PECmd: adopted (no original archive) -> rebuilt from the installed folder
    pe = _exe(root, "eztools/PECmd/PECmd.exe", b"MZ pecmd")
    (root / "eztools/PECmd/Maps").mkdir()
    (root / "eztools/PECmd/Maps/a map.txt").write_text("map", encoding="utf-8")
    # WxTCmd: downloaded; the cached archive is the installed one
    wx = _exe(root, "eztools/WxTCmd/WxTCmd.exe", b"MZ wxt")
    write_zip(root / ".cache" / "WxTCmd" / "WxTCmd.zip", {"WxTCmd.exe": b"MZ wxt"})
    wxt_zip = (root / ".cache" / "WxTCmd" / "WxTCmd.zip").read_bytes()
    # capa: pinned, cached archive present
    _exe(root, "capa/capa.exe", b"MZ capa")
    (root / ".cache" / "capa").mkdir(parents=True)
    (root / ".cache" / "capa" / "capa-v1.0.0-windows.zip").write_bytes(capa_zip)
    # floss: pinned, installed from an offline folder: no original archive here -> missing
    _exe(root, "floss/floss.exe", b"MZ floss")
    common = {"kind": "cli", "signature": "Valid", "runs": True, "runs_detail": ""}
    write_lock(root, {
        "PECmd": {**common, "name": "PECmd", "version": "2026.11.0.0", "source": "adopted", "archive": None,
                  "archive_sha256": None, "path": "eztools/PECmd", "exe": "PECmd.exe", "exe_sha256": pe},
        "WxTCmd": {**common, "name": "WxTCmd", "version": "2026.11.1.0", "source": "url",
                   "archive": "WxTCmd.zip", "archive_sha256": sha256(wxt_zip), "path": "eztools/WxTCmd",
                   "exe": "WxTCmd.exe", "exe_sha256": wx},
        "capa": {**common, "name": "capa", "version": "1.0.0", "source": "url", "signature": None,
                 "archive": "capa-v1.0.0-windows.zip", "archive_sha256": sha256(capa_zip), "path": "capa",
                 "exe": "capa.exe", "exe_sha256": sha256(b"MZ capa")},
        "floss": {**common, "name": "floss", "version": "1.0.0", "source": "local", "signature": None,
                  "archive": "floss-v1.0.0-windows.zip", "archive_sha256": sha256(floss_zip),
                  "path": "floss", "exe": "floss.exe", "exe_sha256": sha256(b"MZ floss")},
        "hayabusa": {**common, "name": "hayabusa", "version": "4.5.1", "source": "deps", "path": "hayabusa",
                     "exe": "hayabusa.exe"},
    })
    lockfile = d / "requirements.lock"
    lockfile.write_text("PyYAML==6.0.4\ntyper==0.29.3\n", encoding="utf-8")
    return d, settings_for(root), lockfile, {"capa": capa_zip, "WxTCmd": wxt_zip}


def _read(out):
    with zipfile.ZipFile(out) as zf:
        return {n: zf.read(n) for n in zf.namelist()}


def test_bundle_contains_archives_wheels_manifest(world):
    d, settings, lockfile, zips = world
    pip = FakePip()
    out = d / "out dir" / "dfir tools bundle.zip"
    got = build_bundle(settings, out, runner=pip, lockfile=lockfile)
    assert got == out and out.is_file()
    files = _read(out)
    assert {"archives/PECmd.zip", "archives/WxTCmd.zip", "archives/capa-v1.0.0-windows.zip",
            "wheels/PyYAML-6.0.4-cp312-cp312-win_amd64.whl", "wheels/typer-0.29.3-py3-none-any.whl",
            "bundle-manifest.json"} == set(files)
    m = json.loads(files["bundle-manifest.json"])
    arch = m["archives"]
    for name, data in files.items():
        if name.startswith("archives/"):
            a = arch[name.split("/", 1)[1]]
            assert a["sha256"] == sha256(data) and a["md5"] == md5(data), name
    assert arch["capa-v1.0.0-windows.zip"]["sha256"] == sha256(zips["capa"])
    assert arch["capa-v1.0.0-windows.zip"]["rebuilt"] is False
    assert arch["capa-v1.0.0-windows.zip"]["version"] == "1.0.0"
    assert files["archives/WxTCmd.zip"] == zips["WxTCmd"]
    assert arch["WxTCmd.zip"]["rebuilt"] is False and arch["WxTCmd.zip"]["version"] == "2026.11.1.0"
    # adopted authenticode tool: rebuilt from the installed folder
    assert arch["PECmd.zip"]["rebuilt"] is True and arch["PECmd.zip"]["tool"] == "PECmd"
    assert arch["PECmd.zip"]["version"] == "2026.11.0.0"
    with zipfile.ZipFile(io.BytesIO(files["archives/PECmd.zip"])) as inner:
        assert inner.read("PECmd.exe") == b"MZ pecmd"
        assert inner.read("Maps/a map.txt") == b"map"
    # sha256-pinned tool without its original archive: listed, never rebuilt
    missing = {x["tool"]: x["reason"] for x in m["missing"]}
    assert "floss" in missing and "sha256" in missing["floss"]
    assert "RECmd" in missing                     # not installed
    assert "extra-rules" not in missing           # optional, not asked for
    for name, data in files.items():
        if name.startswith("wheels/"):
            w = m["wheels"][name.split("/", 1)[1]]
            assert w == {"sha256": sha256(data), "md5": md5(data)}
    assert m["created_utc"].endswith("Z") and "dfir_version" in m
    argv = pip.calls[0]
    assert argv[argv.index("download") - 2:argv.index("download")] == ["-m", "pip"]
    assert argv[argv.index("-r") + 1] == str(lockfile)
    assert argv[argv.index("--only-binary") + 1] == ":all:"
    assert not list(out.parent.glob("*.part")) and len(list(out.parent.iterdir())) == 1


def test_bundle_no_wheels_and_with_optional(world):
    d, settings, lockfile, _ = world
    pip = FakePip()
    out = d / "b2.zip"
    build_bundle(settings, out, runner=pip, lockfile=lockfile, wheels=False, with_optional=True)
    assert pip.calls == []
    files = _read(out)
    assert not any(n.startswith("wheels/") for n in files)
    m = json.loads(files["bundle-manifest.json"])
    assert m["wheels"] == {}
    skipped = {x["tool"] for x in m["skipped"]}
    assert "extra-rules" in skipped and "hayabusa" in skipped   # optional not installed; deps-installed


def test_bundle_wheels_fallback_when_a_package_has_no_wheel(world):
    d, settings, lockfile, _ = world
    pip = FakePip(fail_only_binary=True)
    out = d / "b3.zip"
    build_bundle(settings, out, runner=pip, lockfile=lockfile)
    assert len(pip.calls) == 2 and "--prefer-binary" in pip.calls[1]
    m = json.loads(_read(out)["bundle-manifest.json"])
    assert "fusepy-3.0.1.tar.gz" in m["wheels"]
    assert any("no wheel" in p for p in m["problems"])


def test_bundle_wheels_failure_is_a_problem_not_an_abort(world):
    d, settings, lockfile, _ = world

    def broken(argv, **kw):
        raise OSError("pip is gone")
    out = d / "b4.zip"
    build_bundle(settings, out, runner=broken, lockfile=lockfile)
    m = json.loads(_read(out)["bundle-manifest.json"])
    assert m["wheels"] == {} and any("pip is gone" in p for p in m["problems"])
    assert "PECmd.zip" in m["archives"]


def test_bundle_skips_a_changed_adopted_tool(world):
    d, settings, lockfile, _ = world
    (settings.tools_dir / "eztools/PECmd/PECmd.exe").write_bytes(b"MZ tampered")
    out = d / "b5.zip"
    build_bundle(settings, out, runner=FakePip(), lockfile=lockfile, wheels=False)
    m = json.loads(_read(out)["bundle-manifest.json"])
    assert "PECmd.zip" not in m["archives"]
    assert any(x["tool"] == "PECmd" and "changed" in x["reason"] for x in m["missing"])


def test_bundle_refuses_out_path_inside_repo(world):
    d, settings, lockfile, _ = world
    repo = repo_root()
    if repo is None:
        pytest.skip("not running from a dfir checkout")
    pip = FakePip()
    for bad in (repo / "bundle.zip", repo / "docs" / "bundle.zip", repo / "src" / "x" / "b.zip"):
        with pytest.raises(ValueError, match="inside the dfir checkout"):
            build_bundle(settings, bad, runner=pip, lockfile=lockfile)
        assert not bad.exists()
    assert pip.calls == []
    # tools/ (gitignored) is the one place inside the checkout a bundle may go
    assert check_out_path(repo / "tools" / "bundles" / "b.zip", settings) == (repo / "tools" / "bundles" / "b.zip").resolve()
    with pytest.raises(ValueError, match=r"\.zip"):
        check_out_path(d / "bundle.tar", settings)


def test_offline_archive_dir(tmp_path):
    plain = tmp_path / "zips"
    plain.mkdir()
    assert bundle.offline_archive_dir(plain) == plain
    (plain / "archives").mkdir()
    assert bundle.offline_archive_dir(plain) == plain / "archives"
