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


# --- fix round 1: unreadable files, Hayabusa, wheel verification, pip cache reuse ----------------

def test_bundle_unreadable_file_is_a_problem_not_an_abort(world, monkeypatch):
    d, settings, lockfile, _ = world
    real = bundle._hashes

    def flaky(path):
        if "capa" in Path(path).name:
            raise OSError("locked by a scanner")
        return real(path)
    monkeypatch.setattr(bundle, "_hashes", flaky)
    out = d / "b6.zip"
    build_bundle(settings, out, runner=FakePip(), lockfile=lockfile, wheels=False)
    m = json.loads(_read(out)["bundle-manifest.json"])
    assert "capa-v1.0.0-windows.zip" not in m["archives"] and "PECmd.zip" in m["archives"]
    assert any("capa" in p and "locked by a scanner" in p for p in m["problems"])


def _fail_opener(req, timeout=None):
    raise AssertionError(f"no network in tests: {getattr(req, 'full_url', req)}")


@pytest.fixture
def hayabusa_world(world, monkeypatch):
    """world + an installed Hayabusa (fake zip pinned for this test, cached) with rules."""
    from dfir import deps
    d, settings, lockfile, zips = world
    root = settings.tools_dir
    hb_zip = make_zip({"hayabusa-4.5.1-win-x64.exe": b"MZ hayabusa", "config/level.txt": "x"})
    monkeypatch.setattr(deps, "HAYABUSA_ZIP_SHA256", {"windows": sha256(hb_zip), "linux": sha256(hb_zip)})
    (root / ".cache" / "hayabusa").mkdir(parents=True)
    (root / ".cache" / "hayabusa" / "hayabusa-4.5.1-win-x64.zip").write_bytes(hb_zip)
    exe = root / "hayabusa" / "hayabusa.exe"
    rules = exe.parent / "rules"
    (rules / "sub dir").mkdir(parents=True)
    (rules / ".git").mkdir()
    exe.write_bytes(b"MZ hayabusa")
    (rules / "a.yml").write_text("title: a", encoding="utf-8")
    (rules / "sub dir" / "b.yml").write_text("title: b", encoding="utf-8")
    (rules / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    return d, settings_for(root, tools={"hayabusa": exe}), lockfile, hb_zip


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="the Windows Hayabusa asset")
def test_bundle_round_trips_through_an_offline_install(hayabusa_world):
    from dfir import deps
    from dfir.toolreg.install import install_all, record_hayabusa

    from .fakes import read_lock, runs_prober, valid_verifier
    d, settings, lockfile, hb_zip = hayabusa_world
    root = settings.tools_dir
    out = d / "bundle out" / "dfir bundle.zip"
    build_bundle(settings, out, runner=FakePip(), lockfile=lockfile, opener=_fail_opener)
    files = _read(out)
    assert files["hayabusa/hayabusa-4.5.1-win-x64.zip"] == hb_zip
    assert "hayabusa/rules/a.yml" in files and "hayabusa/rules/sub dir/b.yml" in files
    assert not any(".git" in n for n in files)
    m = json.loads(files["bundle-manifest.json"])
    assert m["hayabusa"]["sha256"] == sha256(hb_zip) and m["hayabusa"]["md5"] == md5(hb_zip)
    assert m["hayabusa"]["rules_fingerprint"] == deps.rules_content_fingerprint(root / "hayabusa" / "rules")
    assert m["hayabusa"]["rules_files"] == 2
    assert not any(x["tool"] == "hayabusa" for x in m["skipped"] + m["missing"])

    # a fresh machine: expand the bundle as install.ps1 does, verify it, install from it only
    x = d / "expanded bundle"
    with zipfile.ZipFile(out) as zf:
        zf.extractall(x)
    assert bundle.verify_bundle(x) == []
    root2 = d / "fresh root"
    exe2 = root2 / "hayabusa" / "hayabusa.exe"
    s2 = settings_for(root2, tools={"hayabusa": exe2})
    deps.install_hayabusa(s2, offline_dir=x)
    assert exe2.read_bytes() == b"MZ hayabusa"
    deps.install_hayabusa_rules(s2, offline_dir=x)
    assert (root2 / "hayabusa" / "rules" / "sub dir" / "b.yml").read_text(encoding="utf-8") == "title: b"
    results = {r.name: r for r in install_all(s2, offline_dir=bundle.offline_archive_dir(x),
                                              verifier=valid_verifier(), prober=runs_prober())}
    for name in ("PECmd", "WxTCmd", "capa"):
        assert (results[name].ok, results[name].action) == (True, "installed"), results[name]
    assert (root2 / "eztools" / "PECmd" / "Maps" / "a map.txt").read_text(encoding="utf-8") == "map"
    hb = record_hayabusa(s2)
    assert hb.ok, hb
    lock2 = read_lock(root2)["tools"]
    assert lock2["hayabusa"]["rules_fingerprint"] == m["hayabusa"]["rules_fingerprint"]
    assert lock2["hayabusa"]["exe_sha256"] == sha256(b"MZ hayabusa")
    assert lock2["capa"]["archive_sha256"] == m["archives"]["capa-v1.0.0-windows.zip"]["sha256"]


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="the Windows Hayabusa asset")
def test_offline_rules_refused_when_fingerprint_differs(hayabusa_world, tmp_path):
    from dfir import deps
    d, settings, lockfile, _ = hayabusa_world
    out = d / "b7.zip"
    build_bundle(settings, out, runner=FakePip(), lockfile=lockfile, wheels=False, opener=_fail_opener)
    x = d / "expanded 7"
    with zipfile.ZipFile(out) as zf:
        zf.extractall(x)
    (x / "hayabusa" / "rules" / "a.yml").write_text("title: tampered", encoding="utf-8")
    exe2 = d / "root 7" / "hayabusa" / "hayabusa.exe"
    with pytest.raises(RuntimeError, match="fingerprint"):
        deps.install_hayabusa_rules(settings_for(d / "root 7", tools={"hayabusa": exe2}), offline_dir=x)
    assert not (exe2.parent / "rules").exists()


def _expanded(world, **kw):
    d, settings, lockfile, _ = world
    out = d / "verify me.zip"
    build_bundle(settings, out, runner=FakePip(), lockfile=lockfile, **kw)
    x = d / "verify dir"
    with zipfile.ZipFile(out) as zf:
        zf.extractall(x)
    return x


def test_verify_bundle_accepts_a_built_bundle_and_refuses_tampering(world, capsys):
    x = _expanded(world)
    assert bundle.verify_bundle(x) == []
    assert bundle.main(["verify", str(x)]) == 0
    assert "[OK] bundle wheels: 2 file(s)" in capsys.readouterr().out
    w = x / "wheels" / "typer-0.29.3-py3-none-any.whl"
    w.write_bytes(b"evil wheel")
    (x / "wheels" / "planted-1.0-py3-none-any.whl").write_bytes(b"extra")
    (x / "wheels" / "PyYAML-6.0.4-cp312-cp312-win_amd64.whl").unlink()
    problems = bundle.verify_bundle(x)
    assert any("typer-0.29.3-py3-none-any.whl: sha256" in p for p in problems)
    assert any("planted-1.0-py3-none-any.whl: not listed" in p for p in problems)
    assert any("PyYAML-6.0.4-cp312-cp312-win_amd64.whl: listed" in p and "missing" in p for p in problems)
    assert bundle.main(["verify", str(x)]) == 1
    assert "[REFUSED]" in capsys.readouterr().out
    (x / "bundle-manifest.json").unlink()
    assert bundle.verify_bundle(x) and bundle.main(["verify", str(x)]) == 1


def test_verify_runs_with_only_the_standard_library(world):
    """install.ps1 runs `verify` before pip has installed anything: no third-party imports."""
    import os
    import sys
    x = _expanded(world)
    src = Path(bundle.__file__).resolve().parents[2]
    code = ("import sys\n"
            "for m in ('yaml', 'duckdb', 'typer', 'dissect', 'anthropic', 'openai', 'psutil', 'yara'):\n"
            "    sys.modules[m] = None\n"
            "import runpy\n"
            "sys.argv = ['bundle', 'verify', sys.argv[1]]\n"
            "runpy.run_module('dfir.toolreg.bundle', run_name='__main__')\n")
    r = subprocess.run([sys.executable, "-c", code, str(x)], capture_output=True, text=True, timeout=120,
                       env={**os.environ, "PYTHONPATH": str(src)})
    assert r.returncode == 0, r.stderr + r.stdout
    assert "[OK] bundle wheels" in r.stdout


def test_bundle_reuses_the_pip_cache_when_it_covers_the_lock(world):
    d, settings, lockfile, _ = world
    cache = settings.tools_dir / ".cache" / "pip"
    cache.mkdir(parents=True)
    (cache / "PyYAML-6.0.4-cp312-cp312-win_amd64.whl").write_bytes(b"cached yaml")
    (cache / "typer-0.29.3-py3-none-any.whl").write_bytes(b"cached typer")
    (cache / "setuptools-80.9.0-py3-none-any.whl").write_bytes(b"cached setuptools")
    pip = FakePip()
    out = d / "b8.zip"
    build_bundle(settings, out, runner=pip, lockfile=lockfile)
    assert pip.calls == []
    files = _read(out)
    assert files["wheels/typer-0.29.3-py3-none-any.whl"] == b"cached typer"
    m = json.loads(files["bundle-manifest.json"])
    assert set(m["wheels"]) == {"PyYAML-6.0.4-cp312-cp312-win_amd64.whl", "typer-0.29.3-py3-none-any.whl",
                                "setuptools-80.9.0-py3-none-any.whl"}
    # a cache that misses a locked package is not used
    (cache / "typer-0.29.3-py3-none-any.whl").unlink()
    build_bundle(settings, d / "b9.zip", runner=pip, lockfile=lockfile)
    assert len(pip.calls) == 1
