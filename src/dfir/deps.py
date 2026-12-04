"""Dependency registry: every external requirement is a Dependency with a check and an optional installer."""
from __future__ import annotations

import importlib
import json
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from dfir.settings import Settings

HAYABUSA_REPO = "Yamato-Security/hayabusa"
HAYABUSA_TAG = "v4.5.1"  # pinned release (the parser targets 4.5.1's dfir-timeline CLI)
HTTP_TIMEOUT_S = 60  # per request (connect / read); never hang an unattended run

# Must match pyproject.toml [project].dependencies (asserted by tests).
PINS = {
    "dissect": "dissect>=3.22,<3.23",
    "duckdb": "duckdb>=2.0.1,<3",
    "pyyaml": "pyyaml>=6.0,<7",
    "typer": "typer>=0.29,<0.30",
    "anthropic": "anthropic>=2.17,<3",
    "openai": "openai>=3.63,<4",
}


@dataclass
class ToolCheck:
    name: str
    ok: bool
    detail: str


@dataclass
class Dependency:
    name: str
    check: Callable[[Settings], ToolCheck]
    install: Callable[[Settings], None] | None = None
    required: bool = True


REGISTRY: list[Dependency] = []


def register_dependency(dep: Dependency) -> None:
    """Add (or replace, by name) a dependency in the registry."""
    for i, existing in enumerate(REGISTRY):
        if existing.name == dep.name:
            REGISTRY[i] = dep
            return
    REGISTRY.append(dep)


def fix_missing(settings: Settings, deps: list[Dependency] | None = None) -> list[ToolCheck]:
    """Run installers for failing checks, then re-check. Never raises. Returns one result per dependency."""
    results: list[ToolCheck] = []
    for dep in list(REGISTRY if deps is None else deps):
        try:
            res = dep.check(settings)
        except Exception as e:  # noqa: BLE001
            res = ToolCheck(dep.name, False, f"check failed: {e}")
        if not res.ok and dep.install is not None:
            try:
                dep.install(settings)
            except Exception as e:  # noqa: BLE001
                results.append(ToolCheck(dep.name, False, f"install failed: {e}"))
                continue
            try:
                res = dep.check(settings)
            except Exception as e:  # noqa: BLE001
                res = ToolCheck(dep.name, False, f"check failed: {e}")
        results.append(res)
    return results


# ---------------------------------------------------------------- downloads

def _open(opener, url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "dfir-install"})
    return opener(req, timeout=HTTP_TIMEOUT_S)


def download_release_asset(repo: str, asset_pattern: str, dest: Path,
                           opener=urllib.request.urlopen, tag: str | None = None) -> Path:
    """Download the asset matching regex `asset_pattern` of release `tag` (latest if None) into `dest`."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    which = f"tags/{tag}" if tag else "latest"
    with _open(opener, f"https://api.github.com/repos/{repo}/releases/{which}") as resp:
        release = json.loads(resp.read().decode("utf-8"))
    pat = re.compile(asset_pattern)
    asset = next((a for a in release.get("assets", []) if pat.search(a["name"])), None)
    if asset is None:
        raise RuntimeError(f"no asset matching {asset_pattern!r} in release {tag or 'latest'} of {repo}")
    out = dest / Path(asset["name"]).name
    with _open(opener, asset["browser_download_url"]) as resp:
        out.write_bytes(resp.read())
    return out


def _detect_os() -> str:
    return "windows" if sys.platform == "win32" else "linux"


def install_hayabusa_into(dest: Path, opener=urllib.request.urlopen, os_name: str | None = None) -> Path:
    """Download the pinned Hayabusa release into `dest`, extract it and normalise the exe name."""
    os_name = os_name or _detect_os()
    if os_name == "windows":
        pattern, exe_glob, final = r"win-x64\.zip$", "hayabusa*-win-x64*.exe", "hayabusa.exe"
    elif os_name == "linux":
        pattern, exe_glob, final = r"lin-x64-gnu\.zip$", "hayabusa*-lin-x64-gnu", "hayabusa"
    else:
        raise RuntimeError(f"unsupported OS for Hayabusa auto-install: {os_name}")
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        archive = download_release_asset(HAYABUSA_REPO, pattern, Path(tmp), opener=opener,
                                         tag=HAYABUSA_TAG)
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest)
    found = next(iter(sorted(dest.rglob(exe_glob))), None)
    if found is None:
        raise RuntimeError("Hayabusa exe not found after extraction")
    if found.parent != dest:  # archive had a top-level folder: hoist its contents
        for child in list(found.parent.iterdir()):
            target = dest / child.name
            if target.exists():
                shutil.rmtree(target) if target.is_dir() else target.unlink()
            shutil.move(str(child), str(target))
        found = dest / found.name
    target = dest / final
    if found != target:
        if target.exists():
            target.unlink()
        found.rename(target)
    if os_name == "linux":
        target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return target


# ---------------------------------------------------------------- built-in entries

def _python_check(settings: Settings) -> ToolCheck:
    from dfir.doctor import python_version_ok
    v = sys.version_info
    return ToolCheck("python", python_version_ok((v.major, v.minor)), f"{v.major}.{v.minor}.{v.micro}")


def _package_dep(name: str, module: str) -> Dependency:
    def check(settings: Settings) -> ToolCheck:
        try:
            importlib.import_module(module)
            return ToolCheck(name, True, "import ok")
        except Exception as e:  # noqa: BLE001
            return ToolCheck(name, False, f"import failed: {e}")

    def install(settings: Settings) -> None:
        r = subprocess.run([sys.executable, "-m", "pip", "install", PINS.get(name, name)],
                           capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            raise RuntimeError(f"pip install {name} failed (exit {r.returncode}): {r.stderr.strip()[-300:]}")
        importlib.invalidate_caches()

    return Dependency(name, check, install)


def _hayabusa_exe(settings: Settings) -> Path:
    exe = settings.tools.get("hayabusa")
    if exe is None:
        raise RuntimeError("no 'hayabusa' path configured in settings.tools")
    return Path(exe)


def _hayabusa_check(settings: Settings) -> ToolCheck:
    exe = settings.tools.get("hayabusa")
    if exe is None or not Path(exe).exists():
        return ToolCheck("hayabusa", False, f"not found: {exe}")
    try:
        # Hayabusa 4.5.1 rejects --help, so use the `help` subcommand.
        r = subprocess.run([str(exe), "help"], capture_output=True, text=True, timeout=60)
        return ToolCheck("hayabusa", r.returncode == 0, f"help exit {r.returncode}")
    except Exception as e:  # noqa: BLE001
        return ToolCheck("hayabusa", False, f"failed to run: {e}")


def _hayabusa_install(settings: Settings) -> None:
    exe = _hayabusa_exe(settings)
    install_hayabusa_into(exe.parent)


def _rules_dir(settings: Settings) -> Path | None:
    exe = settings.tools.get("hayabusa")
    return Path(exe).parent / "rules" if exe else None


def _rules_check(settings: Settings) -> ToolCheck:
    rules = _rules_dir(settings)
    if rules is not None and rules.is_dir() and any(rules.iterdir()):
        return ToolCheck("hayabusa_rules", True, str(rules))
    return ToolCheck("hayabusa_rules", False, f"rules dir missing or empty: {rules}")


def _rules_install(settings: Settings) -> None:
    exe = _hayabusa_exe(settings)
    if not exe.exists():
        raise RuntimeError(f"hayabusa not installed: {exe}")
    r = subprocess.run([str(exe), "update-rules"], cwd=str(exe.parent), stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=1800)
    if r.returncode != 0:
        raise RuntimeError(f"hayabusa update-rules failed (exit {r.returncode})")


def _register_builtins() -> None:
    register_dependency(Dependency("python", _python_check))
    for name, module in [("dissect", "dissect.target"), ("duckdb", "duckdb"), ("pyyaml", "yaml"),
                         ("typer", "typer"), ("anthropic", "anthropic"), ("openai", "openai")]:
        register_dependency(_package_dep(name, module))
    register_dependency(Dependency("hayabusa", _hayabusa_check, _hayabusa_install))
    register_dependency(Dependency("hayabusa_rules", _rules_check, _rules_install))


_register_builtins()
