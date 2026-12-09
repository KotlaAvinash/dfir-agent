"""Dependency registry: every external requirement is a Dependency with a check and an optional installer."""
from __future__ import annotations

import hashlib
import importlib
import json
import os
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
# SHA-256 of the official release zips for HAYABUSA_TAG, keyed by os name.  Source: the
# per-asset `digest` GitHub publishes in the release metadata
# (`gh api repos/Yamato-Security/hayabusa/releases/tags/v4.5.1`, assets hayabusa-4.5.1-win-x64.zip
# and hayabusa-4.5.1-lin-x64-gnu.zip).  Update together with HAYABUSA_TAG.
HAYABUSA_ZIP_SHA256 = {
    "windows": "fb93b5c3c5b723d51ed1f8893354a1a8df627ced185e86d6c75e644fc9229eac",
    "linux": "ea4db143dd51320fb9a0a9344a42305755d15a264cc2167e4c2adf6fe0f38297",
}
HTTP_TIMEOUT_S = 60  # per request (connect / read); never hang an unattended run

# Must match pyproject.toml [project].dependencies (asserted by tests).
PINS = {
    "dissect": "dissect>=3.22,<3.23",
    "duckdb": "duckdb>=2.0.1,<3",
    "pyyaml": "pyyaml>=6.0,<7",
    "typer": "typer>=0.29,<0.30",
    "anthropic": "anthropic>=2.17,<3",
    "openai": "openai>=3.63,<4",
    "psutil": "psutil>=7.2.2,<8",
    "yara-python": "yara-python>=4.5.4,<4.6",
    "volatility3": "volatility3>=2.28.2,<2.29",
    "dpkt": "dpkt>=1.9.8,<1.10",
    "keyring": "keyring>=25.7,<26",
}
TOOL_PREFIX = "tool:"   # registry tools appear as dependencies named tool:<name> (never required)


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


def fix_missing(settings: Settings, deps: list[Dependency] | None = None, *,
                allow_install: bool = False) -> list[ToolCheck]:
    """Check every dependency; only with `allow_install` (doctor --fix) run installers for failing
    ones and re-check. Never raises. Returns one result per dependency."""
    results: list[ToolCheck] = []
    for dep in list(REGISTRY if deps is None else deps):
        try:
            res = dep.check(settings)
        except Exception as e:  # noqa: BLE001
            res = ToolCheck(dep.name, False, f"check failed: {e}")
        if allow_install and not res.ok and dep.install is not None:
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

def download_release_asset(repo: str, asset_pattern: str, dest: Path,
                           opener=urllib.request.urlopen, tag: str | None = None) -> Path:
    """Download the asset matching regex `asset_pattern` of release `tag` (latest if None) into `dest`.
    Both requests go through dfir.toolreg.fetch (urllib, then Windows curl on a TLS verification
    failure); a failure raises FetchError, a RuntimeError."""
    return download_release_asset_with_transport(repo, asset_pattern, dest, opener=opener, tag=tag)[0]


def download_release_asset_with_transport(repo: str, asset_pattern: str, dest: Path,
                                          opener=urllib.request.urlopen,
                                          tag: str | None = None) -> tuple[Path, str]:
    """download_release_asset, also returning the asset's transport (urllib | curl)."""
    from dfir.toolreg.fetch import fetch
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    which = f"tags/{tag}" if tag else "latest"
    meta = dest / f".release-{os.getpid()}-{id(dest):x}.json"
    try:
        fetch(f"https://api.github.com/repos/{repo}/releases/{which}", meta, opener=opener,
              timeout=HTTP_TIMEOUT_S)
        release = json.loads(meta.read_text(encoding="utf-8"))
    finally:
        meta.unlink(missing_ok=True)
    pat = re.compile(asset_pattern)
    asset = next((a for a in release.get("assets", []) if pat.search(a["name"])), None)
    if asset is None:
        raise RuntimeError(f"no asset matching {asset_pattern!r} in release {tag or 'latest'} of {repo}")
    out = dest / Path(asset["name"]).name
    got = fetch(asset["browser_download_url"], out, opener=opener, timeout=HTTP_TIMEOUT_S)
    return out, got.transport


# Sidecars in the Hayabusa cache folder (never matched by the release-zip pattern):
#   <zip>.fetch.json  how that verified zip was downloaded ({"transport", "sha256", "fetched_utc"})
#   install.json      the last install_hayabusa_into: {"source": url|local, "transport", "archive", ...}
# record_hayabusa (dfir.toolreg.install) copies `transport` into the tools lock entry.
HAYABUSA_INSTALL_INFO = "install.json"


def _write_json(path: Path, data: dict) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass   # a sidecar is informational: never fail an install over it
    finally:
        tmp.unlink(missing_ok=True)


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def hayabusa_zip_transport(zip_path: Path) -> str | None:
    """How a cached Hayabusa zip was downloaded (urllib | curl), from its .fetch.json; None if unknown."""
    t = _read_json(Path(zip_path).with_name(Path(zip_path).name + ".fetch.json")).get("transport")
    return t if t in ("urllib", "curl") else None


def hayabusa_install_info(cache_dir: Path) -> dict:
    """The last Hayabusa install record in `cache_dir` ({} when there is none)."""
    return _read_json(Path(cache_dir) / HAYABUSA_INSTALL_INFO)


def _detect_os() -> str:
    return "windows" if sys.platform == "win32" else "linux"


def _hayabusa_layout(os_name: str) -> tuple[str, str, str]:
    """(release asset regex, exe glob inside the zip, final exe name) for one OS."""
    if os_name == "windows":
        return r"win-x64\.zip$", "hayabusa*-win-x64*.exe", "hayabusa.exe"
    if os_name == "linux":
        return r"lin-x64-gnu\.zip$", "hayabusa*-lin-x64-gnu", "hayabusa"
    raise RuntimeError(f"unsupported OS for Hayabusa auto-install: {os_name}")


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def hayabusa_offline_dirs(offline_dir: Path) -> list[Path]:
    """Where an offline folder may hold the Hayabusa zip and rules: `<folder>/hayabusa` (a
    bundle) and the folder itself (a plain folder of zips)."""
    offline_dir = Path(offline_dir)
    return [offline_dir / "hayabusa", offline_dir]


def cached_hayabusa_zip(cache_dir: Path, os_name: str | None = None) -> Path | None:
    """The verified pinned Hayabusa zip already in `cache_dir` (sha256 equal to the pin), else None.
    Never downloads."""
    os_name = os_name or _detect_os()
    pattern, _glob, _final = _hayabusa_layout(os_name)
    pat, expected = re.compile(pattern), HAYABUSA_ZIP_SHA256[os_name]
    cache_dir = Path(cache_dir)
    if cache_dir.is_dir():
        for p in sorted(cache_dir.iterdir()):
            if p.is_file() and pat.search(p.name) and _file_sha256(p) == expected:
                return p
    return None


def fetch_hayabusa_zip(cache_dir: Path, *, opener=urllib.request.urlopen, os_name: str | None = None,
                       offline_dir: Path | None = None) -> Path:
    """The pinned Hayabusa release zip, verified against HAYABUSA_ZIP_SHA256. With `offline_dir`:
    only from that folder (never downloads). Otherwise a verified copy in `cache_dir`, else a
    download into `cache_dir` (kept there, so bundles and re-installs reuse it)."""
    os_name = os_name or _detect_os()
    pattern, _glob, _final = _hayabusa_layout(os_name)
    expected = HAYABUSA_ZIP_SHA256[os_name]
    pat = re.compile(pattern)
    if offline_dir is not None:
        seen = []
        for folder in hayabusa_offline_dirs(offline_dir):
            if not folder.is_dir():
                continue
            for p in sorted(folder.iterdir()):
                if p.is_file() and p.name.lower().startswith("hayabusa") and pat.search(p.name.lower()):
                    got = _file_sha256(p)
                    if got == expected:
                        return p
                    seen.append(f"{p.name} ({got})")
        if seen:
            raise RuntimeError(f"Hayabusa {HAYABUSA_TAG} offline zip SHA-256 mismatch: "
                               f"{', '.join(seen)}; expected {expected}; refusing to install")
        raise RuntimeError(f"no Hayabusa {HAYABUSA_TAG} zip in {offline_dir} (or its hayabusa folder); "
                           f"use a bundle from `dfir tools bundle`, or run dfir doctor --fix online")
    cache_dir = Path(cache_dir)
    cached = cached_hayabusa_zip(cache_dir, os_name)
    if cached is not None:
        return cached
    archive, transport = download_release_asset_with_transport(HAYABUSA_REPO, pattern, cache_dir,
                                                               opener=opener, tag=HAYABUSA_TAG)
    got = _file_sha256(archive)
    if got != expected:
        archive.unlink(missing_ok=True)
        raise RuntimeError(f"Hayabusa {HAYABUSA_TAG} download SHA-256 mismatch (got "
                           f"{got}, expected {expected}); refusing to install")
    from datetime import datetime, timezone
    _write_json(archive.with_name(archive.name + ".fetch.json"), {
        "transport": transport, "sha256": got,
        "fetched_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")})
    return archive


def install_hayabusa_into(dest: Path, opener=urllib.request.urlopen, os_name: str | None = None, *,
                          offline_dir: Path | None = None, cache_dir: Path | None = None) -> Path:
    """Install the pinned Hayabusa release into `dest` (downloaded, or from `offline_dir`),
    extract it and normalise the exe name. The verified zip is kept in `cache_dir` when given."""
    os_name = os_name or _detect_os()
    _pattern, exe_glob, final = _hayabusa_layout(os_name)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        archive = fetch_hayabusa_zip(Path(cache_dir) if cache_dir is not None else Path(tmp),
                                     opener=opener, os_name=os_name, offline_dir=offline_dir)
        transport = None if offline_dir is not None else hayabusa_zip_transport(archive)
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
    if cache_dir is not None:
        from datetime import datetime, timezone
        Path(cache_dir).mkdir(parents=True, exist_ok=True)
        _write_json(Path(cache_dir) / HAYABUSA_INSTALL_INFO, {
            "source": "local" if offline_dir is not None else "url", "transport": transport,
            "archive": archive.name, "installed_to": str(dest),
            "installed_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")})
    return target


# ---------------------------------------------------------------- rules fingerprint

_HEX40 = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def _git_head(rules_dir: Path) -> str | None:
    """Resolve HEAD of a git checkout by reading .git directly (no git binary needed)."""
    git = rules_dir / ".git"
    try:
        if git.is_file():  # worktree/submodule pointer
            m = re.match(r"gitdir:\s*(.+)", git.read_text(encoding="utf-8").strip())
            if not m:
                return None
            git = (rules_dir / m.group(1)).resolve()
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        if _HEX40.fullmatch(head):
            return head
        ref = head.removeprefix("ref:").strip()
        loose = git / ref
        if loose.is_file():
            val = loose.read_text(encoding="utf-8").strip()
            return val if _HEX40.fullmatch(val) else None
        packed = git / "packed-refs"
        if packed.is_file():
            for line in packed.read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref and _HEX40.fullmatch(parts[0]):
                    return parts[0]
    except OSError:
        return None
    return None


def rules_fingerprint(rules_dir: Path) -> str:
    """Identify the detection rule set: the git commit if rules_dir is a checkout, else a sha256
    over sorted (relative path, file sha256) of every *.yml.  "none" if the directory is absent."""
    rules_dir = Path(rules_dir)
    if not rules_dir.is_dir():
        return "none"
    if (rules_dir / ".git").exists():
        head = _git_head(rules_dir)
        if head:
            return head
    return rules_content_fingerprint(rules_dir)


def rules_content_fingerprint(rules_dir: Path) -> str:
    """sha256 over sorted (relative path, file sha256) of every *.yml outside .git ("none" if the
    directory is absent). Content only, so a copied rule set matches its source."""
    rules_dir = Path(rules_dir)
    if not rules_dir.is_dir():
        return "none"
    outer = hashlib.sha256()
    for f in sorted(rules_dir.rglob("*.yml"), key=lambda x: x.relative_to(rules_dir).as_posix()):
        rel = f.relative_to(rules_dir)
        if not f.is_file() or ".git" in rel.parts:
            continue
        outer.update(rel.as_posix().encode("utf-8") + b"\0")
        outer.update(hashlib.sha256(f.read_bytes()).hexdigest().encode("ascii") + b"\n")
    return outer.hexdigest()


def copy_rules_from(src: Path, dest: Path, expected_fingerprint: str | None = None) -> str:
    """Copy a Hayabusa rules folder (without .git) to `dest` through a staging folder, after
    checking its content fingerprint against `expected_fingerprint` when given. Returns the
    fingerprint of the copied rules."""
    src, dest = Path(src), Path(dest)
    got = rules_content_fingerprint(src)
    if expected_fingerprint and got != expected_fingerprint:
        raise RuntimeError(f"bundled Hayabusa rules fingerprint {got} differs from the bundle "
                           f"manifest's {expected_fingerprint}; refusing to copy them")
    staging = dest.parent / f".{dest.name}.{os.getpid()}.staging"
    shutil.rmtree(staging, ignore_errors=True)
    shutil.copytree(src, staging, ignore=shutil.ignore_patterns(".git"))
    if dest.exists():
        if any(dest.iterdir()):
            shutil.rmtree(staging, ignore_errors=True)
            raise RuntimeError(f"{dest} is not empty; not replacing existing rules")
        dest.rmdir()
    os.replace(staging, dest)
    return rules_content_fingerprint(dest)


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


def _hayabusa_cache(settings: Settings) -> Path:
    from dfir.toolreg.registry import tools_root
    return tools_root(settings) / ".cache" / "hayabusa"


def install_hayabusa(settings: Settings, offline_dir: Path | None = None) -> None:
    """Install the pinned Hayabusa next to settings.tools.hayabusa: from `offline_dir` (never
    downloads) or downloaded; the verified zip is cached under <tools root>/.cache/hayabusa."""
    exe = _hayabusa_exe(settings)
    install_hayabusa_into(exe.parent, offline_dir=offline_dir, cache_dir=_hayabusa_cache(settings))


def _hayabusa_install(settings: Settings) -> None:
    install_hayabusa(settings)


def _rules_dir(settings: Settings) -> Path | None:
    exe = settings.tools.get("hayabusa")
    return Path(exe).parent / "rules" if exe else None


def _rules_check(settings: Settings) -> ToolCheck:
    rules = _rules_dir(settings)
    if rules is not None and rules.is_dir() and any(rules.iterdir()):
        return ToolCheck("hayabusa_rules", True, str(rules))
    return ToolCheck("hayabusa_rules", False, f"rules dir missing or empty: {rules}")


def _bundle_manifest(offline_dir: Path) -> dict:
    try:
        data = json.loads((Path(offline_dir) / "bundle-manifest.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def install_hayabusa_rules(settings: Settings, offline_dir: Path | None = None) -> None:
    """Hayabusa rules: with `offline_dir`, copied from its hayabusa/rules folder (checked against
    the bundle manifest's fingerprint when there is one); otherwise `hayabusa update-rules`."""
    if offline_dir is None:
        _rules_install(settings)
        return
    exe = _hayabusa_exe(settings)
    src = next((d / "rules" for d in hayabusa_offline_dirs(offline_dir) if (d / "rules").is_dir()), None)
    if src is None:
        raise RuntimeError(f"no Hayabusa rules folder in {offline_dir} (expected hayabusa/rules, as in "
                           f"a bundle from `dfir tools bundle`)")
    expected = (_bundle_manifest(offline_dir).get("hayabusa") or {}).get("rules_fingerprint")
    copy_rules_from(src, exe.parent / "rules", expected)


def with_offline(dependencies: list[Dependency], offline_dir: Path | None) -> list[Dependency]:
    """The same dependencies, with the built-in Hayabusa and rules installers bound to
    `offline_dir` (so doctor --fix --offline never downloads them)."""
    if offline_dir is None:
        return list(dependencies)
    out = []
    for d in dependencies:
        if d.install is _hayabusa_install:
            d = Dependency(d.name, d.check, lambda s: install_hayabusa(s, offline_dir), d.required)
        elif d.install is _rules_install:
            d = Dependency(d.name, d.check, lambda s: install_hayabusa_rules(s, offline_dir), d.required)
        out.append(d)
    return out


def _rules_install(settings: Settings) -> None:
    exe = _hayabusa_exe(settings)
    if not exe.exists():
        raise RuntimeError(f"hayabusa not installed: {exe}")
    r = subprocess.run([str(exe), "update-rules"], cwd=str(exe.parent), stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=1800)
    if r.returncode != 0:
        raise RuntimeError(f"hayabusa update-rules failed (exit {r.returncode})")


def is_registry_dependency(name: str) -> bool:
    """A dependency that stands for the tool registry (tool:<name>, dotnet): never required."""
    return name.startswith(TOOL_PREFIX) or name == "dotnet"


def tool_dependency(name: str) -> Dependency:
    """One registry tool as a dependency: checked through tool_status, installed through
    install_tool. Not required: a missing tool falls back to Dissect / other parsers."""
    def check(settings: Settings) -> ToolCheck:
        from dfir.toolreg import status as st
        s = st.tool_status(name, settings)
        ok = s.available or s.reason in ("optional_absent", "not_windows")
        detail = f"{s.version} {s.detail}".strip() if s.available else f"{s.reason}: {s.detail}"
        return ToolCheck(TOOL_PREFIX + name, ok, detail)

    def install(settings: Settings) -> None:
        from dfir.toolreg import install as inst
        from dfir.toolreg.registry import load_registry, tools_root
        entry = load_registry(settings).get(name)
        if entry is None:
            raise RuntimeError(f"{name} is not in the tool registry")
        r = inst.install_tool(entry, tools_root(settings))
        if not r.ok:
            raise RuntimeError(f"{r.action}: {r.detail}")

    return Dependency(TOOL_PREFIX + name, check, install, required=False)


def _majors(versions) -> str:
    majors = {str(v).split(".")[0] for v in versions}
    return ", ".join(sorted(majors, key=lambda m: (not m.isdigit(), int(m) if m.isdigit() else 0, m)))


def dotnet_summary(settings: Settings) -> tuple[bool, str]:
    """(nothing missing?, "installed: ...; tools need: ...; missing: ...") for the shared .NET
    runtimes: what is installed, which majors the installed registry tools need (and which tools),
    and, for each missing one, the exact winget command. Never installs anything."""
    from dfir.toolreg import status as st
    from dfir.toolreg.registry import load_registry
    runtimes = st.dotnet_runtimes()
    installed = "; ".join(f"{fw} {_majors(vs)}" for fw, vs in sorted(runtimes.items()) if vs)
    needs: dict[tuple[str, int], list[str]] = {}
    exes: dict[tuple[str, int], Path] = {}
    for entry in load_registry(settings).of_kind("cli", "gui"):
        try:
            s = st.tool_status(entry.name, settings)
            need = st.runtime_need(s.exe) if s.exe is not None else None
        except Exception:  # noqa: BLE001 - one unreadable tool never breaks the summary
            continue
        if need is not None:
            needs.setdefault(need, []).append(entry.name)
            exes.setdefault(need, s.exe)
    missing = []
    for need, exe in sorted(exes.items()):
        ok, detail = st.runtime_ok(exe, runtimes)
        if not ok:
            missing.append(f"{detail} (for {', '.join(needs[need])})")
    need_text = "; ".join(f"{fw} {major} ({', '.join(names)})" for (fw, major), names in sorted(needs.items()))
    return not missing, (f"installed: {installed or 'none (dotnet not found)'}; "
                         f"tools need: {need_text or 'none'}; missing: {' | '.join(missing) or 'none'}")


def missing_pipeline_tools(settings: Settings) -> list[str]:
    """Registry tools the pipeline would run (pipeline: true, or an EZ parser step) that are not
    available; their artifacts are parsed by Dissect / the other parsers instead. Never raises."""
    try:
        from dfir.toolreg import status as st
        from dfir.toolreg.registry import load_registry
        out = []
        for e in load_registry(settings).entries.values():
            if not (e.pipeline or (e.ez or {}).get("step")):
                continue
            try:
                if not st.tool_status(e.name, settings).available:
                    out.append(e.name)
            except Exception:  # noqa: BLE001
                out.append(e.name)
        return out
    except Exception:  # noqa: BLE001
        return []


def _volatility_default_symbol_dirs() -> list[Path]:
    """Volatility 3's own symbol directories (empty if volatility3 cannot be imported)."""
    try:
        from volatility3.framework import constants
        return [Path(p) for p in constants.SYMBOL_BASEPATHS]
    except Exception:  # noqa: BLE001
        return []


def _dotnet_check(settings: Settings) -> ToolCheck:
    ok, detail = dotnet_summary(settings)
    return ToolCheck("dotnet", ok, detail)


def register_registry_tools(settings: Settings | None = None) -> None:
    """(Re)register one `tool:<name>` dependency per tool-registry entry (built-ins, plus the
    user's when `settings` names a user folder) and the `dotnet` runtime line. Never raises."""
    try:
        from dfir.toolreg.registry import load_registry
        names = list(load_registry(settings).entries)
    except Exception:  # noqa: BLE001 - a broken registry must not break the other checks
        names = []
    keep = [d for d in REGISTRY if not is_registry_dependency(d.name)]
    REGISTRY[:] = keep + [tool_dependency(n) for n in names] + [
        Dependency("dotnet", _dotnet_check, required=False)]


def _has_windows_symbols(d: Path) -> bool:
    try:
        if not d.is_dir():
            return False
        if any(d.glob("windows*.zip")):
            return True
        # kernel symbol tables only: windows/<name>.pdb/<GUID>-<age>.json[.xz]; the helper type
        # JSONs Volatility ships (windows/bigpools/*.json, windows/callbacks-x64.json) do not count
        w = d / "windows"
        if not w.is_dir():
            return False
        return any(any(p.glob("*.json.xz")) or any(p.glob("*.json"))
                   for p in w.rglob("*.pdb") if p.is_dir())
    except OSError:
        return False


def _volatility_symbols_check(settings: Settings) -> ToolCheck:
    dirs: list[Path] = []
    if settings.volatility_symbols_dir is not None:
        dirs.append(Path(settings.volatility_symbols_dir))
    dirs.extend(d for d in _volatility_default_symbol_dirs() if d not in dirs)
    found = [d for d in dirs if _has_windows_symbols(d)]
    if found:
        return ToolCheck("volatility_symbols", True, "Windows symbol pack in " + ", ".join(str(d) for d in found))
    where = ", ".join(str(d) for d in dirs) or "(no symbol directories)"
    if settings.volatility_offline:
        target = dirs[0] if dirs else "the Volatility symbols directory"
        return ToolCheck("volatility_symbols", False,
                         f"no Windows symbol pack in {where}; offline mode cannot download kernel symbols: "
                         f"put a Volatility 3 Windows symbol pack (windows.zip) in {target}")
    return ToolCheck("volatility_symbols", True,
                     "no local Windows symbol pack: kernel symbols are downloaded from the Microsoft "
                     "symbol server on first use (needs internet)")


_OPTIONAL_TOOL_PURPOSE = {
    "tshark": "extra packet-capture protocol detail",
    "zeek": "extra packet-capture log analysis",
}


def _optional_tool_check(name: str) -> Callable[[Settings], ToolCheck]:
    def check(settings: Settings) -> ToolCheck:
        configured = settings.tools.get(name)
        if configured is not None and Path(configured).is_file():
            return ToolCheck(name, True, str(configured))
        found = shutil.which(name)
        if found:
            return ToolCheck(name, True, found)
        return ToolCheck(name, False, f"not found (optional: {_OPTIONAL_TOOL_PURPOSE.get(name, name)})")
    return check


def _register_builtins() -> None:
    register_dependency(Dependency("python", _python_check))
    for name, module in [("dissect", "dissect.target"), ("duckdb", "duckdb"), ("pyyaml", "yaml"),
                         ("typer", "typer"), ("anthropic", "anthropic"), ("openai", "openai"),
                         ("psutil", "psutil"), ("yara-python", "yara"), ("volatility3", "volatility3"),
                         ("dpkt", "dpkt"), ("keyring", "keyring")]:
        register_dependency(_package_dep(name, module))
    register_dependency(Dependency("volatility_symbols", _volatility_symbols_check, required=False))
    for tool in ("tshark", "zeek"):
        register_dependency(Dependency(tool, _optional_tool_check(tool), required=False))
    register_dependency(Dependency("hayabusa", _hayabusa_check, _hayabusa_install))
    register_dependency(Dependency("hayabusa_rules", _rules_check, _rules_install))
    register_registry_tools()


_register_builtins()
