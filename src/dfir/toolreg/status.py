"""Is a registry tool installed, verified and runnable? Reads the tools lockfile
(``<tools root>/tools-lock.json``, written by dfir.toolreg.install) and the files on disk.

Reasons: ok | missing (recorded but gone) | not_installed (no lock entry) | bad_signature |
hash_mismatch | changed (exe differs from the lock) | runtime_missing (.NET runtime absent or the
tool did not run at install) | not_windows | optional_absent.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dfir.toolreg.registry import ToolEntry, load_registry, tools_root

LOCK_NAME = "tools-lock.json"
LOCK_SCHEMA = 1

# framework name -> (words for the message, winget package prefix)
_FRAMEWORKS = {
    "Microsoft.NETCore.App": (".NET {major} runtime", "Microsoft.DotNet.Runtime.{major}"),
    "Microsoft.WindowsDesktop.App": (".NET {major} desktop runtime", "Microsoft.DotNet.DesktopRuntime.{major}"),
    "Microsoft.AspNetCore.App": ("ASP.NET Core {major} runtime", "Microsoft.DotNet.AspNetCore.{major}"),
}
# when a runtimeconfig lists several frameworks, the most specific one names the fix
_PREFERENCE = ("Microsoft.WindowsDesktop.App", "Microsoft.AspNetCore.App", "Microsoft.NETCore.App")
_RUNTIME_LINE = re.compile(r"^(\S+)\s+(\d+)\.(\S+)\s+\[")


@dataclass
class ToolStatus:
    name: str
    available: bool
    reason: str
    detail: str
    exe: Path | None
    version: str
    exe_sha256: str
    data_fingerprint: str   # sha256 over sorted (relpath, size, mtime_ns) of data_dirs / rules files
    path: Path | None       # install dir (rules entries: the rules folder)


# --- lockfile ---------------------------------------------------------------------------------

def load_lock(root: Path) -> dict:
    """The lockfile as {"schema": 1, "tools": {name: entry}}; {} when absent or unreadable."""
    try:
        data = json.loads((Path(root) / LOCK_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        return {}
    return data


def lock_entry(root: Path, name: str) -> dict | None:
    e = (load_lock(root).get("tools") or {}).get(name)
    return e if isinstance(e, dict) else None


# --- files ------------------------------------------------------------------------------------

def find_exe(tool_dir: Path, exe: str) -> Path | None:
    """`exe` anywhere under `tool_dir` (case-insensitive); the shortest path wins."""
    tool_dir = Path(tool_dir)
    if not exe or not tool_dir.is_dir():
        return None
    want = exe.lower()
    hits = [p for p in tool_dir.rglob("*") if p.name.lower() == want and p.is_file()]
    if not hits:
        return None
    return min(hits, key=lambda p: (len(p.relative_to(tool_dir).parts), str(p).lower()))


def _fingerprint(base: Path, files: list[Path]) -> str:
    h = hashlib.sha256()
    rows = []
    for f in files:
        try:
            st = f.stat()
        except OSError:
            continue
        rows.append((f.relative_to(base).as_posix(), st.st_size, st.st_mtime_ns))
    for rel, size, mtime in sorted(rows):
        h.update(f"{rel}\0{size}\0{mtime}\n".encode("utf-8"))
    return h.hexdigest() if rows else ""


def _data_files(exe_dir: Path, data_dirs: tuple[str, ...]) -> list[Path]:
    out = []
    for d in data_dirs:
        folder = exe_dir / d
        if folder.is_dir():
            out.extend(p for p in folder.rglob("*") if p.is_file())
    return out


_HASHES: dict[tuple, str] = {}


def file_sha256(path: Path) -> str:
    """sha256 of a file, cached per (path, mtime_ns, size)."""
    st = path.stat()
    key = (str(path), st.st_mtime_ns, st.st_size)
    if key not in _HASHES:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        if len(_HASHES) > 4096:
            _HASHES.clear()
        _HASHES[key] = h.hexdigest()
    return _HASHES[key]


# --- .NET runtime -----------------------------------------------------------------------------

def _runtimes_from_dirs() -> dict[str, list[str]]:
    roots = [os.environ.get("DOTNET_ROOT"), os.path.join(os.environ.get("ProgramFiles", ""), "dotnet")]
    out: dict[str, list[str]] = {}
    for r in roots:
        shared = Path(r) / "shared" if r else None
        if shared is None or not shared.is_dir():
            continue
        for fw in shared.iterdir():
            if fw.is_dir():
                out.setdefault(fw.name, []).extend(v.name for v in fw.iterdir() if v.is_dir())
    return out


@lru_cache(maxsize=1)
def _dotnet_runtimes_cached() -> tuple:
    out: dict[str, list[str]] = {}
    dotnet = shutil.which("dotnet")
    if dotnet:
        try:
            r = subprocess.run([dotnet, "--list-runtimes"], capture_output=True, text=True, timeout=30,
                               stdin=subprocess.DEVNULL,
                               creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            for line in r.stdout.splitlines():
                m = _RUNTIME_LINE.match(line.strip())
                if m:
                    out.setdefault(m.group(1), []).append(f"{m.group(2)}.{m.group(3)}")
        except (OSError, subprocess.SubprocessError):
            out = {}
    if not out:
        try:
            out = _runtimes_from_dirs()
        except OSError:
            out = {}
    return tuple((k, tuple(v)) for k, v in out.items())


def dotnet_runtimes() -> dict[str, list[str]]:
    """Installed shared .NET runtimes, {framework name: [versions]} (cached); {} if dotnet is absent."""
    return {k: list(v) for k, v in _dotnet_runtimes_cached()}


def runtime_need(exe: Path) -> tuple[str, int] | None:
    """(framework name, major version) from `<stem>.runtimeconfig.json` next to the exe; None for a
    self-contained tool or one without a runtimeconfig."""
    cfg = Path(exe).with_suffix(".runtimeconfig.json")
    try:
        data = json.loads(cfg.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    opts = data.get("runtimeOptions") if isinstance(data, dict) else None
    if not isinstance(opts, dict):
        return None
    fws = opts.get("frameworks")
    fws = list(fws) if isinstance(fws, list) else []
    if isinstance(opts.get("framework"), dict):
        fws.insert(0, opts["framework"])
    needs = []
    for fw in fws:
        if not isinstance(fw, dict) or not isinstance(fw.get("name"), str):
            continue
        m = re.match(r"(\d+)\.", str(fw.get("version") or ""))
        if m is None:
            m = re.match(r"net(\d+)\.", str(opts.get("tfm") or ""))
        if m:
            needs.append((fw["name"], int(m.group(1))))
    if not needs:
        return None
    return min(needs, key=lambda n: _PREFERENCE.index(n[0]) if n[0] in _PREFERENCE else len(_PREFERENCE))


def runtime_ok(exe: Path, runtimes: dict | None = None) -> tuple[bool, str]:
    """Is the shared runtime the exe needs installed? (ok, detail); the detail names the exact
    winget command when it is not."""
    need = runtime_need(exe)
    if need is None:
        return True, "no shared .NET runtime needed"
    name, major = need
    if runtimes is None:
        runtimes = dotnet_runtimes()
    if any(str(v).split(".")[0] == str(major) for v in runtimes.get(name, [])):
        return True, f"{name} {major}.x present"
    words, winget = _FRAMEWORKS.get(name, (f"{name} {{major}}", ""))
    msg = f"needs {words.format(major=major)} ({name} {major}.x)"
    return False, f"{msg}: winget install {winget.format(major=major)}" if winget else msg


# --- status -----------------------------------------------------------------------------------

_STATUS: dict[tuple, ToolStatus] = {}


def clear_caches() -> None:
    _STATUS.clear()
    _HASHES.clear()
    _dotnet_runtimes_cached.cache_clear()


def _st(name, available, reason, detail, *, exe=None, version="", sha="", fp="", path=None) -> ToolStatus:
    return ToolStatus(name=name, available=available, reason=reason, detail=detail, exe=exe,
                      version=version or "", exe_sha256=sha, data_fingerprint=fp, path=path)


def rule_files(name: str, settings) -> list[Path]:
    """Installed rule files of a `rules` entry (its rules_glob under its install folder), sorted."""
    entry = load_registry(settings).get(name)
    if entry is None or entry.kind != "rules" or not entry.install.rules_glob:
        return []
    folder = tools_root(settings) / entry.install.dir
    if not folder.is_dir():
        return []
    return sorted((p for p in folder.glob(entry.install.rules_glob) if p.is_file()),
                  key=lambda p: p.relative_to(folder).as_posix())


def _stat_key(p: Path) -> tuple:
    try:
        st = p.stat()
        return (str(p), st.st_mtime_ns, st.st_size)
    except OSError:
        return (str(p), None, None)


def _pip_status(entry: ToolEntry) -> ToolStatus:
    try:
        found = importlib.util.find_spec(entry.module) is not None
    except (ImportError, ValueError):
        found = False
    if found:
        return _st(entry.name, True, "ok", f"module {entry.module} importable", version=entry.version or "")
    return _st(entry.name, False, "optional_absent" if entry.optional else "not_installed",
               f'module {entry.module} not importable: pip install "{entry.package}"')


def _rules_status(entry: ToolEntry, settings, root: Path, le: dict | None) -> ToolStatus:
    folder = root / entry.install.dir
    files = rule_files(entry.name, settings)
    if le is None:
        if entry.optional and not files:
            return _st(entry.name, False, "optional_absent", "optional rule set, not installed", path=folder)
        return _st(entry.name, False, "not_installed",
                   f"no {LOCK_NAME} entry: python -m dfir.toolreg.install --tools {entry.name}", path=folder)
    if not files:
        return _st(entry.name, False, "missing",
                   f"no rule files match {entry.install.rules_glob} under {folder}", path=folder)
    return _st(entry.name, True, "ok", f"{len(files)} rule file(s)",
               version=str(le.get("version") or entry.version or ""), fp=_fingerprint(folder, files),
               path=folder)


def _exe_status(entry: ToolEntry, root: Path, le: dict | None) -> ToolStatus:
    name, folder = entry.name, root / entry.install.dir
    exe = None
    if le is not None and isinstance(le.get("exe"), str):
        cand = folder / le["exe"]
        exe = cand if cand.is_file() else None
    if exe is None:
        exe = find_exe(folder, entry.install.exe)
    if le is None:
        if exe is not None:
            return _st(name, False, "not_installed",
                       f"{exe} is present but not recorded in {LOCK_NAME}: "
                       f"python -m dfir.toolreg.install --adopt --tools {name}", exe=exe, path=folder)
        if entry.optional:
            return _st(name, False, "optional_absent", "optional tool, not installed", path=folder)
        return _st(name, False, "not_installed",
                   f"not installed: python -m dfir.toolreg.install --tools {name}", path=folder)
    if exe is None:
        return _st(name, False, "missing", f"{entry.install.exe} not found under {folder}", path=folder)
    version = str(le.get("version") or entry.version or "")
    if entry.authenticode and le.get("signature") != "Valid":
        return _st(name, False, "bad_signature",
                   f"recorded Authenticode status {le.get('signature')!r}, not Valid", exe=exe,
                   version=version, path=folder)
    try:
        sha = file_sha256(exe)
    except OSError as e:
        return _st(name, False, "missing", f"cannot read {exe}: {e}", exe=exe, path=folder)
    if le.get("exe_sha256") and sha != le["exe_sha256"]:
        return _st(name, False, "changed",
                   f"{exe.name} sha256 {sha} differs from the installed {le['exe_sha256']}: reinstall "
                   f"(python -m dfir.toolreg.install --tools {name})", exe=exe, version=version, sha=sha,
                   path=folder)
    absent = [d for d in entry.install.data_dirs if not (exe.parent / d).is_dir()]
    if absent:
        return _st(name, False, "missing", f"data folder(s) {', '.join(absent)} missing next to {exe}",
                   exe=exe, version=version, sha=sha, path=folder)
    fp = _fingerprint(exe.parent, _data_files(exe.parent, entry.install.data_dirs))
    ok, detail = runtime_ok(exe)
    if not ok:
        return _st(name, False, "runtime_missing", detail, exe=exe, version=version, sha=sha, fp=fp,
                   path=folder)
    if runtime_need(exe) is None and le.get("runs") is False:
        return _st(name, False, "runtime_missing",
                   str(le.get("runs_detail") or "the tool did not run when it was installed"), exe=exe,
                   version=version, sha=sha, fp=fp, path=folder)
    return _st(name, True, "ok", detail, exe=exe, version=version, sha=sha, fp=fp, path=folder)


def tool_status(name: str, settings) -> ToolStatus:
    """Status of one registry tool. Cached per (entry, lock file, exe path, mtime_ns, size), so an
    exe is only hashed again when it changed."""
    entry = load_registry(settings).get(name)
    if entry is None:
        return _st(name, False, "missing", "not in the tool registry")
    if entry.kind == "pip":
        return _pip_status(entry)
    if entry.kind in ("cli", "gui") and os.name != "nt":
        return _st(name, False, "not_windows", f"{name} is a Windows tool")
    root = tools_root(settings)
    folder = root / entry.install.dir
    key = None
    if entry.kind in ("cli", "gui"):
        le = lock_entry(root, name)
        exe_rel = le.get("exe") if le and isinstance(le.get("exe"), str) else None
        exe_probe = folder / exe_rel if exe_rel else None
        if exe_probe is not None and exe_probe.is_file():
            data = [_stat_key(exe_probe.parent / d) for d in entry.install.data_dirs]
            key = (entry, str(root), _stat_key(root / LOCK_NAME), _stat_key(exe_probe),
                   _stat_key(exe_probe.with_suffix(".runtimeconfig.json")), tuple(data))
            if key in _STATUS:
                return _STATUS[key]
        result = _exe_status(entry, root, le)
    else:
        result = _rules_status(entry, settings, root, lock_entry(root, name))
    if key is not None:
        if len(_STATUS) > 512:
            _STATUS.clear()
        _STATUS[key] = result
    return result
