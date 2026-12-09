"""Registry-driven tool installer: download (or take from an offline folder) each tool's archive,
verify it (Authenticode signer for every .exe, or the pinned archive sha256), extract it safely,
probe that it runs, swap it into place atomically and record it in the tools lockfile
(``<tools root>/tools-lock.json``, with sha256 and md5 of every archive and exe).

    python -m dfir.toolreg.install [--offline DIR] [--tools a,b] [--with-optional] [--no-gui]
                                   [--adopt] [--sync-maps] [--config DIR]
    python -m dfir.toolreg.install --record-pip DIR [--requirements FILE] [--config DIR]

Nothing here raises to the caller: every tool ends as one InstallResult
(installed | updated | unchanged | rejected | failed | adopted | skipped). A rejected or failed
tool keeps its previous install. .NET runtimes are never installed: the exact winget command is
reported instead.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.metadata
import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from dfir.activity import describe_file
from dfir.toolreg import status as _status
from dfir.toolreg.fetch import FetchError, fetch
from dfir.toolreg.proc import ToolRun, run_tool
from dfir.toolreg.registry import ToolEntry, _plain, load_registry, tools_root
from dfir.toolreg.status import (LOCK_NAME, LOCK_SCHEMA, file_sha256, find_exe, load_lock, lock_entry,
                                 runtime_need, runtime_ok, tool_status)

__all__ = ["Signature", "InstallResult", "ToolRun", "authenticode", "install_tool", "install_all",
           "adopt_existing", "record_hayabusa", "record_pip", "sync_maps", "write_lock_section", "main"]

HTTP_TIMEOUT_S = 60          # per request (connect / read)
MAX_DOWNLOAD_BYTES = 2 << 30
MAX_TOTAL_BYTES = 2 << 30    # uncompressed archive content
MAX_MEMBERS = 20000
PROBE_TIMEOUT_S = 60
SIGN_TIMEOUT_S = 120
SYNC_TIMEOUT_S = 600
NOT_DOTNET = "You must install or update .NET"
SYNC_TOOLS = ("EvtxECmd", "SQLECmd", "RECmd")   # EZ tools whose maps/batch files `--sync` refreshes
RULES_LICENCE_NOTE = "rule licences are listed per source repository inside the rule file comments"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
GUARD_NAME = ".install.lock"   # per-root guard file; the OS lock on it serialises installers
LOCK_WAIT_S = 60               # how long to wait for another installer before giving up
_LOCK_OFFSET = 1 << 30         # the locked byte (past the pid text, so waiters can still read it)
REPLACE_TRIES = 8              # os.replace retries on PermissionError (AV scanners, open handles)
# first install.dir components the installer itself uses under the tools root
RESERVED_DIRS = (".cache", ".staging", ".logs", LOCK_NAME, GUARD_NAME, "hayabusa")
_os_replace = os.replace


@dataclass
class Signature:
    status: str      # Get-AuthenticodeSignature Status: Valid | NotSigned | HashMismatch | ... | Error
    signer_cn: str   # simple name (CN) of the signer certificate, "" if none
    version: str     # the file's FileVersion


@dataclass
class InstallResult:
    name: str
    ok: bool
    action: str      # installed|updated|unchanged|rejected|failed|adopted|skipped
    detail: str


class _Rejected(Exception):
    """The archive or the files failed verification: keep the old install."""


class _Failed(Exception):
    """Could not complete (archive absent, network, disk): keep the old install."""


class _Busy(Exception):
    """Another installer holds the tools root lock."""


# --- tools-root lock, atomic replace ------------------------------------------------------------

_HELD = threading.local()


def _try_lock(fd: int) -> bool:
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock(fd: int) -> None:
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


def _holder(guard: Path) -> str:
    try:
        info = json.loads(guard.read_text(encoding="utf-8"))
        return f" by pid {int(info['pid'])}"
    except (OSError, ValueError, KeyError, TypeError):
        return ""


@contextlib.contextmanager
def _root_lock(root: Path):
    """Exclusive lock on one tools root (install, adopt, sync, hayabusa record), re-entrant per
    thread. An OS byte-range lock (msvcrt / flock) on `<root>/.install.lock`: a crashed holder's
    lock dies with its process, so a stale guard file never blocks. Waits up to LOCK_WAIT_S, then
    raises _Busy. The guard file is never deleted (deleting would race other waiters)."""
    root = Path(root)
    key = os.path.normcase(os.path.abspath(root))
    depth = getattr(_HELD, "depth", None)
    if depth is None:
        depth = _HELD.depth = {}
    if depth.get(key):
        depth[key] += 1
        try:
            yield
        finally:
            depth[key] -= 1
        return
    root.mkdir(parents=True, exist_ok=True)
    guard = root / GUARD_NAME
    fd = os.open(guard, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o644)
    try:
        deadline = time.monotonic() + LOCK_WAIT_S
        while not _try_lock(fd):
            if time.monotonic() >= deadline:
                raise _Busy(f"another install is running (lock {guard} held{_holder(guard)}); "
                            f"try again when it finishes")
            time.sleep(0.1)
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.write(fd, json.dumps({"pid": os.getpid(), "created": time.time()}).encode("utf-8"))
        except OSError:
            pass
        depth[key] = 1
        try:
            yield
        finally:
            depth.pop(key, None)
            _unlock(fd)
    finally:
        os.close(fd)


def _token() -> str:
    return f"{os.getpid()}.{secrets.token_hex(4)}"


def _replace(src: Path, dst: Path) -> None:
    """os.replace, retried briefly on PermissionError (a scanner or reader holding the target)."""
    for i in range(REPLACE_TRIES):
        try:
            _os_replace(src, dst)
            return
        except PermissionError:
            if i == REPLACE_TRIES - 1:
                raise
            time.sleep(0.05 * (i + 1))


def _reserved(entry: ToolEntry) -> str | None:
    first = entry.install.dir.split("/")[0].lower()
    if first.startswith(".old-") or first in {r.lower() for r in RESERVED_DIRS}:
        return (f"install.dir {entry.install.dir!r} is reserved: the installer uses {first!r} under the "
                f"tools root")
    return None


# --- Authenticode -----------------------------------------------------------------------------

# The path reaches PowerShell in an environment variable, never inside the script text:
# `powershell -Command` joins any further arguments into the command string, so a real argument
# would be parsed as code.
_SIG_SCRIPT = (
    "$ErrorActionPreference='Stop';"
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "$p=$env:DFIR_AUTHENTICODE_PATH;"
    "$s=Get-AuthenticodeSignature -LiteralPath $p;"
    "$cn='';"
    "if($s.SignerCertificate){$cn=$s.SignerCertificate.GetNameInfo("
    "[System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)};"
    "$v=[string](Get-Item -LiteralPath $p).VersionInfo.FileVersion;"
    "[pscustomobject]@{status=[string]$s.Status;signer_cn=[string]$cn;version=$v}|ConvertTo-Json -Compress")


def _powershell_exe() -> str:
    """Windows PowerShell by absolute path: a PATH search could pick a planted powershell.exe
    (venv Scripts, current folder) that would then decide every signature check."""
    system_root = os.environ.get("SystemRoot")
    if not system_root:
        return "powershell"
    return str(Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def authenticode(path: Path) -> Signature:
    """Authenticode status, signer CN and FileVersion of one file (one PowerShell call)."""
    if os.name != "nt":
        return Signature("NotSupported", "", "")
    # PSModulePath inherited from PowerShell 7 makes Windows PowerShell load the wrong
    # Microsoft.PowerShell.Security module ("could not be loaded"); let it use its own default
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    env["DFIR_AUTHENTICODE_PATH"] = str(path)
    try:
        r = subprocess.run([_powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", _SIG_SCRIPT],
                           env=env,
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=SIGN_TIMEOUT_S, stdin=subprocess.DEVNULL, creationflags=_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return Signature("Error", "", "")
    for line in reversed((r.stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                d = json.loads(line)
            except ValueError:
                break
            return Signature(str(d.get("status") or "Unknown"), str(d.get("signer_cn") or ""),
                             str(d.get("version") or ""))
    return Signature("Error", "", "")


def _as_sig(value) -> Signature:
    if isinstance(value, Signature):
        return value
    status, cn, version = value
    return Signature(str(status), str(cn or ""), str(version or ""))


def _verify_tree(folder: Path, entry: ToolEntry, verifier, exe: Path | None) -> Signature | None:
    """Every .exe under `folder` must be Valid with a signer in entry.authenticode; returns the
    signature of `exe`. Raises _Rejected naming the first bad file."""
    exe_sig = None
    exes = sorted((p for p in folder.rglob("*") if p.suffix.lower() == ".exe" and p.is_file()),
                  key=lambda p: p.relative_to(folder).as_posix().lower())
    for p in exes:
        sig = _as_sig(verifier(p))
        rel = p.relative_to(folder).as_posix()
        if sig.status != "Valid":
            raise _Rejected(f"{rel}: Authenticode status {sig.status} (must be Valid)")
        if sig.signer_cn not in entry.authenticode:
            raise _Rejected(f"{rel}: signer {sig.signer_cn!r} is not one of {', '.join(entry.authenticode)}")
        if exe is not None and p == exe:
            exe_sig = sig
    return exe_sig


# --- helpers ----------------------------------------------------------------------------------

def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _hashes(path: Path) -> tuple[str, str]:
    """(sha256, md5) of a file, through dfir.activity.describe_file."""
    d = describe_file(path, path.suffix.lstrip(".").lower() or "bin")
    if not d.sha256 or not d.md5:
        raise _Failed(f"cannot read {path}")
    return d.sha256, d.md5


def write_lock_entry(root: Path, name: str, record: dict) -> None:
    """Set one tool's lock entry under the root lock (re-entrant): read, modify, write a unique
    .tmp, then os.replace (retried on PermissionError)."""
    root = Path(root)
    with _root_lock(root):
        tools = dict(load_lock(root).get("tools") or {})
        tools[name] = record
        _write_lock(root, {"tools": dict(sorted(tools.items(), key=lambda kv: kv[0].lower()))})


def write_lock_section(root: Path, key: str, value) -> None:
    """Set one top-level section of the lockfile (e.g. "pip") under the root lock."""
    if key in ("schema", "tools"):
        raise ValueError(f"{key} is not a free lockfile section")
    with _root_lock(Path(root)):
        _write_lock(Path(root), {key: value})


def _write_lock(root: Path, changes: dict) -> None:
    """Read, update the given top-level keys (other sections are kept), write a unique .tmp, then
    os.replace (retried on PermissionError). Caller holds the root lock."""
    with _root_lock(root):
        data = dict(load_lock(root))
        data.setdefault("tools", {})
        data.update(changes)
        data["schema"] = LOCK_SCHEMA
        data = {"schema": data.pop("schema"), "tools": data.pop("tools"), **data}
        tmp = root / f"{LOCK_NAME}.{_token()}.tmp"
        try:
            tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            _replace(tmp, root / LOCK_NAME)
        finally:
            tmp.unlink(missing_ok=True)


def _rel(path: Path, base: Path) -> str:
    try:
        return Path(path).resolve().relative_to(Path(base).resolve()).as_posix()
    except ValueError:
        return Path(path).resolve().as_posix()


def _present(entry: ToolEntry, dest: Path, prev: dict | None) -> bool:
    """The recorded install is still on disk, unmodified."""
    if not prev or not dest.is_dir():
        return False
    if entry.kind == "rules":
        return any(p.is_file() for p in dest.glob(entry.install.rules_glob or "**/*"))
    rel = prev.get("exe")
    exe = dest / rel if isinstance(rel, str) else None
    if exe is None or not exe.is_file():
        return False
    try:
        return file_sha256(exe) == prev.get("exe_sha256")
    except OSError:
        return False


# --- fetch, extract, swap ---------------------------------------------------------------------

@dataclass
class _Fetched:
    archive: Path | None     # None: HTTP 304, not modified
    source: str              # url | local
    etag: str | None
    downloaded: bool         # True when the archive is our own cached download (deleted on reject)
    transport: str | None    # urllib | curl (None for an offline archive)
    note: str = ""


def _fetch(entry: ToolEntry, root: Path, offline_dir: Path | None, opener, etag: str | None) -> _Fetched:
    want = entry.source.offline_name or ""
    if offline_dir is not None:
        offline_dir = Path(offline_dir)
        hit = None
        if offline_dir.is_dir():
            hit = next((p for p in sorted(offline_dir.iterdir())
                        if p.name.lower() == want.lower() and p.is_file()), None)
        if hit is None:
            raise _Failed(f"archive {want} not in {offline_dir}")
        return _Fetched(hit, "local", None, False, None)
    url = entry.archive_url()
    if not url:
        raise _Failed("no download URL in the registry entry")
    try:
        got = fetch(url, root / ".cache" / entry.name / want, opener=opener, etag=etag,
                    timeout=HTTP_TIMEOUT_S, max_bytes=MAX_DOWNLOAD_BYTES)
    except FetchError as e:
        raise (_Rejected(str(e)) if e.too_large else _Failed(str(e))) from None
    if got.status == 304:
        return _Fetched(None, "url", got.etag or etag, False, got.transport, got.note)
    return _Fetched(got.path, "url", got.etag, True, got.transport, got.note)


def _member_parts(name: str) -> list[str] | None:
    """The path parts of a zip member, or None when it could land outside the staging folder:
    absolute, `..`, a drive letter or any `:` (ADS), NUL, Windows device names, names Windows would
    trim (trailing dot or space)."""
    n = name.replace("\\", "/")
    if not n or n.startswith("/") or ":" in n or "\0" in n:
        return None
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if any(not _plain(p) for p in parts):
        return None
    return parts


def _extract(archive: Path, staging: Path) -> None:
    try:
        zf = zipfile.ZipFile(archive)
    except (zipfile.BadZipFile, OSError) as e:
        raise _Rejected(f"{archive.name} is not a readable zip: {e}") from None
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            raise _Rejected(f"archive has {len(infos)} members (cap {MAX_MEMBERS})")
        if sum(i.file_size for i in infos) > MAX_TOTAL_BYTES:
            raise _Rejected(f"archive expands past {MAX_TOTAL_BYTES} bytes")
        base = os.path.abspath(staging)
        planned = []
        for info in infos:
            parts = _member_parts(info.filename)
            if parts is None:
                raise _Rejected(f"unsafe archive member {info.filename!r}")
            if not parts:
                continue
            target = staging.joinpath(*parts)
            if not os.path.abspath(target).startswith(base + os.sep):
                raise _Rejected(f"unsafe archive member {info.filename!r}")
            planned.append((info, target))
        written = 0
        for info, target in planned:
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, target.open("wb") as dst:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > MAX_TOTAL_BYTES:
                        raise _Rejected(f"archive expands past {MAX_TOTAL_BYTES} bytes")
                    dst.write(chunk)


def _swap(staging: Path, dest: Path, name: str) -> Path | None:
    """Move staging into dest. The old folder is renamed aside (and put back if the move fails);
    its path is returned so the caller deletes it only once the lock entry is written."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    old = None
    if dest.exists():
        old = dest.parent / f".old-{name}-{time.strftime('%Y%m%dT%H%M%S')}-{_token()}"
        _replace(dest, old)
    try:
        _replace(staging, dest)
    except OSError:
        if old is not None:
            _replace(old, dest)
        raise
    return old


def _unswap(dest: Path, old: Path | None, name: str) -> str:
    """Undo _swap: the new folder is removed and the old one put back. Returns a problem, or ""."""
    try:
        if dest.exists():
            trash = dest.parent / f".old-{name}-failed-{_token()}"
            _replace(dest, trash)
            shutil.rmtree(trash, ignore_errors=True)
        if old is not None:
            _replace(old, dest)
        return ""
    except OSError as e:
        return f"; could not restore the previous install ({e}): it is kept at {old}"


def _write_notice(entry: ToolEntry, staging: Path, url: str | None, sha: str) -> None:
    licences = sorted((p for p in staging.rglob("LICENSE*") if p.is_file()),
                      key=lambda p: p.relative_to(staging).as_posix().lower())
    copied = []
    for p in licences:
        rel = p.relative_to(staging).as_posix()
        if p.parent == staging:
            copied.append(rel)
            continue
        target = staging / p.name
        if target.exists():
            target = staging / f"{p.parent.name}-{p.name}"
        shutil.copyfile(p, target)
        copied.append(f"{target.name} (copied from {rel})")
    lines = [f"{entry.name} - {entry.description}".rstrip(" -"),
             f"Source: {url or 'unknown'}",
             f"Release: {entry.version or 'unversioned'}",
             f"Archive sha256: {sha}",
             "",
             f"Licences: {RULES_LICENCE_NOTE}."]
    if copied:
        lines += ["Licence files from the archive:"] + [f"  {c}" for c in copied]
    (staging / "NOTICE.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


# --- runtime probe ----------------------------------------------------------------------------

def default_prober(exe: Path) -> tuple[bool, str]:
    """Run `<exe> --help` (60 s). It runs unless .NET says it is missing or the exit code is not 0/1."""
    with tempfile.TemporaryDirectory(prefix="dfir-probe-") as tmp:
        log = Path(tmp) / "probe.log"
        run = run_tool([str(exe), "--help"], cwd=Path(exe).parent, log_path=log, timeout_s=PROBE_TIMEOUT_S)
        try:
            text = log.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
    if NOT_DOTNET in text:
        line = next((ln.strip() for ln in text.splitlines() if NOT_DOTNET in ln), NOT_DOTNET)
        return False, line[:300]
    if run.error:
        return False, run.error
    if run.returncode not in (0, 1):
        tail = " ".join(text.split())[-200:]
        return False, f"--help exit {run.returncode}" + (f": {tail}" if tail else "")
    return True, f"--help exit {run.returncode}"


def _probe(entry: ToolEntry, exe: Path, prober) -> tuple[bool, str]:
    if prober is not None:
        runs, detail = prober(exe)
        return bool(runs), str(detail or "")
    if entry.kind == "gui":  # never open a window: check the runtime it declares instead
        return runtime_ok(exe)
    return default_prober(exe)


# --- install ----------------------------------------------------------------------------------

def _pip_run(argv: list[str]) -> tuple[int, str]:
    r = subprocess.run(argv, capture_output=True, text=True, timeout=1800, stdin=subprocess.DEVNULL)
    return r.returncode, (r.stderr or r.stdout or "").strip()[-300:]


def _install_pip(entry: ToolEntry, root: Path, offline_dir: Path | None) -> InstallResult:
    prev = lock_entry(root, entry.name)
    dist = re.match(r"[A-Za-z0-9._-]+", entry.package).group(0)
    action = "unchanged"
    if importlib.util.find_spec(entry.module) is None:
        argv = [sys.executable, "-m", "pip", "install", entry.package]
        if offline_dir is not None:
            argv += ["--no-index", "--find-links", str(offline_dir)]
        rc, tail = _pip_run(argv)
        importlib.invalidate_caches()
        if rc != 0:
            return InstallResult(entry.name, False, "failed", f"pip install exit {rc}: {tail}")
        action = "updated" if prev else "installed"
    try:
        version = importlib.metadata.version(dist)
    except importlib.metadata.PackageNotFoundError:
        version = ""
    if action == "unchanged" and (not prev or prev.get("version") != version):
        action = "updated" if prev else "installed"
    if action != "unchanged":
        write_lock_entry(root, entry.name, {
            "name": entry.name, "kind": "pip", "version": version, "source": "pip",
            "package": entry.package, "module": entry.module, "installed_utc": _now()})
    return InstallResult(entry.name, True, action, f"{dist} {version}".strip())


def _install_archive(entry: ToolEntry, root: Path, staging: Path, offline_dir, opener, verifier,
                     prober) -> InstallResult:
    name = entry.name
    prev = lock_entry(root, name)
    dest = root / entry.install.dir
    present = _present(entry, dest, prev)
    if present and entry.source.sha256 and prev.get("archive_sha256") == entry.source.sha256:
        return InstallResult(name, True, "unchanged",
                             f"{prev.get('version') or entry.version or ''} already installed (pinned sha256)")
    etag = prev.get("etag") if (present and entry.authenticode and prev) else None
    got = _fetch(entry, root, offline_dir, opener, etag)
    archive, source, new_etag, downloaded = got.archive, got.source, got.etag, got.downloaded
    via = "; via Windows curl (Python TLS verification failed)" if got.transport == "curl" else ""
    if archive is None:
        return InstallResult(name, True, "unchanged",
                             f"{prev.get('version') or ''} not modified (ETag){via}".strip())
    try:
        sha, md5 = _hashes(archive)
        if entry.source.sha256 and sha != entry.source.sha256:
            raise _Rejected(f"sha256 mismatch: {archive.name} is {sha}, pinned {entry.source.sha256}")
        if present and prev.get("archive_sha256") == sha:
            return InstallResult(name, True, "unchanged",
                                 f"{prev.get('version') or ''} same archive already installed".strip())
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True)
        _extract(archive, staging)
        exe = sig = None
        if entry.kind in ("cli", "gui"):
            exe = find_exe(staging, entry.install.exe)
            if exe is None:
                raise _Rejected(f"{entry.install.exe} is not in {archive.name}")
        if entry.authenticode:
            sig = _verify_tree(staging, entry, verifier, exe)
        if exe is not None:
            absent = [d for d in entry.install.data_dirs if not (exe.parent / d).is_dir()]
            if absent:
                raise _Rejected(f"data folder(s) {', '.join(absent)} missing next to "
                                f"{exe.relative_to(staging).as_posix()}")
        rules_count = None
        if entry.kind == "rules":
            rules_count = sum(1 for p in staging.glob(entry.install.rules_glob) if p.is_file())
            if not rules_count:
                raise _Rejected(f"no rule files match {entry.install.rules_glob} in {archive.name}")
            _write_notice(entry, staging, entry.archive_url(), sha)
        runtime, runs, runs_detail = None, None, ""
        if exe is not None:
            need = runtime_need(exe)
            runtime = f"{need[0]} {need[1]}" if need else "none"
            runs, runs_detail = _probe(entry, exe, prober)
        exe_rel = exe.relative_to(staging).as_posix() if exe is not None else None
        # hash in staging (the same bytes the swap moves): nothing that can fail runs between
        # the swap and the lock write except the write itself
        exe_sha, exe_md5 = _hashes(exe) if exe is not None else (None, None)
    except _Rejected:
        if downloaded:
            archive.unlink(missing_ok=True)
        raise
    version = (sig.version if sig is not None and sig.version else "") or entry.version or ""
    verified_by = f"authenticode:{sig.signer_cn}" if sig is not None else "sha256"
    record = {
        "name": name, "kind": entry.kind, "version": version,
        "source": source, "url": entry.archive_url(), "etag": new_etag if source == "url" else None,
        "transport": got.transport, "archive": archive.name, "archive_sha256": sha, "archive_md5": md5,
        "path": entry.install.dir, "exe": exe_rel, "exe_sha256": exe_sha, "exe_md5": exe_md5,
        "verified_by": verified_by, "signature": sig.status if sig is not None else None,
        "runtime": runtime, "runs": runs, "runs_detail": runs_detail,
        "rules_files": rules_count, "installed_utc": _now()}
    old = _swap(staging, dest, name)
    try:
        write_lock_entry(root, name, record)
    except Exception as e:  # noqa: BLE001 - put the old install back so the lock still describes it
        problem = _unswap(dest, old, name)
        _status.clear_caches()
        restored = "the previous install is kept" if old is not None else "nothing was installed"
        return InstallResult(name, False, "failed", f"could not write the {LOCK_NAME} entry "
                                                    f"({type(e).__name__}: {e}); {restored}{problem}")
    if old is not None:
        shutil.rmtree(old, ignore_errors=True)
    _status.clear_caches()
    detail = f"{version or 'unversioned'}; verified by {verified_by}"
    if rules_count is not None:
        detail += f"; {rules_count} rule file(s)"
    if runs is False:
        detail += f"; does not run: {runs_detail}"
    return InstallResult(name, True, "updated" if prev else "installed", detail + via)


def install_tool(entry: ToolEntry, root: Path, *, offline_dir: Path | None = None,
                 opener=urllib.request.urlopen, verifier=authenticode, prober=None) -> InstallResult:
    """Install or update one registry tool under `root`, holding the tools-root lock. Never raises."""
    root = Path(root)
    staging = root / ".staging" / f"{entry.name}-{_token().replace('.', '-')}"
    try:
        if entry.kind != "pip":
            reserved = _reserved(entry)
            if reserved:
                return InstallResult(entry.name, False, "failed", reserved)
        with _root_lock(root):
            if entry.kind == "pip":
                return _install_pip(entry, root, offline_dir)
            return _install_archive(entry, root, staging, offline_dir, opener, verifier, prober)
    except _Busy as e:
        return InstallResult(entry.name, False, "failed", str(e))
    except _Rejected as e:
        return InstallResult(entry.name, False, "rejected", str(e))
    except _Failed as e:
        return InstallResult(entry.name, False, "failed", str(e))
    except Exception as e:  # noqa: BLE001 - one tool's failure is a result, never an abort
        return InstallResult(entry.name, False, "failed", f"{type(e).__name__}: {e}")
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def _select(reg, names: list[str] | None):
    """[(entry or None, name, explicitly named)] in registry order, or in `names` order."""
    if not names:
        return [(e, e.name, False) for e in reg.entries.values()]
    by_lower = {n.lower(): e for n, e in reg.entries.items()}
    return [(by_lower.get(n.lower()), n, True) for n in names]


def install_all(settings, *, offline_dir: Path | None = None, names: list[str] | None = None,
                with_optional: bool = False, include_gui: bool = True, opener=urllib.request.urlopen,
                verifier=authenticode, prober=None) -> list[InstallResult]:
    """Install every registry tool (or just `names`). Optional tools need `with_optional` unless
    named; GUIs are skipped with include_gui=False. The tools-root lock is held for the whole run."""
    reg, root = load_registry(settings), tools_root(settings)
    selected = _select(reg, names)
    try:
        with _root_lock(root):
            return _install_selected(selected, root, offline_dir, with_optional, include_gui, opener,
                                     verifier, prober)
    except _Busy as e:
        return [InstallResult(entry.name if entry else name, False, "failed", str(e))
                for entry, name, _named in selected]
    except Exception as e:  # noqa: BLE001 - the root itself is unusable (permissions, disk)
        return [InstallResult(entry.name if entry else name, False, "failed", f"{type(e).__name__}: {e}")
                for entry, name, _named in selected]


def _install_selected(selected, root, offline_dir, with_optional, include_gui, opener, verifier,
                      prober) -> list[InstallResult]:
    results = []
    for entry, name, named in selected:
        if entry is None:
            results.append(InstallResult(name, False, "failed", f"unknown tool {name!r}: not in the tool registry"))
        elif entry.optional and not (with_optional or named):
            results.append(InstallResult(entry.name, True, "skipped", "optional (add --with-optional)"))
        elif entry.kind == "gui" and not include_gui and not named:
            results.append(InstallResult(entry.name, True, "skipped", "GUI tool (--no-gui)"))
        elif entry.kind in ("cli", "gui") and os.name != "nt":
            results.append(InstallResult(entry.name, True, "skipped", "Windows-only tool"))
        else:
            results.append(install_tool(entry, root, offline_dir=offline_dir, opener=opener,
                                        verifier=verifier, prober=prober))
    return results


# --- adopt ------------------------------------------------------------------------------------

def _adopt_one(entry: ToolEntry, root: Path, verifier) -> InstallResult:
    name = entry.name
    if entry.kind not in ("cli", "gui"):
        return InstallResult(name, True, "skipped",
                             f"kind {entry.kind}: install it from its pinned archive (--tools {name})")
    if not entry.authenticode:
        return InstallResult(name, True, "skipped", "sha256-pinned: an extracted copy cannot be checked "
                                                    f"against the archive hash; install it with --tools {name}")
    dest = root / entry.install.dir
    exe = find_exe(dest, entry.install.exe)
    if exe is None:
        return InstallResult(name, True, "skipped", f"not present under {dest}")
    prev = lock_entry(root, name)
    sha, md5 = _hashes(exe)
    if prev and prev.get("exe_sha256") == sha and prev.get("signature") == "Valid":
        return InstallResult(name, True, "unchanged", f"{prev.get('version') or ''} already recorded".strip())
    sig = _verify_tree(dest, entry, verifier, exe)
    absent = [d for d in entry.install.data_dirs if not (exe.parent / d).is_dir()]
    if absent:
        raise _Rejected(f"data folder(s) {', '.join(absent)} missing next to {_rel(exe, dest)}")
    need = runtime_need(exe)
    ok, rdetail = runtime_ok(exe)
    version = (sig.version if sig else "") or entry.version or ""
    write_lock_entry(root, name, {
        "name": name, "kind": entry.kind, "version": version,
        "source": "adopted", "url": entry.archive_url(), "etag": None,
        "archive": None, "archive_sha256": None, "archive_md5": None,
        "path": entry.install.dir, "exe": exe.relative_to(dest).as_posix(), "exe_sha256": sha, "exe_md5": md5,
        "verified_by": f"authenticode:{sig.signer_cn}", "signature": sig.status,
        "runtime": f"{need[0]} {need[1]}" if need else "none", "runs": ok, "runs_detail": rdetail,
        "rules_files": None, "installed_utc": _now()})
    _status.clear_caches()
    return InstallResult(name, True, "adopted", version + ("" if ok else f"; {rdetail}"))


def adopt_existing(settings, *, names=None, verifier=authenticode) -> list[InstallResult]:
    """Record tools already extracted under the tools root, after checking every .exe's
    Authenticode signature. sha256-pinned tools and rule sets are skipped: only their archive can
    be verified."""
    reg, root = load_registry(settings), tools_root(settings)
    selected = _select(reg, names)
    results = []
    try:
        with _root_lock(root):
            for entry, name, _named in selected:
                if entry is None:
                    results.append(InstallResult(name, False, "failed",
                                                 f"unknown tool {name!r}: not in the tool registry"))
                    continue
                reserved = _reserved(entry) if entry.kind != "pip" else None
                if reserved:
                    results.append(InstallResult(entry.name, False, "failed", reserved))
                    continue
                try:
                    results.append(_adopt_one(entry, root, verifier))
                except _Rejected as e:
                    results.append(InstallResult(entry.name, False, "rejected", str(e)))
                except Exception as e:  # noqa: BLE001
                    results.append(InstallResult(entry.name, False, "failed", f"{type(e).__name__}: {e}"))
    except _Busy as e:
        return [InstallResult(entry.name if entry else name, False, "failed", str(e))
                for entry, name, _named in selected]
    except Exception as e:  # noqa: BLE001 - the root itself is unusable (permissions, disk)
        return [InstallResult(entry.name if entry else name, False, "failed", f"{type(e).__name__}: {e}")
                for entry, name, _named in selected]
    return results


# --- hayabusa (installed by dfir.deps) --------------------------------------------------------

def _hayabusa_version(exe: Path) -> str:
    try:
        r = subprocess.run([str(exe), "help"], capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=60, stdin=subprocess.DEVNULL, creationflags=_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return ""
    m = re.search(r"\bv?(\d+\.\d+\.\d+)\b", (r.stdout or "") + (r.stderr or ""))
    return m.group(1) if m else ""


def record_hayabusa(settings) -> InstallResult:
    """Lock entry for the Hayabusa that dfir.deps installs (exe sha256/md5, version, rules
    fingerprint). Never raises."""
    from dfir import deps
    name = "hayabusa"
    try:
        exe = settings.tools.get("hayabusa")
        if exe is None or not Path(exe).is_file():
            return InstallResult(name, False, "skipped",
                                 f"hayabusa not installed ({exe}): dfir doctor --fix installs it")
        exe, root = Path(exe), tools_root(settings)
        sha, md5 = _hashes(exe)
        version = _hayabusa_version(exe) or deps.HAYABUSA_TAG.lstrip("v")
        fingerprint = deps.rules_fingerprint(exe.parent / "rules")
        os_name = "windows" if os.name == "nt" else "linux"
        # how deps' installer fetched the zip (its cache sidecar); None when unknown or offline
        transport = deps.hayabusa_install_info(deps._hayabusa_cache(settings)).get("transport")
        transport = transport if transport in ("urllib", "curl") else None
        via = "; via Windows curl (Python TLS verification failed)" if transport == "curl" else ""
        # the verified release zip deps' installer kept in the cache (same check as fetch_hayabusa_zip)
        cache = deps._hayabusa_cache(settings)
        zip_path = deps.cached_hayabusa_zip(cache, os_name)
        arc_sha, arc_md5 = _hashes(zip_path) if zip_path is not None else (deps.HAYABUSA_ZIP_SHA256.get(os_name), None)
        detail = "" if zip_path is not None else f"release zip not cached in {cache}: its md5 is not recorded"
        with _root_lock(root):
            prev = lock_entry(root, name)
            if prev and (prev.get("exe_sha256"), prev.get("version"), prev.get("rules_fingerprint"),
                         prev.get("transport"), prev.get("archive"), prev.get("archive_md5"),
                         prev.get("runs_detail")) == (sha, version, fingerprint, transport,
                                                      zip_path.name if zip_path else None, arc_md5, detail):
                return InstallResult(name, True, "unchanged", f"{version} already recorded{via}")
            write_lock_entry(root, name, {
                "name": name, "kind": "cli", "version": version, "source": "deps",
                "url": f"https://github.com/{deps.HAYABUSA_REPO}/releases/tag/{deps.HAYABUSA_TAG}",
                "etag": None, "transport": transport,
                "archive": zip_path.name if zip_path else None, "archive_sha256": arc_sha,
                "archive_md5": arc_md5, "path": _rel(exe.parent, root), "exe": exe.name, "exe_sha256": sha,
                "exe_md5": md5, "verified_by": "sha256:pinned-release (dfir.deps installer)",
                "signature": None, "runtime": "none", "runs": None, "runs_detail": detail, "rules_files": None,
                "rules_fingerprint": fingerprint, "installed_utc": _now()})
        return InstallResult(name, True, "updated" if prev else "installed",
                             f"{version}; rules {fingerprint[:12]}{via}")
    except _Busy as e:
        return InstallResult(name, False, "failed", str(e))
    except Exception as e:  # noqa: BLE001
        return InstallResult(name, False, "failed", f"{type(e).__name__}: {e}")


# --- EZ map sync ------------------------------------------------------------------------------

def _tail(path: Path, n: int = 300) -> str:
    try:
        return " ".join(path.read_text(encoding="utf-8", errors="replace").split())[-n:]
    except OSError:
        return ""


def sync_maps(settings, *, runner=run_tool) -> list[InstallResult]:
    """`<exe> --sync` for EvtxECmd, SQLECmd and RECmd (refreshes their maps / batch files from
    GitHub); the lock entry gets the new data fingerprint. Never raises."""
    reg, root = load_registry(settings), tools_root(settings)
    names = [n for n in SYNC_TOOLS if reg.get(n) is not None]
    try:
        with _root_lock(root):
            return _sync_locked(settings, root, names, runner)
    except _Busy as e:
        return [InstallResult(n, False, "failed", str(e)) for n in names]
    except Exception as e:  # noqa: BLE001
        return [InstallResult(n, False, "failed", f"{type(e).__name__}: {e}") for n in names]


def _sync_locked(settings, root: Path, names: list[str], runner) -> list[InstallResult]:
    results = []
    for name in names:
        try:
            st = tool_status(name, settings)
            if not st.available:
                results.append(InstallResult(name, False, "skipped", f"{st.reason}: {st.detail}"))
                continue
            log = root / ".logs" / f"{name}-sync.log"
            run = runner([str(st.exe), "--sync"], cwd=st.exe.parent, log_path=log, timeout_s=SYNC_TIMEOUT_S)
            if run.timed_out or run.error or run.returncode != 0:
                why = run.error or f"exit {run.returncode}"
                results.append(InstallResult(name, False, "failed", f"--sync {why}: {_tail(log)}"))
                continue
            _status.clear_caches()
            after = tool_status(name, settings)
            record = dict(lock_entry(root, name) or {})
            record.update({"data_fingerprint": after.data_fingerprint, "synced_utc": _now()})
            write_lock_entry(root, name, record)
            results.append(InstallResult(name, True, "updated", "maps synced"))
        except Exception as e:  # noqa: BLE001
            results.append(InstallResult(name, False, "failed", f"{type(e).__name__}: {e}"))
    return results


# --- pip packages -----------------------------------------------------------------------------

def default_requirements_lock() -> Path:
    from dfir.case_folder import repo_root
    root = repo_root()
    return (root if root is not None else Path.cwd()) / "requirements.lock"


def record_pip(settings, folder: Path, *, lockfile: Path | None = None) -> InstallResult:
    """Record the Python packages installed from `folder` (the pip download cache, or a bundle's
    verified wheels) in the lockfile's `pip` section: per requirements.lock pin, name, version,
    file, sha256 and md5. Never raises."""
    from dfir.toolreg.pipcache import match_folder, parse_lock
    try:
        lockfile = Path(lockfile) if lockfile is not None else default_requirements_lock()
        folder = Path(folder)
        if not folder.is_dir():
            return InstallResult("pip", False, "failed", f"no such folder: {folder}")
        pins = parse_lock(lockfile)
        matched, unmatched = match_folder(pins, folder)
        packages = {}
        for canon, (name, version, path) in sorted(matched.items()):
            sha, md5 = _hashes(path)
            packages[canon] = {"name": name, "version": version, "file": path.name, "sha256": sha, "md5": md5}
        write_lock_section(tools_root(settings), "pip", {
            "requirements": lockfile.name, "folder": str(folder.resolve()), "recorded_utc": _now(),
            "packages": packages, "unmatched": unmatched})
        detail = f"{len(packages)} of {len(pins)} package(s) recorded"
        if unmatched:
            detail += f"; no file for {', '.join(unmatched)}"
        return InstallResult("pip", not unmatched, "installed" if not unmatched else "failed", detail)
    except _Busy as e:
        return InstallResult("pip", False, "failed", str(e))
    except Exception as e:  # noqa: BLE001
        return InstallResult("pip", False, "failed", f"{type(e).__name__}: {e}")


# --- command line -----------------------------------------------------------------------------

def _load_settings(config: Path | None):
    from dfir.doctor import default_config_dir
    from dfir.settings import load_settings
    folder = Path(config) if config is not None else default_config_dir()
    return load_settings(folder / "settings.yaml")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m dfir.toolreg.install",
                                 description="Install, verify and record the registry's analysis tools.")
    ap.add_argument("--offline", type=Path, metavar="DIR", help="take archives from this folder, never download")
    ap.add_argument("--tools", metavar="A,B", help="only these tools (comma-separated; may name optional tools)")
    ap.add_argument("--with-optional", action="store_true", help="also install optional tools and rule sets")
    ap.add_argument("--no-gui", action="store_true", help="skip GUI tools")
    ap.add_argument("--adopt", action="store_true",
                    help="record tools already extracted under the tools root (Authenticode-checked)")
    ap.add_argument("--sync-maps", action="store_true", help="run --sync for EvtxECmd, SQLECmd and RECmd")
    ap.add_argument("--record-pip", type=Path, metavar="DIR",
                    help="record the Python packages installed from this folder of wheels in the lockfile")
    ap.add_argument("--requirements", type=Path, metavar="FILE", help="with --record-pip: the lock file "
                                                                      "(default: requirements.lock)")
    ap.add_argument("--config", type=Path, metavar="DIR", help="directory with settings.yaml")
    a = ap.parse_args(argv)
    try:
        settings = _load_settings(a.config)
    except Exception as e:  # noqa: BLE001
        print(f"cannot load settings: {e}", file=sys.stderr)
        return 2
    names = [n.strip() for n in a.tools.split(",") if n.strip()] if a.tools else None
    if a.record_pip is not None:
        r = record_pip(settings, a.record_pip, lockfile=a.requirements)
        print(f"  {r.name:<24} {r.action:<9} {r.detail}")
        return 0 if r.ok else 1
    for problem in load_registry(settings).problems:
        print(f"registry problem: {problem}")
    if a.adopt:
        results = adopt_existing(settings, names=names, verifier=authenticode)
    elif a.sync_maps:
        results = sync_maps(settings)
    else:
        reg_names = [n for n in names if n.lower() != "hayabusa"] if names else None
        results = [] if names and not reg_names else install_all(
            settings, offline_dir=a.offline, names=reg_names, with_optional=a.with_optional,
            include_gui=not a.no_gui, verifier=authenticode)
        if names is None or len(reg_names or []) != len(names):
            results.append(record_hayabusa(settings))
    print(f"tools root: {tools_root(settings)}")
    for r in results:
        print(f"  {r.name:<24} {r.action:<9} {r.detail}")
    return 1 if any(r.action in ("failed", "rejected") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
