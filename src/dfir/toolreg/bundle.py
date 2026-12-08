"""One offline bundle zip of every installed analysis tool, the wheels of requirements.lock and a
manifest, for `install.ps1 -Offline <bundle.zip>` on a machine without internet.

    archives/<offline_name>   the original archive from <tools root>/.cache/<name>/; for an adopted
                              Authenticode tool without one, its installed folder zipped again
                              (`rebuilt: true` - the installer re-checks every .exe's signature)
    hayabusa/<release zip>    the pinned Hayabusa release zip (checked against its pinned sha256
                              when installed) and hayabusa/rules/ (the installed rules, no .git)
    wheels/                   <tools root>/.cache/pip when it covers requirements.lock, else
                              pip download -r requirements.lock --only-binary :all:
    bundle-manifest.json      per archive: tool, sha256, md5, version, rebuilt; hayabusa: zip
                              sha256/md5, version, rules fingerprint; per wheel: sha256, md5; what
                              could not be bundled and why; created_utc; the dfir version

A sha256-pinned tool is only ever bundled from its original archive: an installed folder cannot be
checked against the pin. Only tool archives, rules and wheels go in: never evidence or case data.
The output may not be inside the dfir checkout, except under its (gitignored) tools/ folder.

    python -m dfir.toolreg.bundle verify <expanded bundle folder>

checks every file in wheels/ against the manifest (sha256; unlisted files refused). This module
imports only the standard library at load time, so install.ps1 can run `verify` before pip has
installed anything.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

__all__ = ["MANIFEST", "build_bundle", "check_out_path", "offline_archive_dir", "read_manifest",
           "verify_bundle", "main"]

MANIFEST = "bundle-manifest.json"
PIP_TIMEOUT_S = 3600
BUILD_REQS = ("setuptools>=68",)   # the build backend of `pip install -e .` and of any sdist, offline
_REBUILDABLE = ("ok", "runtime_missing")   # the installed files are the recorded ones


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _dfir_version() -> str:
    try:
        from importlib.metadata import version
        return version("dfir")
    except Exception:  # noqa: BLE001
        return "unknown"


def _inside(path: Path, folder: Path) -> bool:
    try:
        path.relative_to(folder)
        return True
    except ValueError:
        return False


def check_out_path(out: Path, settings=None) -> Path:
    """The resolved output path, or ValueError: it must be a .zip, not inside the dfir checkout
    (except its gitignored tools/ folder) and not inside the cases root."""
    from dfir.case_folder import default_cases_root, repo_root
    out = Path(out).resolve()
    if out.suffix.lower() != ".zip":
        raise ValueError(f"the bundle must be a .zip file, not {out.name}")
    repo = repo_root()
    if repo is not None:
        repo = repo.resolve()
        if _inside(out, repo) and not _inside(out, repo / "tools"):
            raise ValueError(f"{out} is inside the dfir checkout ({repo}); write the bundle elsewhere "
                             f"or under {repo / 'tools'} (not tracked by git)")
    if settings is not None:
        try:
            cases = Path(default_cases_root(settings)).resolve()
        except Exception:  # noqa: BLE001
            cases = None
        if cases is not None and _inside(out, cases):
            raise ValueError(f"{out} is inside the cases root ({cases}); a tool bundle never goes "
                             f"next to case data")
    return out


def offline_archive_dir(folder: Path) -> Path:
    """Where an offline folder keeps the tool archives: `<folder>/archives` for an expanded
    bundle, else the folder itself (a plain folder of zips)."""
    folder = Path(folder)
    return folder / "archives" if (folder / "archives").is_dir() else folder


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _hashes(path: Path) -> tuple[str, str]:
    from dfir.activity import describe_file
    d = describe_file(path, path.suffix.lstrip(".").lower() or "bin")
    if not d.sha256 or not d.md5:
        raise OSError(f"cannot read {path}")
    return d.sha256, d.md5


def _zip_folder(folder: Path, dest: Path) -> None:
    """Zip a folder's contents (relative paths, sorted) into dest."""
    files = sorted((p for p in folder.rglob("*") if p.is_file()),
                   key=lambda p: p.relative_to(folder).as_posix().lower())
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in files:
            zf.write(p, p.relative_to(folder).as_posix())


def _archive_for(entry, le: dict, root: Path, settings, work: Path) -> tuple[Path | None, bool, str]:
    """(archive path, rebuilt, reason when None) for one installed entry."""
    from dfir.toolreg import status as _status
    cached = root / ".cache" / entry.name / (entry.source.offline_name or "")
    if entry.source.offline_name and cached.is_file():
        sha = _sha256(cached)
        if entry.source.sha256:
            if sha == entry.source.sha256:
                return cached, False, ""
        elif sha == le.get("archive_sha256"):
            return cached, False, ""
    if entry.source.sha256:
        return None, False, (f"no original archive matching the pinned sha256 in {cached.parent}: an "
                             f"installed folder cannot be checked against the pin (install it once "
                             f"from the internet, or keep its zip)")
    if not entry.authenticode or entry.kind not in ("cli", "gui"):
        return None, False, f"no original archive in {cached.parent}"
    st = _status.tool_status(entry.name, settings)
    if st.reason not in _REBUILDABLE:
        return None, False, f"installed copy not bundled ({st.reason}: {st.detail})"
    folder = root / entry.install.dir
    dest = work / "rebuilt" / entry.name / entry.source.offline_name
    dest.parent.mkdir(parents=True, exist_ok=True)
    _zip_folder(folder, dest)
    return dest, True, ""


def _pip_cache_covers(cache: Path, lockfile: Path) -> bool:
    from dfir.toolreg.pipcache import match_folder, parse_lock
    try:
        pins = parse_lock(lockfile)
        _matched, unmatched = match_folder(pins, cache)
    except OSError:
        return False
    has_setuptools = any(p.name.lower().startswith("setuptools-") for p in cache.iterdir())
    return bool(pins) and not unmatched and has_setuptools


def _wheels(lockfile: Path | None, wdir: Path, runner, problems: list[str], cache: Path | None) -> list[Path]:
    if lockfile is None:
        from dfir.case_folder import repo_root
        root = repo_root()
        lockfile = (root if root is not None else Path.cwd()) / "requirements.lock"
    lockfile = Path(lockfile)
    if not lockfile.is_file():
        problems.append(f"wheels not bundled: {lockfile} not found")
        return []
    wdir.mkdir(parents=True, exist_ok=True)
    if cache is not None and cache.is_dir() and _pip_cache_covers(cache, lockfile):
        return sorted((p for p in cache.iterdir() if p.is_file()), key=lambda p: p.name.lower())
    base = [sys.executable, "-m", "pip", "download", "-r", str(lockfile), *BUILD_REQS]

    def run(extra: list[str]):
        return runner([*base, *extra, "-d", str(wdir)], capture_output=True, text=True,
                      timeout=PIP_TIMEOUT_S, stdin=subprocess.DEVNULL)

    try:
        r = run(["--only-binary", ":all:"])
        if r.returncode != 0:
            tail = " ".join(str(r.stderr or r.stdout or "").split())[-300:]
            r = run(["--prefer-binary"])
            if r.returncode != 0:
                tail2 = " ".join(str(r.stderr or r.stdout or "").split())[-300:]
                problems.append(f"wheels not bundled: pip download exit {r.returncode}: {tail2}")
                return []
            problems.append(f"some locked packages have no wheel: their source archives are bundled "
                            f"instead (built offline with the bundled setuptools): {tail}")
    except Exception as e:  # noqa: BLE001 - no wheels is a problem in the manifest, never an abort
        problems.append(f"wheels not bundled: {type(e).__name__}: {e}")
        return []
    return sorted((p for p in wdir.iterdir() if p.is_file()), key=lambda p: p.name.lower())


def _hayabusa(settings, root: Path, opener, manifest: dict, members: list) -> None:
    """Add the pinned Hayabusa zip and the installed rules (without .git)."""
    from dfir import deps
    exe = settings.tools.get("hayabusa") if getattr(settings, "tools", None) else None
    if exe is None:
        manifest["skipped"].append({"tool": "hayabusa", "reason": "not configured (settings tools.hayabusa)"})
        return
    try:
        z = deps.fetch_hayabusa_zip(root / ".cache" / "hayabusa", opener=opener)
        sha, md5 = _hashes(z)
    except Exception as e:  # noqa: BLE001
        manifest["missing"].append({"tool": "hayabusa", "reason": f"pinned release zip: {type(e).__name__}: {e}"})
        return
    info = {"archive": z.name, "sha256": sha, "md5": md5, "version": deps.HAYABUSA_TAG.lstrip("v"),
            "rules_fingerprint": None, "rules_files": 0}
    members.append((z, f"hayabusa/{z.name}"))
    rules = Path(exe).parent / "rules"
    files = sorted((p for p in rules.rglob("*") if p.is_file() and ".git" not in p.relative_to(rules).parts),
                   key=lambda p: p.relative_to(rules).as_posix().lower()) if rules.is_dir() else []
    if files:
        info["rules_fingerprint"] = deps.rules_content_fingerprint(rules)
        info["rules_files"] = len(files)
        members.extend((p, f"hayabusa/rules/{p.relative_to(rules).as_posix()}") for p in files)
    else:
        manifest["missing"].append({"tool": "hayabusa rules", "reason": f"no rules in {rules}"})
    manifest["hayabusa"] = info


def build_bundle(settings, out: Path, *, with_optional: bool = False, wheels: bool = True,
                 runner=subprocess.run, lockfile: Path | None = None, opener=None) -> Path:
    """Write the offline bundle zip to `out` (atomically) and return its path. Raises ValueError
    for a refused output path; anything else that cannot be bundled is listed in the manifest
    (`missing`, `skipped`, `problems`). `opener` fetches the pinned Hayabusa zip when it is not
    cached yet (default urllib)."""
    import urllib.request

    from dfir.toolreg import status as _status
    from dfir.toolreg.registry import load_registry, tools_root
    out = check_out_path(out, settings)
    out.parent.mkdir(parents=True, exist_ok=True)
    root, reg = tools_root(settings), load_registry(settings)
    lock = _status.load_lock(root).get("tools") or {}
    manifest = {"schema": 1, "created_utc": _now(), "dfir_version": _dfir_version(),
                "archives": {}, "hayabusa": None, "wheels": {}, "missing": [], "skipped": [], "problems": []}
    members: list[tuple[Path, str]] = []
    with tempfile.TemporaryDirectory(prefix=".dfir-bundle-", dir=out.parent) as tmp:
        work = Path(tmp)
        for entry in reg.entries.values():
            name = entry.name
            if entry.kind == "pip":
                manifest["skipped"].append({"tool": name, "reason": "pip package (pip install it)"})
                continue
            if entry.optional and not with_optional:
                manifest["skipped"].append({"tool": name, "reason": "optional (add --with-optional)"})
                continue
            le = lock.get(name)
            if not isinstance(le, dict):
                if entry.optional:
                    manifest["skipped"].append({"tool": name, "reason": "optional, not installed"})
                else:
                    manifest["missing"].append({"tool": name, "reason": "not installed"})
                continue
            try:
                path, rebuilt, reason = _archive_for(entry, le, root, settings, work)
            except Exception as e:  # noqa: BLE001
                path, rebuilt, reason = None, False, f"{type(e).__name__}: {e}"
            arc = entry.source.offline_name
            if path is not None and arc in manifest["archives"]:
                path, reason = None, f"archive name {arc} is already used by " \
                                     f"{manifest['archives'][arc]['tool']}"
            if path is None:
                manifest["missing"].append({"tool": name, "reason": reason})
                continue
            try:
                sha, md5 = _hashes(path)
            except Exception as e:  # noqa: BLE001 - one unreadable file is a problem, not an abort
                manifest["problems"].append(f"{name}: cannot hash {path.name}: {type(e).__name__}: {e}")
                continue
            manifest["archives"][arc] = {"tool": name, "sha256": sha, "md5": md5,
                                         "version": str(le.get("version") or entry.version or ""),
                                         "rebuilt": rebuilt}
            members.append((path, f"archives/{arc}"))
        _hayabusa(settings, root, opener or urllib.request.urlopen, manifest, members)
        for name in sorted(n for n in lock if reg.get(n) is None and n != "hayabusa"):
            manifest["skipped"].append({"tool": name, "reason": "not a registry tool"})
        if wheels:
            for w in _wheels(lockfile, work / "wheels", runner, manifest["problems"], root / ".cache" / "pip"):
                try:
                    sha, md5 = _hashes(w)
                except Exception as e:  # noqa: BLE001
                    manifest["problems"].append(f"wheel {w.name}: cannot hash: {type(e).__name__}: {e}")
                    continue
                manifest["wheels"][w.name] = {"sha256": sha, "md5": md5}
                members.append((w, f"wheels/{w.name}"))
        part = out.parent / f".{out.name}.{os.getpid()}.{secrets.token_hex(4)}.part"
        try:
            with zipfile.ZipFile(part, "w", zipfile.ZIP_STORED) as zf:
                for path, arcname in members:
                    zf.write(path, arcname)
                zf.writestr(MANIFEST, json.dumps(manifest, indent=2) + "\n", zipfile.ZIP_DEFLATED)
            os.replace(part, out)
        finally:
            if part.exists():
                part.unlink()
    return out


def read_manifest(bundle: Path) -> dict:
    """The manifest of a bundle zip ({} if unreadable)."""
    try:
        with zipfile.ZipFile(bundle) as zf:
            return json.loads(zf.read(MANIFEST).decode("utf-8"))
    except (OSError, KeyError, ValueError, zipfile.BadZipFile):
        return {}


def verify_bundle(folder: Path) -> list[str]:
    """Problems with an expanded bundle's wheels: every file in wheels/ must be listed in
    bundle-manifest.json with the same sha256, and every listed wheel must be present. [] = ok."""
    folder = Path(folder)
    try:
        manifest = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
        listed = manifest.get("wheels") if isinstance(manifest, dict) else None
        if not isinstance(listed, dict):
            return [f"{MANIFEST} has no wheels table"]
    except (OSError, ValueError) as e:
        return [f"cannot read {folder / MANIFEST}: {type(e).__name__}: {e}"]
    wdir = folder / "wheels"
    if not wdir.is_dir():
        return [f"no wheels folder in {folder}"]
    problems, seen = [], set()
    for p in sorted(wdir.iterdir(), key=lambda p: p.name.lower()):
        if not p.is_file():
            problems.append(f"wheels/{p.name}: not a file")
            continue
        seen.add(p.name)
        want = listed.get(p.name)
        if not isinstance(want, dict) or not want.get("sha256"):
            problems.append(f"wheels/{p.name}: not listed in {MANIFEST}")
            continue
        try:
            got = _sha256(p)
        except OSError as e:
            problems.append(f"wheels/{p.name}: cannot read: {e}")
            continue
        if got != str(want["sha256"]).lower():
            problems.append(f"wheels/{p.name}: sha256 {got} differs from the manifest's {want['sha256']}")
    for name in sorted(set(listed) - seen):
        problems.append(f"wheels/{name}: listed in {MANIFEST} but missing")
    return problems


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="python -m dfir.toolreg.bundle",
                                 description="Check an expanded offline bundle before installing from it.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="check every wheel against bundle-manifest.json (sha256)")
    v.add_argument("folder", type=Path)
    a = ap.parse_args(argv)
    problems = verify_bundle(a.folder)
    for p in problems:
        print(f"[REFUSED] {p}")
    if problems:
        print(f"bundle verification failed: {len(problems)} problem(s); nothing was installed from it")
        return 1
    count = len([p for p in (Path(a.folder) / "wheels").iterdir() if p.is_file()])
    print(f"[OK] bundle wheels: {count} file(s) match {MANIFEST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
