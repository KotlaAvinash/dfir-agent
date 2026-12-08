"""Match the files of a pip download folder (wheels, or sdists for packages without a wheel) to the
exact pins of requirements.lock. Standard library only: install.ps1 runs it before the
dependencies are installed."""
from __future__ import annotations

import re
from pathlib import Path

_SDIST_SUFFIXES = (".tar.gz", ".zip", ".tar.bz2")


def canonical(name: str) -> str:
    """PEP 503 normalised project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _norm_version(v: str) -> str:
    """Version for comparison: lower-case, trailing `.0` release parts dropped (3.22 == 3.22.0)."""
    v = v.strip().lower()
    m = re.match(r"(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return v
    parts = m.group(1).split(".")
    while len(parts) > 1 and parts[-1] == "0":
        parts.pop()
    return ".".join(parts) + m.group(2)


def parse_lock(lockfile: Path) -> list[tuple[str, str]]:
    """(name, version) of every `name==version` line (comments, options and markers ignored)."""
    out = []
    for line in Path(lockfile).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        m = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)", line)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def dist_of(filename: str) -> tuple[str, str] | None:
    """(canonical name, version) of a wheel or sdist file name, else None."""
    if filename.lower().endswith(".whl"):
        parts = filename[:-4].split("-")
        return (canonical(parts[0]), parts[1]) if len(parts) >= 5 else None
    low = filename.lower()
    for suf in _SDIST_SUFFIXES:
        if low.endswith(suf):
            stem = filename[: -len(suf)]
            if "-" not in stem:
                return None
            name, version = stem.rsplit("-", 1)
            return canonical(name), version
    return None


def match_folder(lock: list[tuple[str, str]], folder: Path) -> tuple[dict[str, tuple[str, str, Path]], list[str]]:
    """({canonical name: (lock name, version, file)}, [lock names without a file]). A wheel is
    preferred over an sdist of the same version."""
    files: dict[tuple[str, str], list[Path]] = {}
    folder = Path(folder)
    if folder.is_dir():
        for p in sorted(folder.iterdir(), key=lambda p: p.name.lower()):
            d = dist_of(p.name) if p.is_file() else None
            if d:
                files.setdefault((d[0], _norm_version(d[1])), []).append(p)
    matched, unmatched = {}, []
    for name, version in lock:
        hits = files.get((canonical(name), _norm_version(version)))
        if not hits:
            unmatched.append(name)
            continue
        best = min(hits, key=lambda p: (not p.name.lower().endswith(".whl"), p.name.lower()))
        matched[canonical(name)] = (name, version, best)
    return matched, unmatched
