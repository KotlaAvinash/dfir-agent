"""Windows-safe destination path rules shared by everything that writes files under 02_extracted."""
from __future__ import annotations

import os
from pathlib import Path

MAX_PATH = 259
MAX_DIR = 247  # Windows refuses to create a directory longer than this (8.3 name reserve)
MAX_LONG = 32000  # a Windows path with the \\?\ prefix may be up to 32767 characters; keep a margin


def fs_key(p) -> str:
    """Comparison key for a file path: absolute, normalised separators, case-folded on Windows.
    The one normaliser for member paths (log sources, evtx_source, Hayabusa's EvtxFile)."""
    return os.path.normcase(os.path.abspath(str(p)))


def long_path(p) -> Path:
    """``p`` in the form to open, create or delete it with: on Windows an absolute ``\\\\?\\`` path
    (``\\\\?\\UNC\\server\\share`` for a share) once it is near the 260-character limit, which lifts
    that limit to about 32k. Anywhere else, or for a short path, ``p`` unchanged. Only for file
    operations: keep the plain path for display, the index and comparisons."""
    p = Path(p)
    if os.name != "nt" or len(str(p)) < MAX_DIR - 7:
        return p
    s = os.path.abspath(str(p))
    if s.startswith("\\\\?\\"):
        return Path(s)
    if s.startswith("\\\\"):
        return Path("\\\\?\\UNC\\" + s[2:])
    return Path("\\\\?\\" + s)
ILLEGAL = set('<>:"|?*')
SEPARATORS = {"\\", "/"}
RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)),
            *(f"lpt{i}" for i in range(1, 10)), "conin$", "conout$"}


def bad_path(dest: Path, rel: list[str], long_paths: bool = False) -> str | None:
    """Why ``dest`` (built from the name components ``rel``) cannot be written, else None.
    A component holding a path separator or a control character (0x00-0x1F) is refused.
    ``long_paths``: the writer uses ``long_path`` (``\\\\?\\``), so only a path beyond about 32k
    characters is refused instead of one beyond 259."""
    if long_paths:
        if len(str(dest)) > MAX_LONG:
            return f"destination path longer than {MAX_LONG} characters ({len(str(dest))})"
    elif len(str(dest)) > MAX_PATH:
        return f"destination path longer than {MAX_PATH} characters ({len(str(dest))})"
    elif len(str(dest.parent)) > MAX_DIR:
        return (f"destination folder path longer than {MAX_DIR} characters ({len(str(dest.parent))}); "
                "Windows cannot create it")
    for comp in rel:
        # one source name must stay one destination name: ext4 allows "\" in a name, which a
        # Windows path would split (or root: "\abs\x", or climb: "..\..\x")
        if SEPARATORS & set(comp):
            return f"path separator in the name {comp!r} (not valid in a Windows file name)"
        ctl = sorted({f"0x{ord(c):02x}" for c in comp if ord(c) < 0x20})
        if ctl:
            return f"control character(s) {', '.join(ctl)} in {comp!r} (not valid on Windows)"
        bad = sorted(set(comp) & ILLEGAL)
        if bad:
            return f"illegal character(s) {''.join(bad)} in {comp!r}"
        if comp != comp.rstrip(" .") or comp in ("", ".", ".."):
            return f"name {comp!r} ends in a dot or space (not valid on Windows)"
        if comp.lower().split(".")[0].rstrip(" ") in RESERVED:
            return f"name {comp!r} is a reserved Windows device name"
    return None
