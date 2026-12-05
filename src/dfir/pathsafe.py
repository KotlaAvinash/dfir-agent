"""Windows-safe destination path rules shared by everything that writes files under 02_extracted."""
from __future__ import annotations

import os
from pathlib import Path

MAX_PATH = 259


def fs_key(p) -> str:
    """Comparison key for a file path: absolute, normalised separators, case-folded on Windows.
    The one normaliser for member paths (log sources, evtx_source, Hayabusa's EvtxFile)."""
    return os.path.normcase(os.path.abspath(str(p)))
MAX_DIR = 247  # Windows refuses to create a directory longer than this (8.3 name reserve)
ILLEGAL = set('<>:"|?*')
RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)),
            *(f"lpt{i}" for i in range(1, 10)), "conin$", "conout$"}


def bad_path(dest: Path, rel: list[str]) -> str | None:
    """Why ``dest`` (built from the name components ``rel``) cannot be written, else None."""
    if len(str(dest)) > MAX_PATH:
        return f"destination path longer than {MAX_PATH} characters ({len(str(dest))})"
    if len(str(dest.parent)) > MAX_DIR:
        return (f"destination folder path longer than {MAX_DIR} characters ({len(str(dest.parent))}); "
                "Windows cannot create it")
    for comp in rel:
        bad = sorted(set(comp) & ILLEGAL)
        if bad:
            return f"illegal character(s) {''.join(bad)} in {comp!r}"
        if comp != comp.rstrip(" .") or comp in ("", ".", ".."):
            return f"name {comp!r} ends in a dot or space (not valid on Windows)"
        if comp.lower().split(".")[0].rstrip(" ") in RESERVED:
            return f"name {comp!r} is a reserved Windows device name"
    return None
