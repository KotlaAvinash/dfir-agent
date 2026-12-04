"""Choosing and checking the case folder (design section 3). Checks never modify the folder."""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import dfir

GIB = 1 << 30
REPO_WARNING = "case folder is inside the dfir repository"
_PROBE = ".dfir-write-test"
MAX_CASE_PATH = 100


@dataclass
class FolderCheck:
    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    resume: bool = False
    in_repo: bool = False


def repo_root() -> Path | None:
    """The tool's checkout, if dfir runs from one."""
    root = Path(dfir.__file__).resolve().parents[2]
    return root if (root / ".git").exists() else None


def default_cases_root(settings) -> Path:
    if getattr(settings, "cases_root", None) is not None:
        return Path(settings.cases_root)
    repo = repo_root()
    return (repo.parent if repo is not None else Path.home()) / "dfir-cases"


def default_case_folder(settings, case_name: str) -> Path:
    return default_cases_root(settings) / case_name


def _norm(p: Path) -> Path:
    return Path(os.path.normcase(str(Path(p).resolve())))


def _inside(child: Path, parent: Path) -> bool:
    return child == parent or parent in child.parents


def _probe_writable(directory: Path) -> None:
    """Create and delete a probe file in an existing directory; raises OSError if not writable."""
    probe = directory / _PROBE
    probe.write_bytes(b"")
    probe.unlink()


def _existing_ancestor(p: Path) -> Path:
    p = Path(p).resolve()
    while not p.exists() and p.parent != p:
        p = p.parent
    return p


def check_case_folder(folder: Path, evidence: list[Path], repo_root: Path | None,
                      evidence_bytes: int) -> FolderCheck:
    errors: list[str] = []
    warnings: list[str] = []
    resume = False
    in_repo = False
    f = _norm(folder)
    ev_norm = [_norm(ev) for ev in evidence]
    for ev in evidence:
        e = _norm(ev)
        if _inside(f, e):
            errors.append(f"case folder {folder} is inside evidence input {ev}")
        elif _inside(e, f):
            errors.append(f"case folder {folder} contains evidence input {ev}")
    if Path(folder).exists():
        if not Path(folder).is_dir():
            errors.append(f"case folder {folder} is not a directory")
        elif (Path(folder) / "case.json").is_file():
            resume = True
        elif any((Path(folder) / old).exists() for old in ("manifest.json", "case.duckdb")):
            errors.append(f"{folder} is a layout-1 case folder (manifest.json / case.duckdb at its top level); "
                          "layout 2 is not compatible — start a new case folder")
        elif any(Path(folder).iterdir()):
            errors.append(f"{folder} is not a dfir case folder (not empty, no case.json)")
    if repo_root is not None and _inside(f, _norm(repo_root)):
        in_repo = True
        warnings.append(f"{REPO_WARNING} ({repo_root}); case data would sit next to the code")
    if len(str(folder)) > MAX_CASE_PATH:
        warnings.append(f"case folder path is {len(str(folder))} characters long (over {MAX_CASE_PATH}); "
                        "deeply nested extracted files may be skipped as too long for Windows")
    anc = _existing_ancestor(Path(folder))
    if errors or any(_inside(_norm(anc), e) or _norm(anc) == e.parent for e in ev_norm):
        pass  # never write (even a probe file) into or next to evidence, or into a refused folder
        # (Case.at fails loudly if the folder turns out not to be writable)
    else:
        try:
            _probe_writable(anc)
        except OSError as e:
            errors.append(f"cannot write to {anc}: {type(e).__name__}: {e}")
    try:
        free = shutil.disk_usage(anc).free
    except OSError:
        free = None
    if free is not None:
        if free < GIB:
            errors.append(f"not enough free space on {anc}: {free // (1 << 20)} MiB free (need at least 1 GiB)")
        elif free < evidence_bytes:
            warnings.append(f"free space on {anc} ({free // GIB} GiB) is less than the evidence size "
                            f"({evidence_bytes // GIB} GiB); extraction may fill the disk")
    return FolderCheck(not errors, errors, warnings, resume, in_repo)
