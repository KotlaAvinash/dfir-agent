"""Read-only access to case files: discovery, manifest, brief, custody, questions, safe downloads, phase logs.

Nothing here writes, creates or locks anything inside a case folder.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Callable

from dfir.activity import PHASE_DIRS
from dfir.case import Case
from dfir.questions import load_state

PHASE_LOG_CHUNK = 262144
_SECRETS = ("_system", "state", "secrets")


class BadPath(ValueError):
    """A requested case file path is not acceptable."""


# -- discovery ------------------------------------------------------------------
def _is_case_dir(p: Path) -> bool:
    try:
        return p.is_dir() and ((p / "case.json").is_file() or (p / "logs" / "activity.jsonl").is_file())
    except OSError:
        return False


def list_case_dirs(root: Path) -> list[Path]:
    try:
        children = sorted(Path(root).iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    return [p for p in children if _is_case_dir(p)]


def resolve_case(root: Path, case_id: str) -> Path | None:
    try:
        target = Case.validate_id(root, case_id)
    except ValueError:
        return None
    if not target.is_dir():
        return None
    return target if any(p.name == target.name for p in list_case_dirs(root)) else None


# -- case files -----------------------------------------------------------------
def read_manifest_items(case_dir: Path) -> list[dict]:
    try:
        data = json.loads((Path(case_dir) / "_system" / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    items = data.get("items") if isinstance(data, dict) else None
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def read_brief(case_dir: Path, limit: int = 100_000) -> str:
    try:
        with (Path(case_dir) / "00_brief" / "brief.md").open("r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _custody_record(rec: dict, run_of_seq: Callable[[int], str | None]) -> dict:
    seq = rec.get("activity_seq")
    seq = seq if isinstance(seq, int) and not isinstance(seq, bool) else None
    args, outputs = rec.get("args"), rec.get("outputs")
    parts = [
        f"{rec.get('tool') or ''} {rec.get('tool_version') or ''}".strip(),
        "args: " + " ".join(str(a) for a in args) if args else "",
        f"status {rec['status']}" if rec.get("status") else "",
        f"step {rec['step']}" if rec.get("step") else "",
        f"match {rec['match']}" if rec.get("match") else "",
        "outputs: " + ", ".join(str(o) for o in outputs) if outputs else "",
        f"error: {rec['error']}" if rec.get("error") else "",
    ]
    return {
        "ts": rec.get("ts_utc"),
        "event": rec.get("action"),
        "evidence_id": rec.get("evidence_id"),
        "sha256": rec.get("sha256"),
        "md5": rec.get("md5"),
        "activity_seq": seq,
        "run_id": run_of_seq(seq) if seq is not None else None,
        "detail": " · ".join(p for p in parts if p),
    }


def read_custody(case_dir: Path, run_of_seq: Callable[[int], str | None]) -> list[dict]:
    out: list[dict] = []
    try:
        fh = (Path(case_dir) / "01_evidence" / "custody.log").open("r", encoding="utf-8", errors="replace")
    except OSError:
        return out
    with fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                out.append(_custody_record(rec, run_of_seq))
    return out


def read_questions(case_dir: Path) -> list[dict]:
    return load_state(Case(Path(case_dir)))["questions"]


def open_question_count(questions: list[dict]) -> int:
    return sum(1 for q in questions if q.get("status") == "open" and q.get("kind") != "summary")


# -- safe downloads -------------------------------------------------------------
_BASE_CACHE: dict[str, str] = {}
_BASE_CACHE_MAX = 256


def _resolved_base(case_dir: Path) -> str | None:
    """``case_dir`` resolved, cached by its absolute spelling (resolve opens a handle on Windows)."""
    key = os.path.abspath(str(case_dir))
    hit = _BASE_CACHE.get(key)
    if hit is None:
        try:
            hit = str(Path(key).resolve())
        except (OSError, RuntimeError):
            return None
        if len(_BASE_CACHE) >= _BASE_CACHE_MAX:
            _BASE_CACHE.clear()
        _BASE_CACHE[key] = hit
    return hit


def _under(base: str, target: str) -> str | None:
    nb = os.path.normcase(base).rstrip(os.sep)
    nt = os.path.normcase(target)
    if not nt.startswith(nb + os.sep):
        return None
    rel = target[len(nb) + 1:]
    return rel.replace(os.sep, "/") if rel else None


def case_rel(case_dir: Path, abs_path: str | Path) -> str | None:
    """POSIX path of ``abs_path`` relative to ``case_dir``, or None when it is not under it.

    An absolute path without ``..`` that already starts with the case dir (as given, or resolved)
    matches by string prefix, without touching the file. Anything else has both sides resolved, so
    relative, symlinked and 8.3-short-name case dirs still match.
    """
    if not str(abs_path):
        return None
    p = Path(abs_path)
    if p.is_absolute() and ".." not in p.parts:
        for base in (os.path.abspath(str(case_dir)), _resolved_base(case_dir)):
            if base and (rel := _under(base, str(p))):
                return rel
    try:
        base = Path(case_dir).resolve()
        target = Path(abs_path).resolve()
    except (OSError, RuntimeError):
        return None
    sb, st = str(base), str(target)
    nb, nt = os.path.normcase(sb), os.path.normcase(st)
    if not nt.startswith(nb.rstrip(os.sep) + os.sep):
        return None
    rel = st[len(sb.rstrip(os.sep)) + 1:]
    return rel.replace(os.sep, "/") if rel else None


def safe_case_file(case_dir: Path, rel: str) -> Path:
    bad = BadPath("invalid path")
    if not isinstance(rel, str) or not rel or "\x00" in rel or rel[0] in "/\\" or ":" in rel:
        raise bad
    if re.match(r"^[A-Za-z]:", rel) or PureWindowsPath(rel).is_absolute() or PurePosixPath(rel).is_absolute():
        raise bad
    if any(part == ".." for part in re.split(r"[/\\]", rel)):
        raise bad
    base = Path(case_dir).resolve()
    try:
        target = (base / rel.replace("\\", "/")).resolve()
        inside = target.relative_to(base)
    except (ValueError, OSError, RuntimeError):
        raise bad from None
    lowered = tuple(p.lower() for p in inside.parts)
    if lowered[:3] == _SECRETS:
        raise bad
    if not target.is_file():
        raise FileNotFoundError(rel)
    return target


# -- phase logs -----------------------------------------------------------------
def _dir_inside(case_dir: Path, d: Path) -> bool:
    """True when ``d`` resolves to a place inside the case folder (a missing dir counts as inside)."""
    try:
        real = d.resolve()
    except (OSError, RuntimeError):
        return False
    return case_rel(case_dir, real) is not None


def _entry(case_dir: Path, path: Path, kind: str) -> dict | None:
    try:
        size = path.stat().st_size
    except OSError:
        return None
    rel = case_rel(case_dir, path)
    if rel is None:
        return None
    return {"path": rel, "name": path.name, "size_bytes": size, "kind": kind}


def phase_log(case_dir: Path, phase: str, offset: int | None) -> dict | None:
    if phase not in PHASE_DIRS:
        return None
    case_dir = Path(case_dir)
    pdir = case_dir / "logs" / PHASE_DIRS[phase]
    files: list[dict] = []
    pdir_inside = _dir_inside(case_dir, pdir)  # one resolve per listed dir: nothing from a dir linked out
    for name, kind in (("phase.log", "phase_log"), ("phase.jsonl", "phase_jsonl")):
        e = _entry(case_dir, pdir / name, kind) if pdir_inside else None
        if e:
            files.append(e)
    extra = {"examination": ("tools", "tool_log"), "analysis": ("agents", "agent_log")}.get(phase)
    if extra and pdir_inside and _dir_inside(case_dir, pdir / extra[0]):
        try:
            for p in sorted((pdir / extra[0]).glob("*.log")):
                if p.is_file() and (e := _entry(case_dir, p, extra[1])):
                    files.append(e)
        except OSError:
            pass
    files.sort(key=lambda f: f["name"])

    log_path = pdir / "phase.log"
    rel = f"logs/{PHASE_DIRS[phase]}/phase.log"
    empty = {"path": rel, "size": 0, "offset": 0, "next_offset": 0, "text": "", "truncated": False}
    try:
        real = log_path.resolve()
    except (OSError, RuntimeError):
        return {"phase": phase, "files": files, "log": empty}
    if case_rel(case_dir, real) is None:  # a link out of the case folder: treat it as missing
        return {"phase": phase, "files": files, "log": empty}
    try:
        fh = real.open("rb")
    except OSError:
        return {"phase": phase, "files": files, "log": empty}
    with fh:
        size = os.fstat(fh.fileno()).st_size
        skipped = False
        if offset is None:
            start = max(0, size - PHASE_LOG_CHUNK)
            if start:
                skipped = True
                fh.seek(start)
                head = fh.read(PHASE_LOG_CHUNK)
                nl = head.find(b"\n")
                start = start + nl + 1 if nl >= 0 else size
        else:
            start = offset if 0 <= offset <= size else 0
        fh.seek(start)
        data = fh.read(PHASE_LOG_CHUNK)
    full = len(data) >= PHASE_LOG_CHUNK
    cut = data.rfind(b"\n")
    if cut >= 0:
        data = data[:cut + 1]
    elif not full:
        data = b""  # an unfinished line: wait for its newline
    return {"phase": phase, "files": files,
            "log": {"path": rel, "size": size, "offset": start, "next_offset": start + len(data),
                    "text": data.decode("utf-8", errors="replace"), "truncated": skipped or full}}
