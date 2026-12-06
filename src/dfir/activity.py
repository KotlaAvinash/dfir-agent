"""Timestamped activity log: master JSONL plus per-phase logs for a case.

Logging must never abort a run: every write error is reported through
``on_error`` (default: stderr), recorded in ``ActivityLog.failed`` and swallowed.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from dfir.pathsafe import long_path

PHASE_DIRS: dict[str, str] = {
    "identification": "1-identification",
    "preservation": "2-preservation",
    "examination": "3-examination",
    "analysis": "4-analysis",
    "reporting": "5-reporting",
}

FIELDS = ("seq", "action_id", "run_id", "ts_start", "ts_end", "duration_s", "phase", "kind", "actor",
          "action", "evidence_id", "tool", "tool_version", "command", "inputs", "outputs", "status",
          "message", "error", "details")

_FINISHED_KIND = {"step_started": "step_finished", "phase_started": "phase_finished"}
_CHUNK = 8 * 1024 * 1024
_INTERRUPTED_ERROR = "no finish record (process ended)"


@dataclass
class OutputFile:
    path: str
    folder: str
    file: str
    format: str
    size_bytes: int | None
    sha256: str | None
    rows: int | None = None
    undeclared: bool = False  # inventory fallback only: format guessed from the extension
    # the file keeps changing after this record (e.g. a log that is still being appended to),
    # so its size/sha256 describe it only as of this record
    point_in_time: bool = False
    # MD5 of the same single read as sha256 (older records have none)
    md5: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for flag in ("undeclared", "point_in_time"):
            if d.pop(flag):
                d[flag] = True
        return d


def describe_file(path: Path, format: str, rows: int | None = None) -> OutputFile:
    p = Path(path).resolve()
    size: int | None = None
    digest: str | None = None
    md5: str | None = None
    try:
        h = hashlib.sha256()
        m = hashlib.md5()
        lp = long_path(p)  # a file written past 260 characters must still be described
        with lp.open("rb") as fh:
            while True:
                chunk = fh.read(_CHUNK)
                if not chunk:
                    break
                h.update(chunk)
                m.update(chunk)
        size = lp.stat().st_size
        digest, md5 = h.hexdigest(), m.hexdigest()
    except OSError:
        size = digest = md5 = None
    return OutputFile(str(p), str(p.parent), p.name, format, size, digest, rows, md5=md5)


def output_dict(o: Any) -> dict[str, Any]:
    """Record form of one declared output. OutputFile and dict pass through; a Path/str is
    described (hashed) with format "unknown"; anything else becomes a bare path entry.
    Never raises (logging must not abort a run)."""
    try:
        if isinstance(o, OutputFile):
            return o.to_dict()
        if isinstance(o, dict):
            return dict(o)
        if isinstance(o, (str, os.PathLike)):
            return describe_file(Path(o), "unknown").to_dict()
    except Exception:  # noqa: BLE001
        pass
    return {"path": str(o), "folder": None, "file": None, "format": "unknown", "size_bytes": None,
            "sha256": None, "rows": None, "md5": None}


def _outputs(outputs: Any) -> list[dict[str, Any]]:
    try:
        return [output_dict(o) for o in outputs] if outputs else []
    except Exception:  # noqa: BLE001 - e.g. a non-iterable outputs argument
        return [output_dict(outputs)]


def declare_file(path: Path, format: str, rows: int | None = None) -> OutputFile:
    """An output declared by its writer, not yet hashed (the step process fills size/sha256)."""
    p = Path(path).resolve()
    return OutputFile(str(p), str(p.parent), p.name, format, None, None, rows)


def new_run_id(existing: set[str], *, now: datetime | None = None) -> str:
    base = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    if base not in existing:
        return base
    n = 2
    while f"{base}-{n}" in existing:
        n += 1
    return f"{base}-{n}"


def _ts(dt: datetime) -> str:
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_ts(s: str) -> datetime | None:
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _one_line(v: Any) -> str:
    return " ".join(str(v).splitlines()) if v is not None else "-"


def _fmt_dur(d: float | None) -> str:
    return "…" if d is None else f"{d:.3f}s"


def _indented(text: str) -> str:
    return "\n".join("    " + ln for ln in (text.splitlines() or [""]))


def _field(name: str, value: str) -> str:
    """Render ``    name: value``; continuation lines are indented 4 spaces."""
    lines = value.splitlines() or [""]
    out = [f"    {name}: {lines[0]}"]
    out.extend("    " + ln for ln in lines[1:])
    return "\n".join(out)


def _fmt_output(o: dict[str, Any]) -> str:
    size = "-" if o.get("size_bytes") is None else f"{o['size_bytes']} bytes"
    sha = o.get("sha256") or "-"
    rows = "-" if o.get("rows") is None else o["rows"]
    md5 = f" | md5 {o['md5']}" if o.get("md5") else ""
    return f"{o.get('path')} | {o.get('format')} | {size} | sha256 {sha}{md5} | rows {rows}"


def _fmt_input(i: Any) -> str:
    if isinstance(i, dict):
        parts = [str(i.get("path"))]
        if i.get("evidence_id"):
            parts.append(str(i["evidence_id"]))
        if i.get("sha256"):
            parts.append(f"sha256 {i['sha256']}")
        if i.get("md5"):
            parts.append(f"md5 {i['md5']}")
        return " | ".join(parts)
    return str(i)


def _block(rec: dict[str, Any], tail_text: str | None) -> str:
    who = _one_line(rec["actor"])
    if rec.get("tool_version"):
        who += " " + _one_line(rec["tool_version"])
    end = rec["ts_end"] or "…"
    head = (f"[{rec['ts_start']} → {end} | {_fmt_dur(rec['duration_s'])}] {rec['phase']} · {who} · "
            f"{_one_line(rec['action'])} · {_one_line(rec['evidence_id'] or '-')} · {rec['status']}")
    parts = [head]
    if rec.get("command"):
        cmd = rec["command"]
        parts.append(_field("command", subprocess.list2cmdline([str(c) for c in cmd]) if isinstance(cmd, (list, tuple)) else str(cmd)))
    if rec.get("inputs"):
        parts.append(_field("inputs", "\n".join(_fmt_input(i) for i in rec["inputs"])))
    if rec.get("outputs"):
        parts.append(_field("outputs", "\n".join(_fmt_output(o) for o in rec["outputs"])))
    if rec.get("message"):
        parts.append(_field("message", str(rec["message"])))
    if rec.get("error"):
        parts.append(_field("error", str(rec["error"])))
    if rec.get("details"):
        parts.append(_field("details", json.dumps(rec["details"], ensure_ascii=True, default=str)))
    if tail_text:
        parts.append("    tail:\n" + _indented(tail_text))
    return "\n".join(parts) + "\n"


class Action:
    """Handle for a started action; ``finish`` writes the matching end record."""

    def __init__(self, log: "ActivityLog", start: dict[str, Any], t0: datetime) -> None:
        self._log = log
        self._start = start
        self._end_seq: int | None = None
        self._t0 = t0
        self.action_id: int = start["seq"]
        self.seq: int = start["seq"]

    def finish(self, status: str, *, outputs: list[OutputFile] | None = None, error: str | None = None,
               message: str | None = None, details: dict | None = None, tail_text: str | None = None,
               tool: str | None = None, tool_version: str | None = None,
               command: list[str] | None = None) -> int:
        """``tool``/``tool_version``/``command`` override the start record's values when given
        (a step learns its real tool and command line only when it finishes)."""
        s = self._start
        t1 = _now()
        rec = {
            "action_id": self.action_id,
            "ts_start": s["ts_start"],
            "ts_end": _ts(t1),
            "duration_s": round((t1 - self._t0).total_seconds(), 3),
            "phase": s["phase"],
            "kind": _FINISHED_KIND.get(s["kind"], s["kind"]),
            "actor": s["actor"],
            "action": s["action"],
            "evidence_id": s["evidence_id"],
            "tool": s["tool"] if tool is None else tool,
            "tool_version": s["tool_version"] if tool_version is None else tool_version,
            "command": s["command"] if command is None else command,
            "inputs": s["inputs"],
            "outputs": _outputs(outputs),
            "status": status,
            "message": s["message"] if message is None else message,
            "error": error,
            "details": s["details"] if details is None else details,
        }
        with self._log._lock:
            if self._end_seq is not None:  # second finish is a no-op
                return self._end_seq
            self._end_seq = self._log._write(rec, tail_text)
            return self._end_seq


class ActivityLog:
    def __init__(self, case_dir: Path, run_id: str, *, on_error: Callable[[str], None] | None = None) -> None:
        self.case_dir = Path(case_dir)
        self.run_id = run_id
        self.failed = False
        self.last_seq = 0
        self._on_error = on_error or (lambda m: print(m, file=sys.stderr))
        self._lock = threading.RLock()
        self._started = _ts(_now())
        self._headed: set[str] = set()  # phases whose phase.log already has this run's header
        self.master_path = self.case_dir / "logs" / "activity.jsonl"
        self._recover()

    # -- paths -------------------------------------------------------------
    def phase_dir(self, phase: str) -> Path:
        d = self.case_dir / "logs" / PHASE_DIRS[phase]
        d.mkdir(parents=True, exist_ok=True)
        return d

    def tool_log_path(self, evidence_id: str, step_id: str) -> Path:
        d = self.phase_dir("examination") / "tools"
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{evidence_id}-{step_id}-{self.run_id}.log"

    def agent_log_path(self, agent: str) -> Path:
        d = self.phase_dir("analysis") / "agents"
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{agent}-{self.run_id}.log"

    # -- low level ---------------------------------------------------------
    def _fail(self, exc: BaseException) -> None:
        self.failed = True
        try:
            self._on_error(f"activity log write failed: {exc}")
        except Exception:  # noqa: BLE001 - logging must never abort a run
            pass

    def report_failure(self, exc: BaseException) -> None:
        """For callers whose own logging work (copying a log, hashing outputs) failed: report it
        like a failed log write (stderr + one limitation per run); never raises."""
        self._fail(exc)

    def _append(self, path: Path, line: str) -> None:
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())

    def _try(self, path: Path, line: str) -> None:
        try:
            self._append(path, line)
        except Exception as exc:  # noqa: BLE001
            self._fail(exc)

    def _ensure_newline(self, path: Path) -> None:
        """Terminate a truncated last line (crash mid-write) so the next record starts fresh."""
        try:
            if not path.exists() or path.stat().st_size == 0:
                return
            with open(path, "rb") as fh:
                fh.seek(-1, os.SEEK_END)
                last = fh.read(1)
            if last != b"\n":
                self._append(path, "\n")
        except Exception as exc:  # noqa: BLE001
            self._fail(exc)

    def _write(self, fields: dict[str, Any], tail_text: str | None = None, seq_is_action: bool = False) -> int:
        with self._lock:
            self.last_seq += 1
            seq = self.last_seq
            try:
                fields = dict(fields)
                rec = {"seq": seq, "action_id": fields.pop("action_id", seq) if not seq_is_action else seq}
                rec["run_id"] = self.run_id
                rec.update(fields)
                rec = {k: rec.get(k) for k in FIELDS}
            except Exception as exc:  # noqa: BLE001
                self._fail(exc)
                rec = {k: None for k in FIELDS}
                rec.update(seq=seq, action_id=seq, run_id=self.run_id, phase="system", kind="interrupted",
                           status="failed", error=f"activity record unusable: {exc}")
            try:
                line = json.dumps(rec, ensure_ascii=True, default=str) + "\n"
            except Exception as exc:  # noqa: BLE001 - e.g. circular details
                self._fail(exc)
                rec["details"] = None
                rec["error"] = f"{rec.get('error') or ''} [details not serialisable: {exc}]".strip()
                line = json.dumps(rec, ensure_ascii=True, default=str) + "\n"
            try:
                block = _block(rec, tail_text)
            except Exception as exc:  # noqa: BLE001
                self._fail(exc)
                block = (f"[{rec['ts_start']} → {rec['ts_end'] or '…'} | …] {rec['phase']} · "
                         f"{_one_line(rec['actor'])} · {_one_line(rec['action'])} · - · {rec['status']}\n"
                         f"    error: block unrenderable: {_one_line(exc)}\n")
            self._try(self.master_path, line)
            phase = rec["phase"]
            if phase in PHASE_DIRS:
                pdir = self.case_dir / "logs" / PHASE_DIRS[phase]
                if phase not in self._headed:  # each run's blocks sit under its own header
                    self._headed.add(phase)
                    self._try(pdir / "phase.log", f"===== run {self.run_id} started {self._started} =====\n")
                self._try(pdir / "phase.jsonl", line)
                self._try(pdir / "phase.log", block)
            return seq

    def _recover(self) -> None:
        # Single streaming pass: only max seq and the still-open start records are kept.
        open_starts: dict[int, dict[str, Any]] = {}
        try:
            if self.master_path.exists():
                with open(self.master_path, encoding="utf-8", errors="replace") as fh:
                    for ln in fh:
                        try:
                            r = json.loads(ln)
                        except ValueError:
                            continue
                        if not isinstance(r, dict) or not isinstance(r.get("seq"), int):
                            continue
                        self.last_seq = max(self.last_seq, r["seq"])
                        aid = r.get("action_id")
                        if aid != r["seq"]:
                            if isinstance(aid, int):  # a corrupt (list/dict) id must not raise
                                open_starts.pop(aid, None)
                        elif r.get("status") == "started":
                            open_starts[r["seq"]] = r
        except OSError as exc:
            self._fail(exc)
        # Terminate any truncated last line before the first write of this run.
        self._ensure_newline(self.master_path)
        for d in PHASE_DIRS.values():
            for name in ("phase.jsonl", "phase.log"):
                self._ensure_newline(self.case_dir / "logs" / d / name)
        # The run header is written lazily before this run's first block in each phase.log, so
        # interrupted blocks recovered below sit under this run's section (their records keep
        # the original run_id).
        for s in open_starts.values():
            t1 = _now()
            t0 = _parse_ts(s.get("ts_start") or "")
            rec = {k: s.get(k) for k in FIELDS if k != "seq"}
            rec.update(action_id=s["seq"], kind="interrupted", status="interrupted", ts_end=_ts(t1),
                       duration_s=round((t1 - t0).total_seconds(), 3) if t0 else None,
                       error=_INTERRUPTED_ERROR, outputs=[])
            self._write(rec)
    # -- public API --------------------------------------------------------
    def start(self, phase: str, kind: str, actor: str, action: str, *, evidence_id: str | None = None,
              tool: str = "", tool_version: str = "", command: list[str] | None = None,
              inputs: list[dict] | None = None, message: str = "", details: dict | None = None) -> Action:
        t0 = _now()
        rec = {
            "ts_start": _ts(t0), "ts_end": None, "duration_s": None, "phase": phase, "kind": kind,
            "actor": actor, "action": action, "evidence_id": evidence_id, "tool": tool,
            "tool_version": tool_version, "command": command, "inputs": inputs, "outputs": [],
            "status": "started", "message": message, "error": None, "details": details,
        }
        with self._lock:
            seq = self._write(rec, seq_is_action=True)
        snapshot = dict(rec, seq=seq)
        return Action(self, snapshot, t0)

    def event(self, phase: str, kind: str, actor: str, action: str, *, status: str = "done",
              evidence_id: str | None = None, tool: str = "", tool_version: str = "",
              command: list[str] | None = None, inputs: list[dict] | None = None,
              outputs: list[OutputFile] | None = None, message: str = "", error: str | None = None,
              details: dict | None = None, tail_text: str | None = None) -> int:
        ts = _ts(_now())
        rec = {
            "ts_start": ts, "ts_end": ts, "duration_s": 0, "phase": phase, "kind": kind, "actor": actor,
            "action": action, "evidence_id": evidence_id, "tool": tool, "tool_version": tool_version,
            "command": command, "inputs": inputs, "outputs": _outputs(outputs),
            "status": status, "message": message, "error": error, "details": details,
        }
        return self._write(rec, tail_text, seq_is_action=True)
