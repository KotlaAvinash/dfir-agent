from __future__ import annotations

import json
import os
import socket
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import psutil

from dfir.custody import Custody


LAYOUT = 2

LOCK_NAME = "run.lock"
_PID_TOLERANCE_S = 2.0   # process create_time may trail the lock's started_utc by this much
_TORN_LOCK_GRACE_S = 5.0  # an unreadable lock younger than this is still being written


def atomic_write_text(path: Path, text: str) -> None:
    """Write ``path`` atomically: tmp file in the same folder, fsync, then os.replace. On Windows the
    replace fails while another process has the target open for a moment (a reader of the step
    state, an antivirus scan): it is retried for about a second before the error is raised."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    for attempt in range(_REPLACE_TRIES):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == _REPLACE_TRIES - 1:
                raise
            time.sleep(0.05)


_REPLACE_TRIES = 20


class CaseBusy(RuntimeError):
    """Another live run holds the case lock; ``holder`` is its lock record."""

    def __init__(self, holder: dict):
        self.holder = holder
        super().__init__(f"case is being processed by PID {holder.get('pid')} "
                         f"since {holder.get('started_utc')}")


def _parse_utc(s) -> float | None:
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError):
        return None


def _holder_alive(rec: dict) -> bool:
    """True when the lock record names a running process (guards against PID reuse: the
    process must have started before the lock was written)."""
    try:
        if rec.get("host") != socket.gethostname():
            return False  # a folder copied from another machine: nothing here to wait for
        pid = int(rec["pid"])
        if not psutil.pid_exists(pid):
            return False
        started = _parse_utc(rec.get("started_utc"))
        if started is None:
            return False
        return psutil.Process(pid).create_time() <= started + _PID_TOLERANCE_S
    except psutil.NoSuchProcess:
        return False
    except (psutil.Error, KeyError, ValueError, TypeError):
        return False


class CaseLock:
    """One run at a time per case: ``_system/state/run.lock`` holds {pid, started_utc, run_id, host}.

    Use as a context manager, or ``acquire()`` / ``release()``. ``acquire`` raises ``CaseBusy`` when
    a live process holds the lock; a lock left by a dead process is taken over (``stale`` then holds
    the old record). ``CaseLock.holder(case_dir)`` reads the lock without touching it.
    """

    def __init__(self, case_dir: Path, run_id: str):
        self.case_dir = Path(case_dir)
        self.run_id = run_id
        self.path = self.case_dir / "_system" / "state" / LOCK_NAME
        self.stale: dict | None = None
        self._held = False

    @staticmethod
    def holder(case_dir: Path) -> dict | None:
        """The live holder's lock record, or None when the case is not locked by a live run."""
        rec = _read_lock(Path(case_dir) / "_system" / "state" / LOCK_NAME)
        return rec if rec and _holder_alive(rec) else None

    def _create(self) -> bool:
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            return False
        rec = {"pid": os.getpid(), "started_utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds")
               .replace("+00:00", "Z"), "run_id": self.run_id, "host": socket.gethostname()}
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(rec))
            fh.flush()
            os.fsync(fh.fileno())
        self._held = True
        return True

    def acquire(self) -> "CaseLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        for _ in range(3):
            if self._create():
                return self
            rec = _read_lock(self.path)
            if rec is None:
                try:
                    young = time.time() - self.path.stat().st_mtime < _TORN_LOCK_GRACE_S
                except OSError:
                    continue  # vanished: try to create it
                if young:
                    raise CaseBusy({"pid": "unknown", "started_utc": "unknown"})
            elif _holder_alive(rec):
                raise CaseBusy(rec)
            # stale: move it aside under a unique name; only one racer's rename can succeed
            aside = self.path.with_name(f"{LOCK_NAME}.stale-{os.getpid()}-{uuid.uuid4().hex[:8]}")
            try:
                os.replace(self.path, aside)
            except OSError:
                continue  # someone else took it over first: retry the create (loser gets CaseBusy)
            moved = _read_lock(aside)
            if moved != rec:  # we moved a lock another racer had just created: put it back
                try:
                    os.link(aside, self.path)
                except OSError:
                    pass
                _unlink(aside)
                raise CaseBusy(moved or {"pid": "unknown", "started_utc": "unknown"})
            _unlink(aside)
            self.stale = rec or {}
        raise CaseBusy(_read_lock(self.path) or {"pid": "unknown", "started_utc": "unknown"})

    def release(self) -> None:
        """Remove the lock if it is still ours (our pid and run id); never raises."""
        if not self._held:
            return
        self._held = False
        try:
            rec = _read_lock(self.path)
            if rec and rec.get("pid") == os.getpid() and rec.get("run_id") == self.run_id:
                self.path.unlink()
        except Exception:  # noqa: BLE001 - releasing must never mask the run's own outcome
            pass

    def __enter__(self) -> "CaseLock":
        return self.acquire()

    def __exit__(self, *exc) -> None:
        self.release()


def _read_lock(path: Path) -> dict | None:
    try:
        rec = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return rec if isinstance(rec, dict) else None


def _unlink(path: Path) -> None:
    try:
        Path(path).unlink()
    except OSError:
        pass


class LayoutError(ValueError):
    """The folder is not a layout-2 case folder."""


@dataclass(frozen=True)
class Case:
    """A case directory: cases/<case-id>/ with a fixed layout."""

    dir: Path

    @staticmethod
    def validate_id(root: Path, case_id: str) -> Path:
        """Return the case directory for ``case_id`` or raise ValueError if the id is unsafe.

        A case id is a single plain directory name that stays under ``root``.
        """
        def bad(why: str) -> ValueError:
            return ValueError(f"invalid case id {case_id!r}: {why}")

        if not isinstance(case_id, str) or not case_id.strip():
            raise bad("must not be empty")
        for ch in ("/", "\\", ":", "\x00"):
            if ch in case_id:
                raise bad(f"must not contain {ch!r}")
        if case_id.strip() in (".", ".."):
            raise bad("must not be '.' or '..'")
        if case_id != case_id.rstrip(" .") or case_id != case_id.lstrip(" "):
            raise bad("must not start with a space or end with a space or dot")
        if Path(case_id).is_absolute() or Path(case_id).drive or len(Path(case_id).parts) != 1:
            raise bad("must be a single directory name")
        root_r = Path(root).resolve()
        target = (root_r / case_id).resolve()
        if target.parent != root_r:
            raise bad(f"does not resolve directly under {root_r}")
        return root_r / case_id  # absolute: tool argv / cwd changes must not reinterpret it

    @classmethod
    def open(cls, root: Path, case_id: str) -> "Case":
        """Create the case layout if missing; idempotent. Raises ValueError for an unsafe case id."""
        return cls.at(cls.validate_id(root, case_id))

    @classmethod
    def at(cls, path: Path) -> "Case":
        """Open or create a layout-2 case at an absolute folder. Raises LayoutError for another layout."""
        case = cls(Path(path))
        if case.meta_path.is_file():
            try:
                layout = json.loads(case.meta_path.read_text(encoding="utf-8")).get("layout")
            except (OSError, ValueError, AttributeError):
                layout = None
            if layout != LAYOUT:
                raise LayoutError(f"{case.dir} is not a layout-{LAYOUT} case folder (case.json layout={layout!r})")
        for old in ("manifest.json", "case.duckdb"):
            if (case.dir / old).exists():
                raise LayoutError(f"{case.dir} is a layout-1 case folder ({old} at its top level)")
        for d in (case.dir, case.brief_dir, case.evidence_dir, case.extracted_dir, case.parsed_dir,
                  case.detections_dir, case.timeline_dir, case.analysis_dir, case.agents_dir,
                  case.reports_dir, case.interim_dir, case.report_dir, case.logs_dir,
                  case.system_dir, case.state_dir, case.work_dir):
            d.mkdir(parents=True, exist_ok=True)
        return case

    def _sub(self, *parts: str) -> Path:
        return self.dir.joinpath(*parts)

    brief_dir = property(lambda self: self._sub("00_brief"))
    brief_path = property(lambda self: self._sub("00_brief", "brief.md"))
    evidence_dir = property(lambda self: self._sub("01_evidence"))
    register_path = property(lambda self: self._sub("01_evidence", "evidence_register.csv"))
    custody_path = property(lambda self: self._sub("01_evidence", "custody.log"))
    extracted_dir = property(lambda self: self._sub("02_extracted"))
    parsed_dir = property(lambda self: self._sub("03_parsed"))
    detections_dir = property(lambda self: self._sub("04_detections"))
    timeline_dir = property(lambda self: self._sub("05_timeline"))
    analysis_dir = property(lambda self: self._sub("06_analysis"))
    agents_dir = property(lambda self: self._sub("06_analysis", "agents"))
    reports_dir = property(lambda self: self._sub("07_reports"))
    interim_dir = property(lambda self: self._sub("07_reports", "interim"))
    report_dir = property(lambda self: self._sub("07_reports", "final"))
    logs_dir = property(lambda self: self._sub("logs"))
    activity_path = property(lambda self: self._sub("logs", "activity.jsonl"))
    system_dir = property(lambda self: self._sub("_system"))
    db_path = property(lambda self: self._sub("_system", "case.duckdb"))
    manifest_path = property(lambda self: self._sub("_system", "manifest.json"))
    state_dir = property(lambda self: self._sub("_system", "state"))
    work_dir = property(lambda self: self._sub("_system", "work"))
    tmp_dir = property(lambda self: self._sub("_system", "tmp"))  # loader spill/spool scratch (not inventoried)
    readme_path = property(lambda self: self._sub("CASE_README.md"))
    questions_path = property(lambda self: self._sub("QUESTIONS.md"))
    meta_path = property(lambda self: self._sub("case.json"))

    def meta(self) -> dict:
        if not self.meta_path.is_file():
            return {}
        return json.loads(self.meta_path.read_text(encoding="utf-8"))

    def write_meta(self, meta: dict) -> None:
        """Write case.json atomically: temp file in the same dir, then os.replace."""
        atomic_write_text(self.meta_path, json.dumps(meta, indent=2, ensure_ascii=False))

    def set_brief(self, text: str) -> None:
        self.brief_dir.mkdir(parents=True, exist_ok=True)
        self.brief_path.write_text(text, encoding="utf-8")

    def brief(self) -> str:
        if not self.brief_path.exists():
            return ""
        return self.brief_path.read_text(encoding="utf-8")

    def load_state(self, name: str) -> dict:
        path = self.state_dir / f"{name}.json"
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def save_state(self, name: str, data: dict) -> None:
        """Write state/<name>.json atomically: temp file in the same dir, then os.replace."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        path = self.state_dir / f"{name}.json"
        atomic_write_text(path, json.dumps(data, indent=2, ensure_ascii=False))
