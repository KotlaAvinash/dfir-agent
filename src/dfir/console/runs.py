"""Start and stop `dfir run` as a detached child process, on behalf of the console.

The console never writes inside a case folder: brief temp files, run logs and the
launcher's armed/stop control files all live under the runtime dir.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

try:  # CaseLock only exists on branch plan-h2-hardening
    from dfir.case import CaseLock
except ImportError:  # pragma: no cover - depends on branch
    CaseLock = None

RUNTIME_DIR = Path(tempfile.gettempdir()) / "dfir-console"
MAX_RUNS = 2
PRUNE_AGE_S = 7 * 86400
_PRUNE_GLOBS = ("brief-*", "run-*")


def case_key(case_dir) -> str:
    resolved = os.path.normcase(str(Path(case_dir).resolve()))
    return hashlib.sha256(resolved.encode()).hexdigest()[:16]


def control_dir(runtime_dir, case_dir, pid: int) -> Path:
    return Path(runtime_dir) / f"{case_key(case_dir)}-{pid}"


def _pid_alive(pid: int) -> bool:
    """Liveness probe. Never os.kill(pid, 0): on Windows that terminates the process."""
    if os.name == "nt":
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.OpenProcess.restype = ctypes.c_void_p
        h = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            code = ctypes.c_ulong()
            if not k32.GetExitCodeProcess(ctypes.c_void_p(h), ctypes.byref(code)):
                return True
            return code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(ctypes.c_void_p(h))
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def lock_supported() -> bool:
    return CaseLock is not None


def lock_holder(case_dir) -> dict | None:
    if CaseLock is None:
        return None
    return CaseLock.holder(Path(case_dir))


class StartError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


class RunManager:
    def __init__(self, *, runtime_dir=RUNTIME_DIR, config: Path | None = None,
                 max_runs: int = MAX_RUNS, python: str = sys.executable,
                 target: str = "dfir.cli:app", wait_s: float = 3.0,
                 holder=lock_holder):
        self.runtime_dir = Path(runtime_dir)
        self.config = config
        self.max_runs = max_runs
        self.python = python
        self.target = target
        self.wait_s = wait_s
        self.holder = holder
        self._procs: dict[str, subprocess.Popen] = {}
        self._briefs: dict[str, Path] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()
        self.prune()

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _reg_key(case_dir) -> str:
        return os.path.normcase(str(Path(case_dir).resolve()))

    def _case_lock(self, key: str) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(key, threading.Lock())

    def prune(self, max_age_s: float = PRUNE_AGE_S) -> None:
        """Delete brief-* and run-* files older than ``max_age_s`` from the runtime dir.

        Only plain files with those prefixes; launcher control dirs (``<case key>-<pid>``) are
        never touched here.
        """
        cutoff = time.time() - max_age_s
        for pattern in _PRUNE_GLOBS:
            try:
                found = list(self.runtime_dir.glob(pattern))
            except OSError:
                continue
            for p in found:
                try:
                    if p.is_file() and not p.is_symlink() and p.stat().st_mtime < cutoff:
                        p.unlink()
                except OSError:
                    pass

    def _reap(self) -> None:
        """Forget children that have exited and delete their brief files. Call with the guard held."""
        for key, p in list(self._procs.items()):
            if p.poll() is not None:
                del self._procs[key]
                self._drop_brief(key)

    def _drop_brief(self, key: str) -> None:
        brief = self._briefs.pop(key, None)
        if brief is not None:
            try:
                brief.unlink()
            except OSError:
                pass

    def running_count(self) -> int:
        with self._guard:
            self._reap()
            return len(self._procs)

    def live(self, case_dir) -> dict | None:
        rec = self.holder(Path(case_dir))
        if rec:
            return rec
        with self._guard:
            self._reap()
            p = self._procs.get(self._reg_key(case_dir))
        if p is not None:
            return {"pid": p.pid, "run_id": None}
        return None

    # -- start / stop ------------------------------------------------------
    def start(self, case_dir: Path, case_id: str, evidence: list[Path], brief: str) -> str | None:
        case_dir = Path(case_dir)
        if any("\x00" in str(x) for x in (case_dir, case_id, *evidence)):
            raise StartError(400, "invalid path")
        key = self._reg_key(case_dir)
        with self._case_lock(key):
            if self.live(case_dir):
                raise StartError(409, "case is busy: a run is in progress")
            if self.running_count() >= self.max_runs:
                raise StartError(
                    409, f"{self.max_runs} runs are already in progress (limit {self.max_runs})")
            self.runtime_dir.mkdir(parents=True, exist_ok=True)
            self.prune()
            ck = case_key(case_dir)
            stamp = time.time_ns()
            brief_file = None
            if brief:
                brief_file = self.runtime_dir / f"brief-{ck}-{stamp}.md"
                brief_file.write_text(brief, encoding="utf-8")
            log_path = self.runtime_dir / f"run-{ck}-{stamp}.log"
            cmd = [
                self.python, "-m", "dfir.console.launch",
                "--runtime-dir", str(self.runtime_dir),
                "--case-dir", str(case_dir),
                "--target", self.target,
                "--", "run",
                "--case-dir", str(case_dir), "--case", case_id,
                *(["--brief", str(brief_file)] if brief_file else []),
                *(["--config", str(self.config)] if self.config else []),
                "--", *map(str, evidence),  # after `--`: a leading "-" is never an option
            ]
            kwargs: dict = {}
            if os.name == "nt":
                kwargs["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP
                                           | subprocess.CREATE_NO_WINDOW)
            else:
                kwargs["start_new_session"] = True
            with open(log_path, "wb") as log:
                try:
                    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log,
                                            stderr=subprocess.STDOUT,
                                            cwd=str(self.runtime_dir), **kwargs)
                except OSError as exc:
                    if brief_file is not None:
                        brief_file.unlink(missing_ok=True)
                    raise StartError(500, f"could not start run: {exc}") from exc
            with self._guard:
                self._procs[key] = proc
                if brief_file is not None:
                    self._briefs[key] = brief_file

            deadline = time.monotonic() + self.wait_s
            while True:
                rc = proc.poll()
                if rc is not None:
                    with self._guard:
                        self._reap()
                    if rc == 0:  # finished within the wait: a success, not a start failure
                        return None
                    raise self._failure(log_path, rc)
                rec = self.holder(case_dir)
                if rec and rec.get("pid") in ({proc.pid} | self._launcher_pids(case_dir, proc.pid)):
                    return rec.get("run_id")
                if time.monotonic() >= deadline:
                    return None
                time.sleep(0.05)

    @staticmethod
    def _failure(log_path: Path, rc: int) -> StartError:
        try:
            text = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
        except OSError:
            text = ""
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        detail = lines[-1] if lines else f"run exited with code {rc}"
        if "being processed" in text or "busy" in text:
            status = 409
        elif rc == 2:
            status = 400
        else:
            status = 500
        return StartError(status, detail)

    def _launcher_pids(self, case_dir, proc_pid: int) -> set[int]:
        """Launcher pids armed for this case that belong to Popen pid `proc_pid`.

        On Windows a venv python.exe is a trampoline, so the launcher may be a child
        of the Popen process (ppid == proc_pid). Stale armed dirs (launcher hard-killed)
        that match neither and whose process is dead are removed.
        """
        pids = set()
        for a in self.runtime_dir.glob(f"{case_key(case_dir)}-*/armed"):
            try:
                info = json.loads(a.read_text(encoding="utf-8"))
                pid, ppid = int(info["pid"]), int(info.get("ppid", -1))
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if pid == proc_pid or ppid == proc_pid:
                pids.add(pid)
            elif not _pid_alive(pid):
                shutil.rmtree(a.parent, ignore_errors=True)
        return pids

    def stop(self, case_dir) -> None:
        rec = self.live(case_dir)
        if not rec:
            raise StartError(409, "no run in progress")
        pid = rec["pid"]
        if rec.get("run_id") is None:  # registry-derived record: pid may be a trampoline
            launchers = self._launcher_pids(case_dir, pid)
            if pid not in launchers and len(launchers) == 1:
                pid = next(iter(launchers))
        d = control_dir(self.runtime_dir, case_dir, pid)
        if not (d / "armed").exists():
            raise StartError(
                409, "this run was not started from the console; "
                     "stop it where it was started (Ctrl+C)")
        (d / "stop").write_bytes(b"")
