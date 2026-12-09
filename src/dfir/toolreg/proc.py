"""Run one external tool: argv list (never a shell string), no stdin, stdout to a file, stderr
appended to a log, a timeout that kills the whole process tree. Never raises."""
from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import psutil


@dataclass
class ToolRun:
    returncode: int | None
    timed_out: bool
    duration_s: float
    error: str | None


# environment variables the child never inherits: capa/FLOSS save a vivisect workspace (a .viv file)
# next to the sample when this is set, which would write into the evidence folder
_DROPPED_ENV = frozenset({"CAPA_SAVE_WORKSPACE"})


def child_env() -> dict[str, str]:
    """This process's environment without ``_DROPPED_ENV`` (names compared case-insensitively)."""
    return {k: v for k, v in os.environ.items() if k.upper() not in _DROPPED_ENV}


def _creationflags() -> int:
    if os.name != "nt":
        return 0
    return subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW


def kill_tree(proc: subprocess.Popen) -> None:
    """Kill a process and every descendant (children first, collected before the parent dies,
    since afterwards they are re-parented and cannot be found). Never raises."""
    try:
        kids = psutil.Process(proc.pid).children(recursive=True)
    except (psutil.Error, OSError, ValueError):
        kids = []
    for k in kids:
        try:
            k.kill()
        except (psutil.Error, OSError):
            pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=10)
    except (subprocess.TimeoutExpired, OSError):
        pass
    try:
        psutil.wait_procs(kids, timeout=5)
    except (psutil.Error, OSError):
        pass


def run_tool(argv: list[str], *, cwd: Path, log_path: Path, timeout_s: float | None,
             stdout_path: Path | None = None) -> ToolRun:
    """Run `argv` in `cwd`. stdout goes to `stdout_path` (overwritten) or the log; stderr is
    appended to `log_path`. On timeout the process tree is killed and `timed_out` is set."""
    start = time.monotonic()

    def took() -> float:
        return round(time.monotonic() - start, 3)

    try:
        log_path = Path(log_path)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "ab") as log:
            out = open(stdout_path, "wb") if stdout_path is not None else None
            try:
                kwargs = {"creationflags": _creationflags()} if os.name == "nt" else {"start_new_session": True}
                proc = subprocess.Popen([str(a) for a in argv], cwd=str(cwd), shell=False,
                                        stdin=subprocess.DEVNULL, stdout=out if out is not None else log,
                                        stderr=log, env=child_env(), **kwargs)
                try:
                    rc = proc.wait(timeout=timeout_s)
                except subprocess.TimeoutExpired:
                    kill_tree(proc)
                    return ToolRun(proc.returncode, True, took(), f"timed out after {timeout_s}s")
                return ToolRun(rc, False, took(), None)
            finally:
                if out is not None:
                    out.close()
    except Exception as e:  # noqa: BLE001 - a tool that cannot start is a result, not a crash
        return ToolRun(None, False, took(), f"{type(e).__name__}: {e}")
