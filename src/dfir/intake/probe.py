"""Identification probe: open a disk image with dissect in a child process and read host/OS.

The open runs in a spawned child (same pattern as ``pipeline/runner._child``) so a hang or
crash inside dissect costs one probe, never the run. ``opener`` is a ``"module:function"``
name resolved inside the child (a spawn child does not see parent-side monkeypatches);
it defaults to :func:`_open_target`.
"""
from __future__ import annotations

import importlib
import multiprocessing as mp
import time
from dataclasses import dataclass, field
from pathlib import Path

from dfir.intake.manifest import EvidenceItem

DEFAULT_OPENER = "dfir.intake.probe:_open_target"


@dataclass
class ProbeResult:
    host: str | None
    os: str | None
    filesystems: list[str] = field(default_factory=list)
    error: str | None = None


def _open_target(path: str) -> tuple[str | None, str | None, list[str]]:
    """Open the image and return (host, os, filesystem types). Runs in the child process."""
    from dissect.target.target import Target

    from dfir.parsers.dissect_windows import _close_all

    holder: list = []
    try:
        target = Target.open(Path(path))
        holder.append(target)
        os_name = str(getattr(target, "os", "") or "") or None
        try:
            host = str(target.hostname or "") or None
        except Exception:  # noqa: BLE001
            host = None
        fs_types: list[str] = []
        try:
            for fs in target.filesystems:
                name = type(fs).__name__
                if name not in fs_types:
                    fs_types.append(name)
        except Exception:  # noqa: BLE001
            pass
        return host, os_name, fs_types
    finally:
        _close_all(holder)


def _child(conn, opener: str, path: str) -> None:
    try:
        module, _, func = opener.partition(":")
        host, os_name, fs = getattr(importlib.import_module(module), func)(path)
        conn.send(("ok", (host, os_name, list(fs))))
    except BaseException as e:  # noqa: BLE001
        conn.send(("err", f"{type(e).__name__}: {e}"))
    finally:
        conn.close()


def _failed(reason: str) -> ProbeResult:
    return ProbeResult(None, None, [], reason)


def probe_disk(item: EvidenceItem, timeout_s: int, opener: str = DEFAULT_OPENER) -> ProbeResult:
    """Identify host/OS of a disk image. Never raises; failures come back in ``error``."""
    proc = None
    parent = None
    try:
        ctx = mp.get_context("spawn")
        parent, child = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=_child, args=(child, opener, str(item.path)), daemon=True)
        proc.start()
        child.close()
        deadline = time.monotonic() + timeout_s
        msg = None
        while True:
            if parent.poll(0.05):
                try:
                    msg = parent.recv()
                except EOFError:
                    msg = None
                break
            if not proc.is_alive():
                if parent.poll(0):
                    try:
                        msg = parent.recv()
                    except EOFError:
                        msg = None
                break
            if time.monotonic() >= deadline:
                return _failed(f"probe timed out after {timeout_s}s")
        if msg is None:
            return _failed(f"probe process died (exit code {proc.exitcode})")
        kind, payload = msg
        if kind == "ok":
            host, os_name, fs = payload
            return ProbeResult(host, os_name, list(fs), None)
        return _failed(str(payload))
    except Exception as e:  # noqa: BLE001
        return _failed(f"{type(e).__name__}: {e}")
    finally:
        if proc is not None:
            try:
                if proc.is_alive():
                    proc.terminate()
                    proc.join(2)
                    if proc.is_alive():
                        proc.kill()
                proc.join(2)
            except Exception:  # noqa: BLE001
                pass
        if parent is not None:
            try:
                parent.close()
            except Exception:  # noqa: BLE001
                pass
