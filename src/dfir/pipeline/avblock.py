"""Antivirus blocks on files the pipeline reads back: one shared check.

On Windows, a file that real-time protection blocked or quarantined fails to open or read with
``ERROR_VIRUS_INFECTED`` (225) or ``ERROR_VIRUS_DELETED`` (226). Python keeps that code in
``OSError.winerror`` only when the Win32 API raised it (``os.stat``, ``_winapi``); ``open()`` goes
through the C runtime, which turns it into a bare ``[Errno 22] Invalid argument`` with no winerror
(benchmark 2, B1: "could not read hayabusa CSV: [Errno 22] Invalid argument"). For that case the
file is probed once with the Win32 API to get the real code.

Parsers that read their tool's output (or a log member) call ``av_blocked`` on a read error; a
blocked file gets ``quarantine_note`` and is listed in ``StepOutput.blocked`` so the runner runs
the step again next time. ``is_removed`` is the runner's check of a declared output after the step.
"""
from __future__ import annotations

import errno
import os

AV_WINERRORS = frozenset({225, 226})  # ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED

QUARANTINE_NOTE = ("{file} was removed or blocked after it was written — antivirus quarantine likely; "
                   "add Defender exclusions for the case folder and tools (see README)")


def quarantine_note(file) -> str:
    """The antivirus limitation text for ``file`` (a file name)."""
    return QUARANTINE_NOTE.format(file=file)


def _probe_winerror(path) -> int | None:
    """The Win32 error opening ``path`` for reading gives (None: it opens, or not Windows)."""
    if os.name != "nt":
        return None
    try:
        import _winapi
    except ImportError:  # pragma: no cover - always present on Windows CPython
        return None
    try:
        h = _winapi.CreateFile(os.fspath(path), 0x80000000,  # GENERIC_READ
                               0x7, 0, 3, 0x80, 0)  # share all, OPEN_EXISTING, NORMAL
    except OSError as e:
        return getattr(e, "winerror", None)
    except Exception:  # noqa: BLE001 - a probe never raises
        return None
    try:
        _winapi.CloseHandle(h)
    except Exception:  # noqa: BLE001
        pass
    return None


def av_blocked(exc: BaseException | None, path=None) -> bool:
    """True when ``exc`` (from opening or reading ``path``) means antivirus blocked the file.
    Never raises."""
    try:
        while exc is not None and not isinstance(exc, OSError):  # e.g. wrapped by a reader
            exc = exc.__cause__ or exc.__context__
        if exc is None:
            return False
        if getattr(exc, "winerror", None) in AV_WINERRORS:
            return True
        if exc.errno == errno.EINVAL and getattr(exc, "winerror", None) is None:
            target = path if path is not None else exc.filename
            return target is not None and _probe_winerror(target) in AV_WINERRORS
        return False
    except Exception:  # noqa: BLE001
        return False


def is_removed(path: str, size: int) -> bool:
    """True when the file is gone, unreadable (antivirus block included: ``av_blocked``) or no
    longer the size it was written with. Existence + size + a 1-byte read only: large files are
    never re-hashed."""
    try:
        if os.stat(path).st_size != size:
            return True
        with open(path, "rb") as fh:
            fh.read(1)
        return False
    except OSError:  # gone, blocked by antivirus (av_blocked) or otherwise unreadable
        return True
