"""Open a case file in an allowlisted EZ GUI tool (Timeline Explorer, Registry Explorer ...) on the
analyst's desktop. The tool must be a ``kind: gui`` EZ entry of the built-in catalog, the file must
lie in the case folder (not under _system or logs, no link or junction on the way) and its name must
match the tool's ``gui_opens`` patterns. The exe comes from ``tool_status`` (installed, verified).
The process is started detached, argv as a list (never a shell), with no handles inherited.
"""
from __future__ import annotations

import fnmatch
import os
import subprocess
from pathlib import Path

from dfir.agents.tool_run import OPEN_ROOTS_EXCLUDED, resolve_case_input
from dfir.eztools.catalog import gui_tools
from dfir.toolreg.status import tool_status


# GUI tools that render documents never open files from these folders: they hold the attacker's
# files (images, extracted documents), and rendering one would execute its active content on the
# analyst's machine. Analysis outputs (03_parsed, 04_detections, 06_analysis, 07_report) are fine.
_NOT_FROM = {"ezviewer": ("01_evidence", "02_extracted")}


class OpenError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def is_windows() -> bool:
    return os.name == "nt"


def _popen(exe: Path, path: Path) -> None:
    flags = 0
    if os.name == "nt":
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen([str(exe), str(path)], cwd=str(Path(exe).parent), stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
                     creationflags=flags, shell=False)


def _excluded(reason: str) -> bool:
    return any(reason.casefold() == f"{x} is not allowed".casefold() for x in OPEN_ROOTS_EXCLUDED)


def open_in(case_dir: Path, tool, rel, settings, launcher=_popen) -> None:
    """Launch ``tool`` on the case file ``rel``. Raises OpenError(status, detail): 400 bad path,
    403 tool not allowed / file type / excluded folder, 404 no such file, 409 tool unavailable or
    failed to start, 501 not Windows."""
    if not isinstance(tool, str) or not isinstance(rel, str):
        raise OpenError(400, "tool and path must be text")
    gui = {t.name: t for t in gui_tools()}.get(tool)
    if gui is None:
        raise OpenError(403, f"{tool!r} is not an allowed GUI tool")
    try:
        target = resolve_case_input(case_dir, rel, allowed=None, excluded=OPEN_ROOTS_EXCLUDED)
    except ValueError as e:
        reason = str(e)
        if reason == "input path does not exist":
            raise OpenError(404, "file not found") from None
        raise OpenError(403 if _excluded(reason) else 400, reason) from None
    if not target.is_file():
        raise OpenError(400, "the path is not a file")
    try:
        top = target.resolve().relative_to(Path(case_dir).resolve()).parts[0].casefold()
    except (ValueError, IndexError, OSError):
        top = ""
    if top in {x.casefold() for x in _NOT_FROM.get(tool.casefold(), ())}:
        raise OpenError(403, f"{tool} only opens analysis outputs, not files under {top}: "
                             f"an attacker's document would be rendered on this machine")
    name = target.name.lower()
    if not any(fnmatch.fnmatchcase(name, pat.lower()) for pat in gui.gui_opens):
        raise OpenError(403, f"{tool} does not open {target.suffix or 'this'} files")
    if not is_windows():
        raise OpenError(501, f"{tool} is a Windows tool")
    st = tool_status(tool, settings)
    if not st.available or st.exe is None:
        raise OpenError(409, f"{tool} is unavailable: {st.detail or st.reason}")
    try:
        launcher(Path(st.exe), target)
    except OSError as e:
        raise OpenError(409, f"{tool} could not be started: {type(e).__name__}") from None
