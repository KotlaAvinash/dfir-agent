from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

# Each line carries ``prev_sha256``: the SHA-256 (hex) of the previous line's
# bytes as stored on disk (UTF-8, WITHOUT the trailing line terminator). The first
# line of a log uses ZERO_HASH. Lines are always written with a bare "\n".
ZERO_HASH = "0" * 64
_LOCK = threading.Lock()  # process-local; only the run process writes custody
_TAIL_CHUNK = 8192


def _strip_eol(line: bytes) -> bytes:
    if line.endswith(b"\n"):
        line = line[:-1]
    if line.endswith(b"\r"):
        line = line[:-1]
    return line


def _last_line(path: Path) -> bytes | None:
    """Last non-empty line (no terminator), read by seeking back from the end."""
    if not path.exists():
        return None
    with path.open("rb") as f:
        end = f.seek(0, os.SEEK_END)
        pos = end
        buf = b""
        while pos > 0:
            step = min(_TAIL_CHUNK, pos)
            pos -= step
            f.seek(pos)
            buf = f.read(step) + buf
            stripped = buf.rstrip(b"\r\n")
            if b"\n" in stripped:
                return _strip_eol(stripped.rsplit(b"\n", 1)[1])
        stripped = buf.rstrip(b"\r\n")
        return _strip_eol(stripped) if stripped else None


def _ends_with_newline(path: Path) -> bool:
    with path.open("rb") as f:
        if f.seek(0, os.SEEK_END) == 0:
            return True
        f.seek(-1, os.SEEK_END)
        return f.read(1) == b"\n"


class Custody:
    """Append-only, hash-chained, fsynced JSON-lines chain-of-custody log."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def record(
        self,
        action: str,
        *,
        tool: str = "",
        tool_version: str = "",
        args: list[str] | None = None,
        input_sha256: str = "",
        outputs: list[str] | None = None,
        **extra,
    ) -> None:
        """Append one record. ``extra`` keyword fields (e.g. evidence_id, command,
        started_utc, finished_utc, sha256, md5) are stored alongside the core fields."""
        entry = {
            "ts_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "action": action,
            "tool": tool,
            "tool_version": tool_version,
            "args": list(args or []),
            "input_sha256": input_sha256,
            "outputs": list(outputs or []),
        }
        for k, v in extra.items():
            if k not in entry:
                entry[k] = v
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with _LOCK:
            prev = _last_line(self.path)
            entry["prev_sha256"] = hashlib.sha256(prev).hexdigest() if prev is not None else ZERO_HASH
            data = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
            with self.path.open("ab") as f:
                if prev is not None and not _ends_with_newline(self.path):
                    # crash left a partial line: keep it standing alone, chain to its bytes
                    data = b"\n" + data
                f.write(data)
                f.flush()
                os.fsync(f.fileno())


@dataclass
class CustodyCheck:
    ok: bool
    lines: int
    first_bad_line: int | None  # 1-based
    reason: str
    chained: bool = False  # True if at least one line carries prev_sha256


def verify_custody(path: Path) -> CustodyCheck:
    """Verify the hash chain.

    Blank lines are skipped (and not hashed), matching how the writer finds the previous line.

    Lines without ``prev_sha256`` are legacy and accepted only as a prefix before
    the first chained line. ``chained`` distinguishes a verified chain from a fully
    legacy (unchained) log, which is ``ok`` but proves nothing.

    The scan does NOT stop at the first problem: ``first_bad_line``/``reason`` describe
    the first one, but every later link is still checked against the stored bytes of
    its predecessor (so a crash-truncated line, which stands alone after the next
    record, costs one bad line and the rest of the chain still verifies).

    Known limitation: modifying, deleting or truncating only the final line (or the
    whole tail) is undetectable, since no later line commits to it. Closing that needs
    an external anchor (Plan H2 adds an end-of-run anchor).
    """
    path = Path(path)
    if not path.exists():
        return CustodyCheck(True, 0, None, "no custody log")
    prev_hash = ZERO_HASH
    chained = False
    n = 0
    bad: tuple[int, str] | None = None
    with path.open("rb") as f:
        for raw in f:
            n += 1
            line = _strip_eol(raw)
            if not line:
                continue  # blank lines are ignored here exactly as the writer's _last_line ignores them
            problem = None
            try:
                obj = json.loads(line.decode("utf-8"))
                if not isinstance(obj, dict):
                    problem = "line is not a JSON object"
            except (ValueError, UnicodeDecodeError):
                obj = None
                problem = "line is not valid JSON"
            if isinstance(obj, dict):
                if "prev_sha256" in obj:
                    chained = True
                    if obj["prev_sha256"] != prev_hash:
                        problem = problem or "prev_sha256 does not match previous line (modified, deleted or reordered)"
                elif chained:
                    problem = problem or "unchained line after chained lines"
            if problem and bad is None:
                bad = (n, problem)
            prev_hash = hashlib.sha256(line).hexdigest()
    if bad:
        return CustodyCheck(False, n, bad[0], bad[1], chained)
    return CustodyCheck(True, n, None, "ok" if chained or n == 0 else "legacy log (no chain)", chained)
