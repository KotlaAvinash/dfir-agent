from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


class Custody:
    """Append-only JSON-lines chain-of-custody log."""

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
    ) -> None:
        entry = {
            "ts_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "action": action,
            "tool": tool,
            "tool_version": tool_version,
            "args": list(args or []),
            "input_sha256": input_sha256,
            "outputs": list(outputs or []),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
