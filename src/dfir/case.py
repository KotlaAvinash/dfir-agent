from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from dfir.custody import Custody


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
        case = cls(cls.validate_id(root, case_id))
        for d in (case.dir, case.work_dir, case.state_dir, case.agents_dir, case.report_dir):
            d.mkdir(parents=True, exist_ok=True)
        return case

    @property
    def work_dir(self) -> Path:
        return self.dir / "work"

    @property
    def state_dir(self) -> Path:
        return self.dir / "state"

    @property
    def agents_dir(self) -> Path:
        return self.dir / "agents"

    @property
    def report_dir(self) -> Path:
        return self.dir / "report"

    @property
    def db_path(self) -> Path:
        return self.dir / "case.duckdb"

    @property
    def manifest_path(self) -> Path:
        return self.dir / "manifest.json"

    @property
    def brief_path(self) -> Path:
        return self.dir / "brief.md"

    @property
    def custody_path(self) -> Path:
        return self.dir / "custody.log"

    def set_brief(self, text: str) -> None:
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
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
