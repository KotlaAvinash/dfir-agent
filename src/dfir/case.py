from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from dfir.custody import Custody


LAYOUT = 2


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
    readme_path = property(lambda self: self._sub("CASE_README.md"))
    questions_path = property(lambda self: self._sub("QUESTIONS.md"))
    meta_path = property(lambda self: self._sub("case.json"))

    def meta(self) -> dict:
        if not self.meta_path.is_file():
            return {}
        return json.loads(self.meta_path.read_text(encoding="utf-8"))

    def write_meta(self, meta: dict) -> None:
        """Write case.json atomically: temp file in the same dir, then os.replace."""
        tmp = self.meta_path.with_name(self.meta_path.name + ".tmp")
        tmp.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.meta_path)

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
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
