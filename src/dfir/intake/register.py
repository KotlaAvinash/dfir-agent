"""01_evidence/evidence_register.csv: one row per evidence item, rewritten atomically."""
from __future__ import annotations

import csv
import os

from dfir.activity import OutputFile, describe_file
from dfir.case import Case
from dfir.intake.manifest import Manifest
from dfir.report.markdown import _csv_safe

REGISTER_COLUMNS = ["evidence_id", "label", "host", "os", "kind", "log_type", "original_path",
                    "segments", "size_bytes", "sha256", "md5", "acquisition_sha256",
                    "acquisition_match", "status", "notes"]


def write_register(case: Case, manifest: Manifest) -> OutputFile:
    case.evidence_dir.mkdir(parents=True, exist_ok=True)
    final = case.register_path
    tmp = final.with_name(final.name + ".tmp")
    try:
        with open(tmp, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(REGISTER_COLUMNS)
            for i in manifest.items:
                row = [i.evidence_id, i.label or "", i.host or "", i.os or "", i.kind, "",
                       str(i.path), "; ".join(str(s) for s in i.segments), i.size,
                       i.sha256 or "", i.md5 or "", "", "", i.status, "; ".join(i.notes)]
                w.writerow([_csv_safe(c) for c in row])
        os.replace(tmp, final)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    return describe_file(final, "csv", rows=len(manifest.items))
