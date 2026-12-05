"""Evidence labels: ``<prefix><nnn>_<name>``, unique case-insensitively, never changed once set."""
from __future__ import annotations

import re

from dfir.intake.manifest import DISK_KINDS, EvidenceItem, Manifest

_PREFIX = {"memory": "M", "pcap": "N", "network": "N", "log_source": "L",
           "evtx": "L", "text_log": "L", "cloudtrail_json": "L", "registry_hive": "L",
           "imaging_log": "X", "ftk_listing": "X", "text_document": "X"}
_BAD = re.compile(r"[^A-Za-z0-9._-]")
_RUNS = re.compile(r"-{2,}")
MAX_NAME = 40


def _sanitise(name: str) -> str:
    s = _RUNS.sub("-", _BAD.sub("-", name)).strip("-._")
    return s[:MAX_NAME].strip("-._") or "item"


def make_label(item: EvidenceItem, taken: set[str]) -> str:
    prefix = "E" if item.kind in DISK_KINDS else "L" if item.source_key else _PREFIX.get(item.kind, "X")
    digits = item.evidence_id[1:] if item.evidence_id[1:].isdigit() else item.evidence_id
    if item.source_key:
        # log source: the winning profile at first intake, else (unknown) the source folder name
        if item.log_type and item.log_status in ("identified", "tentative"):
            raw = item.log_type.replace("_", "-")
        else:
            raw = item.path.name if item.path.is_dir() else item.path.stem
    else:
        raw = item.host if item.kind in DISK_KINDS and item.host else item.path.stem
    name = _sanitise(raw)
    # names are unique across the case (E001_WS01, E002_WS01-2), not just the full label
    names = {t.partition("_")[2] for t in taken}
    cand, n = name, 1
    while cand.lower() in names:
        n += 1
        suffix = f"-{n}"
        cand = name[:MAX_NAME - len(suffix)].rstrip("-._") + suffix
    label = f"{prefix}{digits}_{cand}"
    taken.add(label.lower())
    return label


def assign_labels(manifest: Manifest) -> None:
    taken = {i.label.lower() for i in manifest.items if i.label}
    for it in sorted(manifest.items, key=lambda i: i.evidence_id):
        if it.label is None:
            it.label = make_label(it, taken)
