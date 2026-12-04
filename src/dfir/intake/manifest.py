"""Evidence manifest: stable IDs, EWF segment grouping, playbook assignment."""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from dfir.intake.identify import Identification, identify

DISK_KINDS = {"ewf", "raw_disk", "vmdk", "vhd", "vhdx"}
_SEG_EXT = re.compile(r"^\.(e|ex)([0-9a-z]{2})$", re.IGNORECASE)


@dataclass
class EvidenceItem:
    evidence_id: str
    path: Path
    segments: list[Path] = field(default_factory=list)
    kind: str = "unknown"
    encrypted: bool = False
    size: int = 0
    sha256: str | None = None
    md5: str | None = None
    playbook: str | None = None
    status: str = "pending"  # pending | unsupported | encrypted
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["path"] = str(self.path)
        d["segments"] = [str(s) for s in self.segments]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "EvidenceItem":
        d = dict(d)
        d["path"] = Path(d["path"])
        d["segments"] = [Path(s) for s in d.get("segments", [])]
        return cls(**d)


class Manifest:
    def __init__(self, items: list[EvidenceItem] | None = None):
        self.items: list[EvidenceItem] = items if items is not None else []

    def get(self, evidence_id: str) -> EvidenceItem:
        for i in self.items:
            if i.evidence_id == evidence_id:
                return i
        raise KeyError(evidence_id)

    def save(self, path: Path) -> None:
        data = {"items": [i.to_dict() for i in self.items]}
        Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "Manifest":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls([EvidenceItem.from_dict(d) for d in data["items"]])


def _walk(inputs: list[Path]) -> list[Path]:
    """Regular files under inputs, sorted, never following symlinks."""
    seen: set[Path] = set()
    out: list[Path] = []

    def add(p: Path) -> None:
        r = p.resolve()
        if r not in seen:
            seen.add(r)
            out.append(r)

    for inp in inputs:
        inp = Path(inp)
        if inp.is_dir():
            root = inp.resolve()
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = sorted(
                    d for d in dirnames if not (Path(dirpath) / d).is_symlink()
                )
                for name in sorted(filenames):
                    p = Path(dirpath) / name
                    if p.is_symlink() or not p.is_file():
                        continue
                    add(p)
        elif inp.is_file():
            add(inp)
    return out


def _seg_key(p: Path) -> str:
    return p.suffix.lower()  # digits sort before letters: e02 < e10 < eaa


def _same_set(item: Path, seg: Path) -> bool:
    if item.parent != seg.parent or item.stem.lower() != seg.stem.lower():
        return False
    m1, m2 = _SEG_EXT.match(item.suffix), _SEG_EXT.match(seg.suffix)
    return bool(m1 and m2 and m1.group(1).lower() == m2.group(1).lower())


def _safe_identify(p: Path) -> Identification:
    try:
        return identify(p)
    except Exception as e:  # noqa: BLE001  (incl. MemoryError / RecursionError)
        return Identification("unknown", False, [f"identification failed: {type(e).__name__}: {e}"])


def _size(p: Path, notes: list[str]) -> int:
    try:
        return p.stat().st_size
    except OSError as e:
        notes.append(f"stat failed: {e}")
        return 0


def build_manifest(inputs: list[Path], existing: Manifest | None = None) -> Manifest:
    files = _walk(inputs)
    ident = {p: _safe_identify(p) for p in files}
    segs = [p for p in files if ident[p].kind == "ewf_segment"]
    claimed: set[Path] = set()

    known = {i.path.resolve(): i for i in (existing.items if existing else [])}
    next_n = 1 + max(
        (int(i.evidence_id[1:]) for i in known.values() if i.evidence_id[1:].isdigit()),
        default=0,
    )

    items: list[EvidenceItem] = []

    def make(p: Path, segments: list[Path]) -> EvidenceItem:
        nonlocal next_n
        idn = ident[p]
        prev = known.get(p)
        if prev:
            eid = prev.evidence_id
        else:
            eid = f"E{next_n:03d}"
            next_n += 1
        notes = list(idn.notes)
        playbook: str | None = None
        if idn.encrypted:
            status = "encrypted"
            notes.append("encrypted: keys required (not supported in M1)")
        elif idn.kind in DISK_KINDS:
            status, playbook = "pending", "windows_disk"
        else:
            status = "unsupported"
            if idn.kind == "ewf_segment":
                notes.append("orphan EWF segment")
            notes.append(f"no M1 playbook for {idn.kind}")
        item = EvidenceItem(
            evidence_id=eid,
            path=p,
            segments=segments,
            kind=idn.kind,
            encrypted=idn.encrypted,
            size=_size(p, notes) + sum(_size(s, notes) for s in segments),
            sha256=prev.sha256 if prev else None,
            md5=prev.md5 if prev else None,
            playbook=playbook,
            status=status,
            notes=notes,
        )
        return item

    def make_safe(p: Path, segments: list[Path]) -> EvidenceItem:
        try:
            return make(p, segments)
        except Exception as e:  # noqa: BLE001  never lose the whole intake to one file
            ident[p] = Identification("unknown", False,
                                      [f"intake failed: {type(e).__name__}: {e}"])
            return make(p, [])

    for p in files:
        kind = ident[p].kind
        if kind == "ewf_segment":
            continue
        mine: list[Path] = []
        if kind == "ewf":
            mine = sorted((s for s in segs if _same_set(p, s)), key=_seg_key)
            claimed.update(mine)
        items.append(make_safe(p, mine))

    for s in segs:
        if s not in claimed:
            items.append(make_safe(s, []))

    discovered = {i.path for i in items}
    if existing:
        items += [i for i in existing.items if i.path.resolve() not in discovered]
    return Manifest(items)
