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
    mtime_ns: int = 0  # newest mtime over the file and its segments (0 = unknown)
    sha256: str | None = None
    md5: str | None = None
    playbook: str | None = None
    status: str = "pending"  # pending | unsupported | encrypted | listed | unpacked | attached | merged
    notes: list[str] = field(default_factory=list)
    label: str | None = None
    host: str | None = None
    os: str | None = None
    filesystems: list[str] = field(default_factory=list)
    probed: bool = False  # identification probe succeeded (host may still be unknown)
    parent_evidence: str | None = None  # evidence_id of the archive this file was unpacked from
    # --- log sources (kind "log_source"; dfir.intake.log_sources) ---
    # path is the group folder (per_folder) or the file (per_file); members are the files
    members: list[Path] = field(default_factory=list)
    source_key: str | None = None  # "<input-relative group folder or file>|<first-intake profile>"
    log_type: str | None = None  # profile name, fixed at first intake (or by an answer)
    log_status: str | None = None  # identified | tentative | unknown
    log_score: float | None = None
    log_runner_up: str | None = None
    log_runner_up_score: float | None = None
    log_tz: str | None = None  # timezone for naive timestamps (answer or hint); None = assumed UTC
    log_year: int | None = None  # year for year-less timestamps (answer or hint)
    title: str | None = None
    answered: dict[str, str] = field(default_factory=dict)  # question kind -> analyst answer
    duplicates: dict[str, str] = field(default_factory=dict)  # member -> identical member parsed
    members_digest: str | None = None  # sha1 of sorted (member, size, mtime_ns): change detection
    log_naive_ts: bool = False  # the profile's timestamps carry no offset (register: tz note)
    # --- acquisition (disk images; dfir.intake.acquisition) ---
    acquisition_log: str | None = None  # path of the attached FTK / ewfacquire log
    acquisition_listing: str | None = None  # path of the attached FTK file listing (a log source)
    acquisition_hashes: dict[str, str] = field(default_factory=dict)  # algorithm -> hex, from the log
    media_md5: str | None = None  # hashes of the image *content* (media_hash step), never the container
    media_sha1: str | None = None
    media_sha256: str | None = None
    acquisition_match: str | None = None  # match | mismatch | no log | not comparable | pending

    def to_dict(self) -> dict:
        d = asdict(self)
        d["path"] = str(self.path)
        d["segments"] = [str(s) for s in self.segments]
        d["members"] = [str(s) for s in self.members]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "EvidenceItem":
        d = dict(d)
        d["path"] = Path(d["path"])
        d["segments"] = [Path(s) for s in d.get("segments", [])]
        d["members"] = [Path(s) for s in d.get("members") or []]
        for k in ("answered", "duplicates", "acquisition_hashes"):
            d[k] = dict(d.get(k) or {})
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in d.items() if k in known})


class Manifest:
    def __init__(self, items: list[EvidenceItem] | None = None):
        self.items: list[EvidenceItem] = items if items is not None else []
        # evidence ids whose file changed (size/mtime) since the previous intake; not persisted
        self.changed: list[str] = []
        # log identification score cache: path -> {size, mtime_ns, fp, ctx, id} (dfir.logs.score)
        self.log_ids: dict[str, dict] = {}

    def get(self, evidence_id: str) -> EvidenceItem:
        for i in self.items:
            if i.evidence_id == evidence_id:
                return i
        raise KeyError(evidence_id)

    def save(self, path: Path) -> None:
        data = {"items": [i.to_dict() for i in self.items]}
        if self.log_ids:
            data["log_ids"] = self.log_ids
        Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "Manifest":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        m = cls([EvidenceItem.from_dict(d) for d in data["items"]])
        m.log_ids = dict(data.get("log_ids") or {})
        return m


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


def _same_raw_set(item: Path, seg: Path) -> bool:
    return (
        item.suffix == ".001"
        and item.parent == seg.parent
        and item.stem.lower() == seg.stem.lower()
    )


def _safe_identify(p: Path) -> Identification:
    try:
        return identify(p)
    except Exception as e:  # noqa: BLE001  (incl. MemoryError / RecursionError)
        return Identification("unknown", False, [f"identification failed: {type(e).__name__}: {e}"])


def _stat(p: Path, notes: list[str]) -> tuple[int, int]:
    try:
        st = p.stat()
        return st.st_size, st.st_mtime_ns
    except OSError as e:
        notes.append(f"stat failed: {e}")
        return 0, 0


def build_manifest(inputs: list[Path], existing: Manifest | None = None,
                   exclude: set[Path] | None = None) -> Manifest:
    """``exclude``: resolved file paths that are not evidence (e.g. an unpack index)."""
    files = [p for p in _walk(inputs) if not exclude or p not in exclude]
    ident = {p: _safe_identify(p) for p in files}
    segs = [p for p in files if ident[p].kind == "ewf_segment"]
    raw_segs = [p for p in files if ident[p].kind == "raw_segment"]
    claimed: set[Path] = set()

    old_items = existing.items if existing else []
    # log sources are never matched by path (their path is a folder, or the file of a per_file
    # source): they are carried as they are and re-matched by source_key in dfir.intake.log_sources
    known = {i.path.resolve(): i for i in old_items if not i.source_key}
    next_n = 1 + max(
        (int(i.evidence_id[1:]) for i in old_items if i.evidence_id[1:].isdigit()),
        default=0,
    )

    items: list[EvidenceItem] = []
    changed: list[str] = []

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
        elif idn.kind == "text_document":
            status = "listed"  # a readme/notes file: shown in the register, nothing to parse
            notes.append("text document: listed, not parsed")
        else:
            status = "unsupported"
            if idn.kind == "ewf_segment":
                notes.append("orphan EWF segment")
            elif idn.kind == "raw_segment":
                notes.append("orphan raw segment")
            notes.append(f"no M1 playbook for {idn.kind}")
        stats = [_stat(x, notes) for x in (p, *segments)]
        size = sum(x[0] for x in stats)
        mtime_ns = max(x[1] for x in stats)
        sha256, md5 = (prev.sha256, prev.md5) if prev else (None, None)
        if prev and (prev.size != size or (prev.mtime_ns and prev.mtime_ns != mtime_ns)):
            sha256 = md5 = None
            changed.append(eid)
            notes.append(f"evidence changed since last intake (size {prev.size} -> {size}, "
                         f"mtime_ns {prev.mtime_ns} -> {mtime_ns}): re-hashed and re-parsed")
        label = prev.label if prev else None  # a label never changes once saved
        host = os_ = None
        filesystems: list[str] = []
        probed = False
        if prev and eid not in changed:  # changed evidence is re-probed
            host, os_, filesystems, probed = prev.host, prev.os, list(prev.filesystems), prev.probed
        item = EvidenceItem(
            evidence_id=eid,
            label=label, host=host, os=os_, filesystems=filesystems, probed=probed,
            parent_evidence=prev.parent_evidence if prev else None,
            # the image content hashes stay until the image changes (the log is attached afresh)
            media_md5=prev.media_md5 if prev and eid not in changed else None,
            media_sha1=prev.media_sha1 if prev and eid not in changed else None,
            media_sha256=prev.media_sha256 if prev and eid not in changed else None,
            path=p,
            segments=segments,
            kind=idn.kind,
            encrypted=idn.encrypted,
            size=size,
            mtime_ns=mtime_ns,
            sha256=sha256,
            md5=md5,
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
        if kind in ("ewf_segment", "raw_segment"):
            continue
        mine: list[Path] = []
        if kind == "ewf":
            mine = sorted((s for s in segs if _same_set(p, s)), key=_seg_key)
            claimed.update(mine)
        elif kind == "raw_disk" and p.suffix == ".001":
            mine = sorted((s for s in raw_segs if _same_raw_set(p, s)), key=_seg_key)
            claimed.update(mine)
        items.append(make_safe(p, mine))

    for s in segs + raw_segs:
        if s not in claimed:
            items.append(make_safe(s, []))

    discovered = {i.path for i in items}
    if existing:
        items += [i for i in existing.items
                  if i.source_key or i.path.resolve() not in discovered]
    out = Manifest(items)
    out.changed = changed
    if existing:
        out.log_ids = dict(existing.log_ids)
    return out
