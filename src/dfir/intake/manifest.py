"""Evidence manifest: stable IDs, EWF segment grouping, playbook assignment."""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

from dfir.intake.hashing import hash_files
from dfir.intake.identify import Identification, identify

DISK_KINDS = {"ewf", "raw_disk", "vmdk", "vhd", "vhdx"}
# Dissect OperatingSystem values whose layout the unix/linux plugins read (android, bsd, esxi,
# fortios, citrix-netscaler, macos/osx, ios stay unsupported).
LINUX_OSES: frozenset[str] = frozenset({"linux", "unix", "proxmox", "vyos"})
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
    # pending | unsupported | encrypted | listed | unpacked | attached | merged | missing
    status: str = "pending"
    notes: list[str] = field(default_factory=list)
    moved_from: str | None = None  # previous path of an item matched by content after a move
    label: str | None = None
    host: str | None = None
    os: str | None = None
    filesystems: list[str] = field(default_factory=list)
    probed: bool = False  # identification probe succeeded (host may still be unknown)
    probe_attempts: int = 0  # failed probes so far; after MAX_PROBE_ATTEMPTS it is not retried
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
        from dfir.case import atomic_write_text  # tmp file + fsync + os.replace
        atomic_write_text(Path(path), json.dumps(data, indent=2))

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


MOVABLE_KINDS = DISK_KINDS | {"memory", "pcap", "archive"}  # matched by content when their path changes
MISSING_NOTE = "evidence missing: not found on this run"


def _exists(p: Path) -> bool:
    try:
        return p.exists()
    except OSError:
        return False


def _tail_match(a: Path, b: Path) -> int:
    """Number of trailing path components two paths share (name first)."""
    n = 0
    for x, y in zip(reversed(a.parts), reversed(b.parts)):
        if x.lower() != y.lower():
            break
        n += 1
    return n


def match_moved(pool: list[EvidenceItem], path: Path, kind: str, size: int,
                sha256: str | None = None) -> EvidenceItem | None:
    """The previous item a file at a new path is the same evidence as: same kind, file name and
    size, and the same sha256 when it is known on both sides. Several candidates are told apart
    by how much of the old path they share; a tie matches nothing (a new item is safer than a
    wrong identity). ``sha256`` is normally None here: the file is not hashed yet in this run, so
    name + size decide, and the end-of-run re-verification (dfir.reverify) catches a content
    change the match could not see."""
    cands = []
    for c in pool:
        if (c.kind != kind or c.size != size or c.path.name.lower() != path.name.lower()
                or (sha256 and c.sha256 and sha256.lower() != c.sha256.lower())):
            continue
        cands.append(c)
    if not cands:
        return None
    scores = sorted(((_tail_match(c.path, path), i) for i, c in enumerate(cands)), reverse=True)
    if len(scores) > 1 and scores[0][0] == scores[1][0]:
        return None
    return cands[scores[0][1]]


def apply_os_routing(item: EvidenceItem) -> bool:
    """Route a probed disk by its OS: Linux/unix (``LINUX_OSES``) -> the ``linux_disk`` playbook;
    any other known non-Windows OS has no playbook yet: unsupported, with the reason. An unknown
    OS (empty: probe failed; "default": dissect did not recognise it) and Windows keep the default
    (windows_disk); a missing or encrypted item is left alone. An old "OS <os>: no playbook yet..."
    note (earlier versions said "(Linux playbook planned)") is dropped or replaced, never doubled.
    True if anything changed."""
    os_ = (item.os or "").strip()
    if (not os_ or os_.lower() in ("windows", "default") or item.kind not in DISK_KINDS
            or item.status in ("encrypted", "missing") or item.encrypted):
        return False
    before = (item.playbook, item.status, list(item.notes))
    old = f"OS {os_}: no playbook yet"
    notes = [n for n in item.notes if not n.startswith(old)]
    if os_.lower() in LINUX_OSES:
        item.playbook = "linux_disk"
        if item.status == "unsupported":  # only the old OS routing marks a disk unsupported
            item.status = "pending"
    else:
        item.playbook, item.status = None, "unsupported"
        notes.append(old)
    item.notes = notes
    return (item.playbook, item.status, item.notes) != before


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
    # previous items whose file is gone from their old path and was not found there again: a file
    # with the same kind, name and size at a new path is the same evidence (moved), keeping its id
    file_set = set(files)
    pool = [i for i in old_items
            if not i.source_key and i.status != "merged" and i.kind in MOVABLE_KINDS
            and i.path.resolve() not in file_set and not _exists(i.path)]
    moved_ids: set[str] = set()

    def make(p: Path, segments: list[Path]) -> EvidenceItem:
        nonlocal next_n
        idn = ident[p]
        notes = list(idn.notes)
        stats = [_stat(x, notes) for x in (p, *segments)]
        size = sum(x[0] for x in stats)
        mtime_ns = max(x[1] for x in stats)
        prev = known.get(p)
        moved = False
        moved_hash: tuple[str, str] | None = None
        if prev is None and pool:
            prev = match_moved(pool, p, idn.kind, size)
            if prev is not None:
                moved = True
                if prev.sha256:
                    # the previous item was hashed: the single candidate is hashed too (same file
                    # set and algorithms as intake) and accepted only on an equal sha256
                    try:
                        moved_hash = hash_files([p, *segments])
                    except Exception:  # noqa: BLE001  unreadable: not the same evidence
                        moved_hash = None
                    if moved_hash is None or moved_hash[0].lower() != prev.sha256.lower():
                        prev, moved = None, False
                        moved_hash = None
        if prev:
            eid = prev.evidence_id
        else:
            eid = f"E{next_n:03d}"
            next_n += 1
        playbook: str | None = None
        if idn.encrypted:
            status = "encrypted"
            notes.append("encrypted: keys required (not supported in M1)")
        elif idn.kind in DISK_KINDS:
            status, playbook = "pending", "windows_disk"
        elif idn.kind == "memory":
            status, playbook = "pending", "memory"
        elif idn.kind == "pcap":
            status, playbook = "pending", "pcap"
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
        sha256, md5 = (prev.sha256, prev.md5) if prev else (None, None)
        if moved_hash:
            sha256, md5 = moved_hash  # computed for the match: the pipeline need not hash it again
        # a moved copy has a new mtime by nature; its size matched, content is re-verified at the end
        if prev and (prev.size != size or (not moved and prev.mtime_ns and prev.mtime_ns != mtime_ns)):
            sha256 = md5 = None
            changed.append(eid)
            notes.append(f"evidence changed since last intake (size {prev.size} -> {size}, "
                         f"mtime_ns {prev.mtime_ns} -> {mtime_ns}): re-hashed and re-parsed")
        moved_from = str(prev.path) if moved else (prev.moved_from if prev else None)
        if moved:
            how = "same content, sha256 verified" if moved_hash else "same name and size"
            notes.append(f"moved from {prev.path} ({how})")
        label = prev.label if prev else None  # a label never changes once saved
        host = os_ = None
        filesystems: list[str] = []
        probed = False
        probe_attempts = 0
        if prev and eid not in changed:  # changed evidence is re-probed
            host, os_, filesystems, probed = prev.host, prev.os, list(prev.filesystems), prev.probed
            probe_attempts = prev.probe_attempts
        item = EvidenceItem(
            evidence_id=eid,
            label=label, host=host, os=os_, filesystems=filesystems, probed=probed,
            probe_attempts=probe_attempts,
            parent_evidence=prev.parent_evidence if prev else None,
            # the image content hashes stay until the image changes (the log is attached afresh)
            media_md5=prev.media_md5 if prev and eid not in changed else None,
            media_sha1=prev.media_sha1 if prev and eid not in changed else None,
            media_sha256=prev.media_sha256 if prev and eid not in changed else None,
            moved_from=moved_from,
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
        if moved:  # claimed only once the item is built
            pool.remove(prev)
            moved_ids.add(prev.evidence_id)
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
        for i in existing.items:
            if i.evidence_id in moved_ids:
                continue  # carried by its new path
            if not i.source_key and i.path.resolve() in discovered:
                continue
            if (not i.source_key and i.status not in ("merged", "missing") and not _exists(i.path)):
                # gone and not found elsewhere: kept (id, label, hashes) but never parsed again
                i = replace(i, status="missing", playbook=None,
                            notes=[*i.notes, MISSING_NOTE])
            items.append(i)
    out = Manifest(items)
    out.changed = changed
    if existing:
        out.log_ids = dict(existing.log_ids)
    return out
