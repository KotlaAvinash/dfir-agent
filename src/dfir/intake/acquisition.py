"""Acquisition logs and FTK file listings: attach them to their images, compare with the evidence.

- :func:`parse_imaging_log` reads an FTK Imager or ewfacquire log (``[Computed Hashes]``,
  ``Segment list:``, ``Image Verification Results``; ``MD5 hash calculated over data:``).
- :func:`attach_acquisition` links logs (kind ``imaging_log``) and FTK listings (log sources of the
  ``ftk_listing`` profile) to the image they describe, by file name or by the log's segment list.
  An attached imaging log is not parsed: its item gets ``status="attached"`` (it stays in the manifest so
  evidence ids stay stable) and the file is copied to ``01_evidence/acquisition/<image label>/``. A
  listing stays a log source (parsed like any other) with ``parent_evidence`` = the image. Files that
  match no image stay items (an imaging log as ``unsupported``) with a note.
- Hashes are only compared with hashes of the image *content* (``media_*``, from the ``media_hash``
  step) - never with the hash of the container files.
- :func:`compare_listing` checks the files extracted from an image against its FTK listing.
"""
from __future__ import annotations

import csv
import hashlib
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from dfir.activity import OutputFile, describe_file
from dfir.intake.identify import detect_encoding
from dfir.intake.manifest import DISK_KINDS, EvidenceItem, Manifest

SOURCE_KIND = "log_source"
FTK_PROFILE = "ftk_listing"
ALGS = ("md5", "sha1", "sha256")
CONDITION_NOTE = "condition not met"  # a playbook step's `when:` was falsy (not a limitation)
UNMATCHED_NOTE = "acquisition file for an image not in this case"
FAILED_NOTE = "acquisition not verified: media hash failed"
OFF_NOTE = "media hash disabled (media_hash: off): acquisition hashes not verified"
_READ = 4 << 20

_HASH = re.compile(r"^\s*(MD5|SHA-?1|SHA-?256)\s+checksum\s*:\s*([0-9a-fA-F]{32,64})\s*(?::\s*(.*?))?\s*$",
                   re.IGNORECASE)
_EWF_HASH = re.compile(r"^\s*(MD5|SHA-?1|SHA-?256)\s+hash calculated over data\s*:\s*([0-9a-fA-F]{32,64})",
                       re.IGNORECASE)


def _alg(name: str) -> str:
    return name.lower().replace("-", "")


# ---- imaging logs -----------------------------------------------------------------------------


@dataclass
class ImagingLog:
    path: Path
    tool: str  # ftk | ewfacquire
    image_names: list[str] = field(default_factory=list)  # file names from the segment list
    computed: dict[str, str] = field(default_factory=dict)  # algorithm -> hex (lower case)
    verified: dict[str, bool] = field(default_factory=dict)  # algorithm -> verification passed


def _read_text(path: Path) -> str:
    with open(path, "rb") as fh:
        data = fh.read(_READ)
    enc = detect_encoding(data[:4096]) or "utf-8"
    return data.decode(enc, errors="replace").lstrip("﻿")


def _basename(p: str) -> str:
    return re.split(r"[\\/]", p.strip())[-1]


def parse_imaging_log(path: Path) -> ImagingLog | None:
    """Parse an FTK Imager or ewfacquire log; ``None`` when it is neither (or unreadable)."""
    path = Path(path)
    try:
        text = _read_text(path)
    except OSError:
        return None
    low = text[:4096].lower()
    ftk = "created by accessdata" in low and "ftk" in low
    if not ftk and "ewfacquire" not in low:
        return None
    log = ImagingLog(path, "ftk" if ftk else "ewfacquire")
    section = ""
    fallback: dict[str, str] = {}
    info_name = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        s = line.strip()
        if not log.tool == "ftk":
            m = _EWF_HASH.match(line)
            if m:
                log.computed[_alg(m.group(1))] = m.group(2).lower()
            m = re.match(r"^\s*Image path and filename without extension\s*:\s*(.+)$", line, re.IGNORECASE)
            if m:
                log.image_names.append(_basename(m.group(1)))
            continue
        if not s:
            section = "" if section != "verify" else section
            continue
        if s.lower().startswith("[computed hashes]"):
            section = "computed"
            continue
        if s.lower().startswith("segment list"):
            section = "segments"
            continue
        if s.lower().startswith("image verification results"):
            section = "verify"
            continue
        if s.startswith("[") or (not raw[:1].isspace() and section == "segments"):
            section = ""
        m = re.match(r"^Information for (.+?):\s*$", s)
        if m:
            info_name = _basename(m.group(1))
            continue
        if section == "segments":
            log.image_names.append(_basename(s))
            continue
        m = _HASH.match(line)
        if not m:
            continue
        alg, hexv, verdict = _alg(m.group(1)), m.group(2).lower(), m.group(3)
        if section == "computed":
            log.computed[alg] = hexv
        elif section == "verify":
            fallback.setdefault(alg, hexv)
            if verdict is not None:
                v = verdict.lower()
                log.verified[alg] = "verified" in v and "not verified" not in v and "mismatch" not in v
    for alg, hexv in fallback.items():  # a log with only the verification block
        log.computed.setdefault(alg, hexv)
    if log.tool == "ftk" and not log.image_names and info_name:
        log.image_names.append(info_name)
    return log


# ---- attaching --------------------------------------------------------------------------------


def _names(img: EvidenceItem) -> set[str]:
    return {Path(p).name.lower() for p in (img.path, *img.segments)}


def _stems(img: EvidenceItem) -> set[str]:
    return {Path(img.path).name.lower(), Path(img.path).stem.lower()}


def _by_name(file: Path, images: list[EvidenceItem]) -> EvidenceItem | None:
    base = file.name.lower().rpartition(".")[0]  # x.E01.txt -> x.e01 ; x.txt -> x
    if not base:
        return None
    for img in images:
        if base in _names(img) or base in _stems(img):
            return img
    return None


def _by_segments(log: ImagingLog, images: list[EvidenceItem]) -> EvidenceItem | None:
    wanted = {n.lower() for n in log.image_names}
    for img in images:  # file names (FTK segment list) or the stem (ewfacquire: name without extension)
        if wanted & (_names(img) | _stems(img)):
            return img
    return None


def _strip(notes: list[str], *, startswith: tuple[str, ...] = (), equals: tuple[str, ...] = ()) -> list[str]:
    return [n for n in notes if n not in equals and not n.startswith(startswith)]


def _is_listing(it: EvidenceItem) -> bool:
    return it.kind == "ftk_listing" or (it.kind == SOURCE_KIND and it.log_type == FTK_PROFILE)


def _listing_file(it: EvidenceItem) -> Path:
    return Path(it.members[0]) if it.members else Path(it.path)


def attach_acquisition(manifest: Manifest, logs: list[EvidenceItem] | None = None,
                       listings: list[EvidenceItem] | None = None) -> None:
    """Attach imaging logs and FTK listings to their images (in place; safe to repeat).

    ``logs`` / ``listings`` default to the manifest's imaging-log items and ftk_listing log sources."""
    images = [i for i in manifest.items if i.kind in DISK_KINDS]
    logs = [i for i in manifest.items if i.kind == "imaging_log"] if logs is None else logs
    listings = [i for i in manifest.items if _is_listing(i)] if listings is None else listings
    image_ids = {i.evidence_id for i in images}
    for img in images:  # what was attached before is decided again
        img.acquisition_log = img.acquisition_listing = None
        img.acquisition_hashes = {}
    attached_note = ("attached to ", UNMATCHED_NOTE, "imaging log not understood",
                     "duplicate acquisition log for ", "the imaging tool's own verification")

    for lg in logs:
        lg.notes = _strip(lg.notes, startswith=attached_note)
        parsed = parse_imaging_log(Path(lg.path))
        if parsed is None:
            lg.status = "unsupported"
            lg.notes.append("imaging log not understood")
            continue
        img = _by_segments(parsed, images) or _by_name(Path(lg.path), images)
        if img is None:
            lg.status = "unsupported"
            lg.notes.append(UNMATCHED_NOTE)
            continue
        if img.acquisition_log:  # a second log for an image that already has one
            lg.status = "unsupported"
            lg.notes.append(f"duplicate acquisition log for {img.label or img.evidence_id}")
            continue
        img.acquisition_log = str(lg.path)
        img.acquisition_hashes = dict(parsed.computed)
        lg.status, lg.playbook = "attached", None
        lg.notes.append(f"attached to {img.label or img.evidence_id}")
        if parsed.verified and not all(parsed.verified.values()):
            bad = ", ".join(a for a, ok in parsed.verified.items() if not ok)
            lg.notes.append(f"the imaging tool's own verification did not pass ({bad})")

    for ls in listings:
        ls.notes = _strip(ls.notes, startswith=("listing of ", UNMATCHED_NOTE, "duplicate acquisition listing"))
        img = _by_name(_listing_file(ls), images)
        if img is None or img.acquisition_listing:
            if ls.parent_evidence in image_ids:
                ls.parent_evidence = None
            ls.notes.append(UNMATCHED_NOTE if img is None
                            else f"duplicate acquisition listing for {img.label or img.evidence_id}")
            continue
        img.acquisition_listing = str(_listing_file(ls))
        ls.parent_evidence = img.evidence_id
        ls.notes.append(f"listing of {img.label or img.evidence_id}")

    for img in images:
        img.acquisition_match = match_state(img)


# ---- hash comparison --------------------------------------------------------------------------


def compare_hashes(acq: dict[str, str], media: dict[str, str]) -> str:
    """match | mismatch | not comparable | pending (no media hash yet)."""
    media = {_alg(k): v.lower() for k, v in media.items() if v}
    if not media:
        return "pending"
    a = {_alg(k): v.lower() for k, v in (acq or {}).items() if v}
    common = a.keys() & media.keys()
    if not common:
        return "not comparable"
    return "match" if all(a[k] == media[k] for k in common) else "mismatch"


def media_hashes(item: EvidenceItem) -> dict[str, str]:
    return {k: v for k, v in (("md5", item.media_md5), ("sha1", item.media_sha1),
                              ("sha256", item.media_sha256)) if v}


def match_state(item: EvidenceItem) -> str:
    """The register's ``acquisition_match`` for an image. Only media (content) hashes count: the hash of
    the container files (``item.sha256`` / ``item.md5``) is never compared."""
    if not item.acquisition_log:
        return "no log"
    return compare_hashes(item.acquisition_hashes, media_hashes(item))


def apply_media_result(item: EvidenceItem, artifacts: dict) -> str:
    """Store the media_hash step's hashes on the item and return the new ``acquisition_match``."""
    item.media_md5 = artifacts.get("media_md5") or None
    item.media_sha1 = artifacts.get("media_sha1") or None
    item.media_sha256 = artifacts.get("media_sha256") or None
    item.notes = [n for n in item.notes if n not in (OFF_NOTE, FAILED_NOTE)]
    item.acquisition_match = match_state(item)
    return item.acquisition_match


def acquisition_limitations(manifest: Manifest) -> list[str]:
    out: list[str] = []
    for it in manifest.items:
        name = it.label or it.evidence_id
        match = it.acquisition_match
        acq, med = it.acquisition_hashes or {}, media_hashes(it)
        if match == "mismatch":
            diffs = [f"{a}: log {acq[a]} vs image content {med[a]}" for a in ALGS
                     if a in acq and a in med and acq[a].lower() != med[a].lower()]
            out.append(f"Acquisition hash MISMATCH for {name} ({it.path.name}): " + "; ".join(diffs)
                       + ". The image content does not match the hashes in its acquisition log.")
        elif match == "not comparable":
            out.append(f"Acquisition hashes of {name} ({it.path.name}) could not be compared: the "
                       f"acquisition log has no hash of a kind computed here ({', '.join(med)}).")
        elif match == "pending" and OFF_NOTE in it.notes:
            out.append(f"Acquisition hashes of {name} ({it.path.name}) were not verified: "
                       "media_hash is off.")
    return out


# ---- copying the files into the case ----------------------------------------------------------


def copy_acquisition_files(case, manifest: Manifest, activity=None,
                           limitations: list[str] | None = None) -> list[OutputFile]:
    """Copy each attached acquisition log / FTK listing into ``01_evidence/acquisition/<label>/`` and
    declare the copies (``activity``). Never raises; a failed copy is a limitation."""
    outs: list[OutputFile] = []
    base = Path(case.evidence_dir) / "acquisition"
    for img in manifest.items:
        for src in (img.acquisition_log, img.acquisition_listing):
            if not src:
                continue
            src = Path(src)
            dest = base / (img.label or img.evidence_id) / src.name
            tmp = dest.with_name(dest.name + ".tmp")
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, tmp)
                os.replace(tmp, dest)
                out = describe_file(dest, "text" if src.suffix.lower() != ".csv" else "csv")
            except Exception as e:  # noqa: BLE001
                msg = f"acquisition file {src.name} not copied: {type(e).__name__}: {e}"
                if limitations is not None and msg not in limitations:
                    limitations.append(msg)
                try:
                    tmp.unlink()
                except OSError:
                    pass
                continue
            outs.append(out)
            if activity is not None:
                try:
                    activity.event("identification", "artifact_written", "system:intake",
                                   "acquisition_file", evidence_id=img.evidence_id, outputs=[out],
                                   inputs=[{"path": str(src), "evidence_id": img.evidence_id}],
                                   message=f"{src.name} copied to 01_evidence/acquisition")
                except Exception:  # noqa: BLE001 - logging never raises into a run
                    pass
    return outs


# ---- FTK listing vs extracted files -----------------------------------------------------------


@dataclass
class ListingCheck:
    compared: int = 0
    mismatches: int = 0
    not_extracted: int = 0
    notes: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    limitation: str | None = None


_DRIVE = re.compile(r"^[A-Za-z]:/")
_ROOT = re.compile(r"\[root\]/", re.IGNORECASE)


def _key_index(p: str) -> str:
    p = p.replace("\\", "/")
    return _DRIVE.sub("", p).strip("/").lower()


def _key_listing(p: str) -> str:
    p = p.replace("\\", "/")
    m = _ROOT.search(p)
    if m:
        p = p[m.end():]
    else:
        p = _DRIVE.sub("", p)
    return p.strip("/").lower()


def _to_int(v) -> int | None:
    try:
        return int(str(v).replace(",", "").strip())
    except ValueError:
        return None


def _file_hashes(path: Path, want: set[str]) -> dict[str, str]:
    hs = {a: hashlib.new(a) for a in want}
    with open(path, "rb") as fh:
        while block := fh.read(1 << 20):
            for h in hs.values():
                h.update(block)
    return {a: h.hexdigest() for a, h in hs.items()}


def _columns(header: list[str]) -> dict[str, int]:
    cols: dict[str, int] = {}
    for i, h in enumerate(header):
        k = h.strip().lower()
        if k == "filename":
            cols["name"] = i
        elif k == "full path":
            cols["path"] = i
        elif k == "size":
            cols["size"] = i
        elif k in ("md5", "md5 hash", "md5hash"):
            cols["md5"] = i
        elif k in ("sha1", "sha1 hash", "sha-1", "sha1hash"):
            cols["sha1"] = i
    return cols


def compare_listing(case, item: EvidenceItem) -> ListingCheck:
    """Compare each file extracted from ``item`` (``02_extracted/<label>/_index.csv``) with the row of the
    image's FTK listing that has the same path: size, and MD5 / SHA-1 when the listing has them."""
    res = ListingCheck()
    label = item.label or item.evidence_id
    index = Path(case.extracted_dir) / label / "_index.csv"
    listing = Path(item.acquisition_listing or "")
    try:
        with open(index, "r", encoding="utf-8", newline="") as fh:
            extracted = [r for r in csv.DictReader(fh)
                         if r.get("status") == "done" and r.get("extracted_path")]
    except (OSError, csv.Error, UnicodeDecodeError) as e:
        res.notes.append(f"FTK listing not compared: extraction index unreadable ({type(e).__name__})")
        return res
    by_key: dict[str, list[dict]] = {}
    for r in extracted:
        by_key.setdefault(_key_index(r.get("path_in_image") or ""), []).append(r)
    cands: dict[str, list[dict]] = {}
    files = matched_rows = 0
    try:
        with open(listing, "rb") as fh:
            head = fh.read(4096)
        enc = detect_encoding(head) or "utf-8"
        with open(listing, "r", encoding=enc, errors="replace", newline="") as fh:
            rd = csv.reader(fh)
            header = next(rd, [])
            if header and header[0].startswith("﻿"):
                header[0] = header[0].lstrip("﻿")
            cols = _columns(header)
            if "path" not in cols or "size" not in cols:
                raise ValueError("no Full Path / Size columns")
            for row in rd:
                if len(row) <= max(cols.values()):
                    continue
                size = _to_int(row[cols["size"]])
                if size is None:
                    continue  # a directory
                files += 1
                key = _key_listing(row[cols["path"]])
                if key in by_key:
                    matched_rows += 1
                    cands.setdefault(key, []).append(
                        {"size": size, "md5": (row[cols["md5"]].strip().lower() if "md5" in cols else ""),
                         "sha1": (row[cols["sha1"]].strip().lower() if "sha1" in cols else "")})
    except (OSError, ValueError, csv.Error) as e:
        res.notes.append(f"FTK listing not compared: {listing.name} unreadable ({type(e).__name__}: {e})")
        return res

    for key, rows in by_key.items():
        for r in rows:
            options = cands.get(key)
            if not options:
                continue
            res.compared += 1
            size = _to_int(r.get("size_bytes"))
            reasons: list[str] = []
            for c in options:
                why = None
                if size is not None and c["size"] != size:
                    why = f"size {size} != listing {c['size']}"
                else:
                    want = {a for a in ("md5", "sha1") if c[a]}
                    if want:
                        try:
                            got = _file_hashes(Path(case.dir) / r["extracted_path"], want)
                        except OSError as e:
                            got = {}
                            why = f"unreadable ({type(e).__name__})"
                        for a in want:
                            if a in got and got[a] != c[a]:
                                why = f"{a} {got[a]} != listing {c[a]}"
                                break
                if why is None:
                    reasons = []
                    break
                reasons.append(why)
            if reasons:
                res.mismatches += 1
                res.details.append(f"{r.get('path_in_image')}: {reasons[0]}")
    res.not_extracted = files - matched_rows
    unlisted = sum(len(v) for k, v in by_key.items() if k not in cands)
    res.notes.append(f"FTK listing: {res.compared} extracted file(s) compared with {listing.name}")
    if res.mismatches:
        res.notes.append(f"FTK listing mismatch: {res.mismatches} extracted file(s) differ "
                         f"({'; '.join(res.details[:3])})")
        res.limitation = (f"{label}: {res.mismatches} extracted file(s) differ from the FTK file listing "
                          f"({'; '.join(res.details[:3])})")
    if res.not_extracted:
        res.notes.append(f"{res.not_extracted} listed file(s) not extracted (triage extraction copies "
                         "selected files only)")
    if unlisted:
        res.notes.append(f"{unlisted} extracted file(s) not found in the listing")
    return res


def _sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def listing_check_key(case, item: EvidenceItem) -> str:
    """What the listing comparison depends on: sha256 of the listing and of the extraction index
    (``''`` without a listing). A changed pair means the comparison is done again."""
    if not item.acquisition_listing:
        return ""
    index = Path(case.extracted_dir) / (item.label or item.evidence_id) / "_index.csv"
    parts = []
    for p in (Path(item.acquisition_listing), index):
        try:
            parts.append(_sha256_of(p))
        except OSError:
            parts.append("none")
    return "|".join(parts)
