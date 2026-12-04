"""Evidence identification by magic bytes.

Evidence is read-only: files are opened ``rb`` and only the needed byte ranges
are read (images can be hundreds of GB).
"""

from __future__ import annotations

import codecs
import json
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path

SNIFF = 1024 * 1024  # bytes sniffed for JSON / gzip content
TEXT_SNIFF = 64 * 1024

EWF_MAGICS = (b"EVF\x09\x0d\x0a\xff\x00", b"EVF2\r\n\x81\x00")
MEMORY_EXTS = {".mem", ".vmem", ".lime", ".dmp"}
_EWF_SEG = re.compile(r"^\.(e|ex)([0-9a-z]{2})$")
_CT_HEAD = re.compile(rb'^\s*\{\s*"Records"\s*:\s*\[\s*\{')


@dataclass
class Identification:
    kind: str
    encrypted: bool = False
    notes: list[str] = field(default_factory=list)


def _at(f, offset: int, length: int) -> bytes:
    f.seek(offset)
    return f.read(length)


def _is_ewf_segment(path: Path) -> bool:
    m = _EWF_SEG.match(path.suffix.lower())
    return bool(m) and m.group(2) != "01"


def _is_cloudtrail(data: bytes) -> bool:
    try:
        doc = json.loads(data)
    except ValueError:
        # Possibly truncated by the sniff limit: fall back to a prefix check.
        return bool(_CT_HEAD.match(data)) and b'"eventSource"' in data
    except Exception:  # noqa: BLE001  hostile input (RecursionError on deep nesting, MemoryError)
        return False
    if not isinstance(doc, dict):
        return False
    recs = doc.get("Records")
    return (
        isinstance(recs, list)
        and bool(recs)
        and isinstance(recs[0], dict)
        and "eventSource" in recs[0]
    )


def _is_text(data: bytes) -> bool:
    if not data:
        return False
    try:
        # final=False tolerates a multibyte char cut by the read boundary.
        text = codecs.getincrementaldecoder("utf-8")().decode(data, final=False)
    except UnicodeDecodeError:
        return False
    if not text:
        return False
    ok = sum(1 for c in text if c.isprintable() or c in "\t\n\r")
    return ok / len(text) >= 0.95


def identify(path: Path) -> Identification:
    path = Path(path)
    try:
        return _identify(path)
    except OSError as e:
        return Identification("unknown", False, [f"unreadable: {e}"])
    except Exception as e:  # noqa: BLE001  one hostile file must never break intake
        return Identification("unknown", False, [f"identification failed: {type(e).__name__}: {e}"])


def _identify(path: Path) -> Identification:
    if not path.is_file():
        return Identification("unknown", False, ["not a regular file"])
    size = path.stat().st_size
    if size == 0:
        return Identification("unknown", False, ["empty file"])

    with open(path, "rb") as f:
        head = f.read(32)

        # Specific container / file signatures first.
        if head[:8] in EWF_MAGICS:
            if _is_ewf_segment(path):
                return Identification("ewf_segment", False, ["EWF continuation segment"])
            return Identification("ewf")
        if head[:4] == b"KDMV":
            return Identification("vmdk")
        if head[:21] == b"# Disk DescriptorFile":
            return Identification("vmdk", False, ["text descriptor"])
        if head[:8] == b"vhdxfile":
            return Identification("vhdx")
        if head[:8] == b"ElfFile\x00":
            return Identification("evtx")
        if head[:4] == b"regf":
            return Identification("registry_hive")

        # Encrypted volumes (reported as raw_disk with the flag set).
        if head[:6] == b"LUKS\xba\xbe":
            return Identification("raw_disk", True, ["LUKS"])
        if size >= 11 and _at(f, 3, 8) == b"-FVE-FS-":
            return Identification("raw_disk", True, ["BitLocker"])

        # Archives (gzip may wrap CloudTrail).
        if head[:4] == b"PK\x03\x04" or head[:6] == b"7z\xbc\xaf\x27\x1c":
            return Identification("archive")
        if head[:2] == b"\x1f\x8b":
            f.seek(0)
            try:
                sniffed = zlib.decompressobj(31).decompress(f.read(SNIFF), SNIFF)
            except zlib.error:
                sniffed = b""
            if sniffed and _is_cloudtrail(sniffed):
                return Identification("cloudtrail_json", False, ["gzip"])
            return Identification("archive", False, ["gzip"])

        # Memory images with their own headers.
        if head[:4] == b"EMiL":
            return Identification("memory", False, ["LiME"])
        if head[:8] in (b"PAGEDU64", b"PAGEDUMP"):
            return Identification("memory", False, ["Windows crash dump"])

        # VHD footer.
        if size >= 512 and _at(f, size - 512, 8) == b"conectix":
            return Identification("vhd")

        # Generic disk / filesystem heuristics.
        if (
            _at(f, 510, 2) == b"\x55\xaa"
            or _at(f, 512, 8) == b"EFI PART"
            or _at(f, 3, 8) == b"NTFS    "
            or _at(f, 1080, 2) == b"\x53\xef"
            or head[:4] == b"XFSB"
            or _at(f, 0x10040, 8) == b"_BHRfS_M"
        ):
            return Identification("raw_disk")

        # Memory by extension only when no disk signature matched.
        if path.suffix.lower() in MEMORY_EXTS:
            return Identification("memory", False, ["identified by extension"])

        f.seek(0)
        sniffed = f.read(SNIFF)

    if _is_cloudtrail(sniffed):
        return Identification("cloudtrail_json")
    if _is_text(sniffed[:TEXT_SNIFF]):
        return Identification("text_log")
    return Identification("unknown")
