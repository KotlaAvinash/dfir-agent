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
# libpcap (microsecond / nanosecond, both byte orders) and the pcapng section header byte-order magic
PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
PCAPNG_BYTE_ORDER = (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d")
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


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    ok = sum(1 for c in text if c != "\ufffd" and (c.isprintable() or c in "\t\n\r"))
    return ok / len(text)


def detect_encoding(head: bytes) -> str | None:
    """Sniff the text encoding of ``head``; None when it does not look like text."""
    if not head:
        return None
    if head[:3] == codecs.BOM_UTF8:
        return "utf-8-sig"
    if head[:2] == codecs.BOM_UTF16_LE:
        return "utf-16-le"
    if head[:2] == codecs.BOM_UTF16_BE:
        return "utf-16-be"
    sample = head[:4096]
    n = len(sample) // 2
    if n >= 4:
        odd_nul = sample[1:2 * n:2].count(0) / n
        even_nul = sample[0:2 * n:2].count(0) / n
        for enc, frac, other in (("utf-16-le", odd_nul, even_nul), ("utf-16-be", even_nul, odd_nul)):
            if frac >= 0.30 and frac > other:
                # NUL alternation alone is not enough: binary arrays have it too.
                if _printable_ratio(sample[:2 * n].decode(enc, errors="replace")) >= 0.95:
                    return enc
    try:
        # final=False tolerates a multibyte char cut by the read boundary.
        text = codecs.getincrementaldecoder("utf-8")().decode(head, final=False)
    except UnicodeDecodeError:
        text = None
    if text:
        if _printable_ratio(text) >= 0.95:
            return "utf-8"
        return None
    if _printable_ratio(head.decode("cp1252", errors="replace")) >= 0.95:
        return "cp1252"
    return None


def _decode(head: bytes, enc: str) -> str:
    return head.decode(enc, errors="replace").lstrip("\ufeff")


# A dotted/slashed date needs a 4-digit year (plausible 19xx/20xx) and must not be part of a
# longer digit/dot run (IPv4 addresses, version strings). 2-digit years only count with a time.
_DATE_RE = re.compile(
    r"(?<![\d.])\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?![\d]|\.\d)"
    r"|(?<![\d.])\d{1,2}[-/.]\d{1,2}[-/.](?:19|20)\d{2}(?![\d]|\.\d)"
    r"|(?<![\d.:])\d{1,2}:\d{2}(?::\d{2})?(?![\d:])"
    r"|(?<![\d.])\d{1,2}/[a-z]{3}/\d{4}[: ]\d{2}:\d{2}:\d{2}"  # CLF / Apache
    r"|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d{1,2}\b",
    re.IGNORECASE,
)
_EPOCH_RE = re.compile(r"(?<![\d.])(\d{10}|\d{13})(?:\.\d+)?(?!\d|\.\d)")  # Zeek: 1600000000.123456
_EPOCH_MIN, _EPOCH_MAX = 946684800, 4102444800  # 2000-01-01 .. 2100-01-01


def _line_has_time(line: str) -> bool:
    if _DATE_RE.search(line):
        return True
    for m in _EPOCH_RE.finditer(line):
        v = int(m.group(1))
        if len(m.group(1)) == 13:
            v //= 1000
        if _EPOCH_MIN <= v < _EPOCH_MAX:
            return True
    return False
_LOG_EXTS = {".log", ".csv", ".json", ".jsonl"}


def _classify_text(text: str, path: Path) -> str:
    head = text[:2048]
    low = head.lower()
    if ("created by accessdata" in low and "ftk" in low and "imager" in low) or "ewfacquire" in low:
        return "imaging_log"
    first = next((ln for ln in text.splitlines() if ln.strip()), "").lower()
    if (
        "filename" in first and "full path" in first and "size" in first
        and any(w in first for w in ("created", "modified", "accessed"))
    ):
        return "ftk_listing"
    if path.suffix.lower() in _LOG_EXTS:
        return "text_log"
    lines = [ln for ln in text.splitlines() if ln.strip()][:200]
    if lines and sum(1 for ln in lines if _line_has_time(ln)) / len(lines) < 0.5:
        return "text_document"
    return "text_log"


def _raw_segment_of(path: Path) -> bool:
    """True for ``name.002``… when ``name.001`` exists and is a raw disk."""
    suf = path.suffix
    if not (len(suf) == 4 and suf[1:].isdigit() and int(suf[1:]) >= 2):
        return False
    first = path.with_suffix(".001")
    if not first.is_file():
        return False
    return _identify(first).kind == "raw_disk"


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

        if _raw_segment_of(path):
            return Identification("raw_segment", False, ["raw continuation segment"])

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
        if head[:4] in PCAP_MAGICS or (
                head[:4] == b"\x0a\x0d\x0d\x0a" and head[8:12] in PCAPNG_BYTE_ORDER):
            return Identification("pcap")  # no playbook yet: the item is unsupported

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
            genc = detect_encoding(sniffed[:TEXT_SNIFF])
            if genc:
                return Identification("text_log", False, ["gzip", f"encoding:{genc}"])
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
    enc = detect_encoding(sniffed[:TEXT_SNIFF])
    if enc:
        kind = _classify_text(_decode(sniffed[:TEXT_SNIFF], enc), path)
        return Identification(kind, False, [f"encoding:{enc}"])
    return Identification("unknown")
