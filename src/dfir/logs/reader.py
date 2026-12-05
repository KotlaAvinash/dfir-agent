"""Streaming, dependency-free log readers.

Every format is read line by line (or row by row) from a binary handle, so memory stays flat for
multi-GB logs.  Undecodable bytes become U+FFFD; unparseable records become ``Skip`` items.  Evidence
is only ever opened ``rb``.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import os
import re
import zlib
from dataclasses import dataclass
from typing import Iterator

from dfir.intake.identify import detect_encoding

RAW_MAX = 2000
HEAD_RECORDS = 200
MIDDLE_RECORDS = 50
_SNIFF_BYTES = 65536
_DELIMS = (",", "\t", ";", "|")

FORMATS = ("jsonl", "json_array", "csv", "tsv", "w3c", "syslog", "regex", "cef", "leef", "text")

MAX_LINE = 1 << 20  # per-line cap (chars); longer lines become Skip("line too long")
_SCAN_LINES = 1000  # how far to look for a csv header_regex match

csv.field_size_limit(max(csv.field_size_limit(), MAX_LINE))  # process-wide: never lower it


@dataclass
class Record:
    fields: dict[str, str]
    line_no: int
    raw: str
    padded: bool = False  # a short csv row filled up with empty cells


@dataclass
class Skip:
    line_no: int
    reason: str


class LogTooLarge(Exception):
    """A JSON-array log exceeds the in-memory cap."""


def _open_bin(path, gz: bool):
    return gzip.open(path, "rb") if gz else open(path, "rb")


def _sniff_head(path, gz: bool) -> bytes:
    try:
        with _open_bin(path, gz) as f:
            return f.read(_SNIFF_BYTES)
    except (OSError, EOFError, zlib.error):
        return b""


def _resolve_encoding(path, gz: bool, encoding: str | None) -> str:
    if encoding:
        return encoding
    return detect_encoding(_sniff_head(path, gz)) or "utf-8"


def _head_text(path, gz: bool, enc: str) -> str:
    text = _sniff_head(path, gz).decode(enc, errors="replace").lstrip("\ufeff")
    # the last line may be cut at the read boundary
    if "\n" in text:
        text = text[:text.rindex("\n") + 1]
    return text


def _clip(s: str) -> str:
    return s if len(s) <= RAW_MAX else s[:RAW_MAX]


def _flatten(obj, prefix: str, out: dict) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, f"{prefix}.{k}" if prefix else str(k), out)
        if not obj and prefix:
            out[prefix] = ""
    elif obj is None:
        out[prefix] = ""
    elif isinstance(obj, bool):
        out[prefix] = "true" if obj else "false"
    elif isinstance(obj, (list, tuple)):
        out[prefix] = json.dumps(obj, ensure_ascii=False)
    else:
        out[prefix] = str(obj)


def _flat(obj: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    _flatten(obj, "", out)
    return out


def _bounded_lines(tio) -> Iterator[str | None]:
    """Lines from ``tio``; an over-long line is drained in chunks and yielded as None."""
    while True:
        line = tio.readline(MAX_LINE)
        if not line:
            return
        if len(line) >= MAX_LINE and not line.endswith(("\n", "\r")):
            while True:
                chunk = tio.readline(65536)
                if not chunk or chunk.endswith(("\n", "\r")):
                    break
            yield None
        else:
            yield line


class _Lines:
    """Logical lines (with continuation merge) from a binary handle."""

    def __init__(self, path, gz, enc, ctx, continuation_regex, newline=None):
        self.path, self.gz, self.enc, self.ctx = path, gz, enc, ctx
        self.cont_re = re.compile(continuation_regex) if continuation_regex else None
        self.newline = newline

    def raw_lines(self) -> Iterator[tuple[int, str]]:
        fh = _open_bin(self.path, self.gz)
        self.ctx["_fh"] = fh
        line_base = 0
        try:
            start = self.ctx.get("start")
            if start:
                start -= start % 2 if self.enc.startswith("utf-16") else 0
                fh.seek(start)
            tio = io.TextIOWrapper(fh, encoding=self.enc, errors="replace", newline=self.newline)
            if start:
                tio.readline()  # resync to the next line boundary
                line_base = -1  # line numbers are unknown after a seek
            n = 0
            for line in _bounded_lines(tio):
                n += 1
                if line is not None and n == 1 and not start:
                    line = line.lstrip("\ufeff")
                self.ctx["pos"] = fh.tell() if not self.gz else self.ctx.get("pos", 0)
                yield (n if line_base == 0 else -1), (None if line is None else line.rstrip("\r\n"))
        finally:
            try:
                fh.close()
            except Exception:
                pass

    def __iter__(self) -> Iterator[tuple[int, str]]:
        pend_no, pend = None, None
        for no, line in self.raw_lines():
            if line is None:
                if pend is not None:
                    yield pend_no, pend
                    pend = None
                yield no, None
                continue
            if self.cont_re and pend is not None and self.cont_re.search(line):
                pend += "\n" + line
                continue
            if pend is not None:
                yield pend_no, pend
            pend_no, pend = no, line
        if pend is not None:
            yield pend_no, pend


# ---- per-format line parsers: (line) -> fields dict | str (skip reason) ----------------------

_SYS5424 = re.compile(
    r"^<\d+>\d+ (?P<timestamp>\S+) (?P<host>\S+) (?P<program>\S+) (?P<pid>\S+) (?P<msgid>\S+) "
    r"(?P<sd>-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(?P<message>.*)$", re.S)
_SYS3164 = re.compile(
    r"^(?:<\d+>)?(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+"
    r"(?P<program>[^\s:\[]+)(?:\[(?P<pid>[^\]]*)\])?:?\s*(?P<message>.*)$", re.S)
_SYSISO = re.compile(
    r"^(?:<\d+>)?(?P<timestamp>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+"
    r"(?P<host>\S+)\s+(?P<program>[^\s:\[]+)(?:\[(?P<pid>[^\]]*)\])?:?\s*(?P<message>.*)$", re.S)


def _parse_syslog(line: str):
    for rx in (_SYS5424, _SYS3164, _SYSISO):
        m = rx.match(line)
        if m:
            d = {k: (v if v and v != "-" else "") for k, v in m.groupdict().items() if k != "sd"}
            for k in ("timestamp", "host", "program", "pid", "message"):
                d.setdefault(k, "")
            if rx is _SYS5424:
                d.pop("msgid", None)
            return {k: d[k] for k in ("timestamp", "host", "program", "pid", "message")}
    return "not syslog"


def _split_unescaped(s: str, sep: str, maxsplit: int) -> list[str]:
    parts, cur, i = [], [], 0
    while i < len(s) and len(parts) < maxsplit:
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            cur.append(s[i:i + 2])
            i += 2
            continue
        if c == sep:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur) + s[i:])
    return parts


_CEF_KEY = re.compile(r"(?:(?<=\s)|^)([A-Za-z0-9_.\[\]-]+)=")


def _unescape_cef(v: str) -> str:
    return re.sub(r"\\([\\=|])", r"\1", v).replace("\\n", "\n")


def _parse_ext(ext: str, unescape) -> dict[str, str]:
    out: dict[str, str] = {}
    keys = list(_CEF_KEY.finditer(ext))
    for a, b in zip(keys, keys[1:] + [None]):
        end = b.start() if b else len(ext)
        out[a.group(1)] = unescape(ext[a.end():end].strip())
    return out


def _parse_cef(line: str):
    i = line.find("CEF:")
    if i < 0:
        return "no CEF header"
    parts = _split_unescaped(line[i + 4:], "|", 7)
    if len(parts) < 8:
        return "short CEF header"
    names = ("cef_version", "cef_vendor", "cef_product", "cef_device_version",
             "cef_signature_id", "cef_name", "cef_severity")
    out = {n: _unescape_cef(p) for n, p in zip(names, parts[:7])}
    if line[:i].strip():
        out["syslog_prefix"] = line[:i].strip()
    out.update(_parse_ext(parts[7], _unescape_cef))
    return out


def _parse_leef(line: str):
    i = line.find("LEEF:")
    if i < 0:
        return "no LEEF header"
    parts = line[i + 5:].split("|", 5)
    if len(parts) < 6:
        return "short LEEF header"
    ver, vendor, product, pver, event, ext = parts
    out = {"leef_version": ver, "leef_vendor": vendor, "leef_product": product,
           "leef_product_version": pver, "leef_event_id": event}
    delim = "\t"
    if ver.startswith("2"):
        # LEEF 2.0: optional delimiter spec before the attributes ("^" or "x5E")
        m = re.match(r"^(x[0-9A-Fa-f]{2}|.)\|", ext)
        if m:
            spec = m.group(1)
            delim = chr(int(spec[1:], 16)) if len(spec) == 3 and spec[0] == "x" else spec
            ext = ext[m.end():]
    if delim in ext:
        for kv in ext.split(delim):
            if "=" in kv:
                k, v = kv.split("=", 1)
                out[k.strip()] = v
    else:
        out.update(_parse_ext(ext, lambda v: v))
    if line[:i].strip():
        out["syslog_prefix"] = line[:i].strip()
    return out


# ---- format drivers --------------------------------------------------------------------------


def _iter_lines_fmt(lines: _Lines, fmt: str, line_regex, ctx) -> Iterator[Record | Skip]:
    rx = None
    if fmt == "regex":
        if not line_regex:
            yield Skip(0, "regex format requires line_regex")
            return
        rx = re.compile(line_regex)
    fields_w3c: list[str] | None = ctx.get("fields")
    for no, line in lines:
        if line is None:
            yield Skip(no, "line too long")
            continue
        try:
            if fmt == "w3c":
                if line.startswith("#"):
                    if line[:8].lower() == "#fields:":
                        fields_w3c = line[8:].split()
                        ctx["fields"] = fields_w3c
                    continue
                if not line.strip():
                    continue
                if not fields_w3c:
                    yield Skip(no, "data line before #Fields")
                    continue
                vals = line.split("\t") if "\t" in line else line.split(" ")
                if len(vals) != len(fields_w3c):
                    yield Skip(no, f"column count {len(vals)} != {len(fields_w3c)}")
                    continue
                yield Record(dict(zip(fields_w3c, vals)), no, _clip(line))
                continue
            if not line.strip():
                continue
            if fmt == "jsonl":
                try:
                    obj = json.loads(line)
                except ValueError as e:
                    yield Skip(no, f"invalid json: {e}")
                    continue
                if not isinstance(obj, dict):
                    yield Skip(no, "json line is not an object")
                    continue
                yield Record(_flat(obj), no, _clip(line))
                continue
            if fmt == "text":
                yield Record({"message": line}, no, _clip(line))
                continue
            if fmt == "regex":
                m = rx.match(line)
                if not m:
                    yield Skip(no, "line does not match regex")
                    continue
                yield Record({k: (v or "") for k, v in m.groupdict().items()}, no, _clip(line))
                continue
            parser = {"syslog": _parse_syslog, "cef": _parse_cef, "leef": _parse_leef}[fmt]
            res = parser(line)
            if isinstance(res, str):
                yield Skip(no, res)
            else:
                yield Record(res, no, _clip(line))
        except Exception as e:  # a bad record must never stop the stream
            yield Skip(no, f"parse error: {type(e).__name__}")


def _sniff_delimiter(text: str, prefer_tab: bool) -> str:
    lines = text.splitlines()[:20]
    best, best_score = "\t" if prefer_tab else ",", (0, 0, 0)
    order = ("\t",) + tuple(d for d in _DELIMS if d != "\t") if prefer_tab else _DELIMS
    for d in order:
        counts = []
        try:
            for row in csv.reader(lines, delimiter=d):
                if row:
                    counts.append(len(row))
        except csv.Error:
            continue
        if not counts:
            continue
        modal = max(set(counts), key=lambda c: (counts.count(c), c))
        if modal < 2:
            continue
        score = (counts.count(modal), modal, 1)
        if score > best_score:
            best, best_score = d, score
    return best


def _iter_csv(path, gz, enc, fmt, delimiter, header_regex, ctx) -> Iterator[Record | Skip]:
    delim = delimiter or ctx.get("delimiter")
    if not delim:
        delim = _sniff_delimiter(_head_text(path, gz, enc), fmt == "tsv")
    ctx["delimiter"] = delim
    hre = re.compile(header_regex) if header_regex else None
    notes: list[Skip] = []
    pre = 0  # preamble lines before the header
    if hre and not ctx.get("header") and not ctx.get("start"):
        found = _find_header_line(path, gz, enc, hre)
        if found is None:
            notes.append(Skip(1, "header not found"))
        else:
            pre = found
            if pre:
                notes.append(Skip(1, f"{pre} preamble lines before header"))
    fh = _open_bin(path, gz)
    try:
        start = ctx.get("start")
        if start:
            start -= start % 2 if enc.startswith("utf-16") else 0
            fh.seek(start)
        tio = io.TextIOWrapper(fh, encoding=enc, errors="replace", newline="")
        if start:
            tio.readline()
        long_skips: list[int] = []
        nlines = [0]

        def feed():
            for line in _bounded_lines(tio):
                nlines[0] += 1
                if nlines[0] <= pre:
                    continue
                if line is None:
                    long_skips.append(nlines[0])
                    continue
                if nlines[0] == 1 and not start:
                    line = line.lstrip("\ufeff")
                ctx["pos"] = fh.tell() if not gz else 0
                yield line

        reader = csv.reader(feed(), delimiter=delim)
        header: list[str] | None = ctx.get("header")
        prev = pre
        yield from notes
        while True:
            try:
                row = next(reader)
            except StopIteration:
                break
            except csv.Error as e:
                yield Skip(-1 if start else nlines[0], f"csv error: {e}")
                continue
            while long_skips:
                yield Skip(long_skips.pop(0), "line too long")
            no = prev + 1 if not start else -1
            prev = pre + reader.line_num
            if not row or (len(row) == 1 and not row[0].strip()):
                continue
            if header is None:
                seen: dict[str, int] = {}
                header = []
                for h in row:
                    h = h.strip()
                    seen[h] = seen.get(h, 0) + 1
                    header.append(h if seen[h] == 1 else f"{h}_{seen[h]}")
                ctx["header"] = header
                continue
            raw = _clip(delim.join(row))
            padded = False
            if len(row) < len(header) and len(row) >= max(2, len(header) // 2):
                # tools such as Autoruns omit trailing empty cells on some rows: keep them, padded
                row = row + [""] * (len(header) - len(row))
                padded = True
            if len(row) != len(header):
                yield Skip(no, f"column count {len(row)} != {len(header)}")
                continue
            yield Record(dict(zip(header, row)), no, raw, padded)
        while long_skips:
            yield Skip(long_skips.pop(0), "line too long")
    finally:
        try:
            fh.close()
        except Exception:
            pass


def _find_header_line(path, gz, enc, hre) -> int | None:
    """0-based index of the first line matching ``hre`` within the first lines, else None."""
    try:
        with _open_bin(path, gz) as fh:
            tio = io.TextIOWrapper(fh, encoding=enc, errors="replace", newline="")
            for i, line in enumerate(_bounded_lines(tio)):
                if i >= _SCAN_LINES:
                    return None
                if line is not None and hre.search(line.lstrip("\ufeff")):
                    return i
    except (OSError, EOFError, zlib.error):
        pass
    return None


def _iter_json_array(path, gz, enc, cap) -> Iterator[Record | Skip]:
    with _open_bin(path, gz) as f:
        # chunked: read(cap + 1) would pre-allocate the whole cap for every (tiny) file
        parts, total = [], 0
        while total <= cap:
            chunk = f.read(min(1 << 20, cap + 1 - total))
            if not chunk:
                break
            parts.append(chunk)
            total += len(chunk)
        data = b"".join(parts)
    if len(data) > cap:
        raise LogTooLarge(f"{path}: JSON array larger than {cap} bytes")
    text = data.decode(enc, errors="replace").lstrip("\ufeff")
    try:
        obj = json.loads(text)
    except ValueError as e:
        yield Skip(1, f"invalid json: {e}")
        return
    if isinstance(obj, dict):
        recs = obj.get("Records", obj.get("records"))
        obj = recs if isinstance(recs, list) else [obj]
    if not isinstance(obj, list):
        yield Skip(1, "json document is not an array")
        return
    for i, item in enumerate(obj, 1):
        if isinstance(item, dict):
            try:
                raw = json.dumps(item, ensure_ascii=False)
            except Exception:
                raw = ""
            yield Record(_flat(item), i, _clip(raw))
        else:
            yield Skip(i, "array element is not an object")


def _iter(path, fmt, *, encoding=None, gz=False, delimiter=None, header_regex=None,
          line_regex=None, continuation_regex=None, max_json_array_bytes, ctx) -> Iterator[Record | Skip]:
    if fmt not in FORMATS:
        raise ValueError(f"unknown log format {fmt!r}")
    enc = _resolve_encoding(path, gz, encoding)
    if fmt == "json_array":
        yield from _iter_json_array(path, gz, enc, max_json_array_bytes)
        return
    if fmt in ("csv", "tsv"):
        yield from _iter_csv(path, gz, enc, fmt, delimiter, header_regex, ctx)
        return
    lines = _Lines(path, gz, enc, ctx, continuation_regex)
    yield from _iter_lines_fmt(lines, fmt, line_regex, ctx)


def iter_records(path, fmt: str, *, encoding: str | None = None, gz: bool = False,
                 delimiter: str | None = None, header_regex: str | None = None,
                 line_regex: str | None = None, continuation_regex: str | None = None,
                 max_json_array_bytes: int) -> Iterator[Record | Skip]:
    """Stream ``Record``/``Skip`` items from a log file.  Only ``LogTooLarge`` (and bad arguments)
    raise; undecodable bytes and corrupt gzip tails become replacement characters / ``Skip``."""
    ctx: dict = {}
    n = 0
    try:
        for item in _iter(path, fmt, encoding=encoding, gz=gz, delimiter=delimiter,
                          header_regex=header_regex, line_regex=line_regex,
                          continuation_regex=continuation_regex,
                          max_json_array_bytes=max_json_array_bytes, ctx=ctx):
            n += 1
            yield item
    except (EOFError, zlib.error, gzip.BadGzipFile) as e:
        yield Skip(n + 1, f"read error: {type(e).__name__}")


def read_sample(path, fmt: str, **kw) -> list[Record]:
    """First 200 records plus 50 from the middle of the file (records 200-249 for gz/json_array)."""
    gz = bool(kw.get("gz"))
    kw.setdefault("max_json_array_bytes", 268435456)
    ctx: dict = {}
    head: list[Record] = []
    seen = 0
    it = _iter(path, fmt, ctx=ctx, **_iter_kw(kw))
    try:
        for item in it:
            seen += 1
            if isinstance(item, Record):
                head.append(item)
                if len(head) >= HEAD_RECORDS:
                    break
            if seen >= HEAD_RECORDS * 10:
                break
        if len(head) < HEAD_RECORDS:
            return head
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        consumed = ctx.get("pos", 0)
        middle_ok = (not gz and fmt != "json_array" and size // 2 > consumed + 1)
        if not middle_ok:
            # same stream: records 200-249
            more: list[Record] = []
            for item in it:
                if isinstance(item, Record):
                    more.append(item)
                    if len(more) >= MIDDLE_RECORDS:
                        break
            return head + more
    except (EOFError, zlib.error, gzip.BadGzipFile):
        return head
    finally:
        try:
            it.close()
        except Exception:
            pass
    mctx = {k: v for k, v in ctx.items() if k in ("header", "fields", "delimiter")}
    mctx["start"] = size // 2
    mid: list[Record] = []
    mit = _iter(path, fmt, ctx=mctx, **_iter_kw(kw))
    try:
        seen = 0
        for item in mit:
            seen += 1
            if isinstance(item, Record):
                mid.append(item)
                if len(mid) >= MIDDLE_RECORDS:
                    break
            if seen >= MIDDLE_RECORDS * 10:
                break
    except (EOFError, zlib.error, gzip.BadGzipFile):
        pass
    finally:
        mit.close()
    return head + mid


def _iter_kw(kw: dict) -> dict:
    allowed = ("encoding", "gz", "delimiter", "header_regex", "line_regex", "continuation_regex",
               "max_json_array_bytes")
    return {k: v for k, v in kw.items() if k in allowed}
