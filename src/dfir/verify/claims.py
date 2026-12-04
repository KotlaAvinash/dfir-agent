"""Claim-level verification: facts a finding states must appear in the events it cites.

A finding's title and narrative are scanned for checkable claims (IPs, hashes, paths,
users, domains, timestamps). Each claim must be found, after normalisation, in the
columns or ``extra`` JSON of at least one cited event; otherwise it is "unsupported".
Normalisation is deliberately forgiving (case, ``\\`` vs ``/``, ``DOMAIN\\user`` vs
``user``) so format differences never cause a false rejection.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

TS_WINDOW = timedelta(seconds=60)

_KNOWN_TLDS = {
    "com", "net", "org", "io", "edu", "gov", "mil", "info", "biz", "ru", "cn", "de", "uk", "us",
    "xyz", "top", "cc", "tk", "ml", "ga", "cf", "gq", "onion", "local", "lan", "corp", "fr", "nl",
    "br", "in", "jp", "kr", "ir", "co", "me", "su", "pw", "club", "site", "online",
}
_FILE_EXTS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jse", "lnk", "txt", "log", "evtx", "dat",
    "tmp", "zip", "rar", "7z", "doc", "docx", "xls", "xlsx", "pdf", "ini", "cfg", "conf", "json",
    "xml", "csv", "db", "sqlite", "py", "sh", "pf", "hve", "reg", "msi", "scr", "jar", "bin", "img",
    "iso", "vhd", "vhdx", "e01", "raw", "pcap", "html", "htm", "php", "asp", "aspx", "tar", "gz",
}

_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?")
_WIN_PATH_RE = re.compile(r"(?<![\w\\])[A-Za-z]:[\\/][^\s\"'<>|*?]+")
_UNC_RE = re.compile(r"(?<![\w\\])\\\\[\w.$-]+\\[^\s\"'<>|*?]+")
_UNIX_PATH_RE = re.compile(r"(?<![\w/:.\\-])/(?:[\w.~$@%+-]+/)+[\w.~$@%+-]+")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_DOMUSER_RE = re.compile(r"(?<![\w\\])([A-Za-z0-9][\w.-]*)\\([\w.$-]+)")
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_IPV6_RE = re.compile(r"(?<![\w:])[0-9A-Fa-f:]{2,45}(?![\w:])")
_HASH_RE = re.compile(r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Za-z])")
_DOMAIN_RE = re.compile(r"(?<![\w.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9]\b")


@dataclass
class Claims:
    ips: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)  # bare and full forms, lower-case
    domains: list[str] = field(default_factory=list)
    timestamps: list[str] = field(default_factory=list)
    # one tuple of equivalent spellings per user claim (supported if any appears)
    user_groups: list[tuple[str, ...]] = field(default_factory=list)


@dataclass
class ClaimCheck:
    supported: list[str]
    unsupported: list[str]
    checkable: int


def norm_path(p: str) -> str:
    p = p.strip().rstrip(".,;:)]}'\"").lower().replace("\\", "/")
    return re.sub(r"/+", "/", p)


def _blank(text: str, rx: re.Pattern, found: list[str] | None = None, group: int = 0) -> str:
    def sub(m):
        if found is not None:
            found.append(m.group(group))
        return " " * len(m.group(0))
    return rx.sub(sub, text)


def _uniq(items) -> list[str]:
    return list(dict.fromkeys(items))


def extract_claims(text: str) -> Claims:
    text = text or ""
    c = Claims()
    c.hashes = _uniq(h.lower() for h in _HASH_RE.findall(text))
    work = _blank(text, _HASH_RE)

    stamps: list[str] = []
    work = _blank(work, _TS_RE, stamps)
    c.timestamps = _uniq(stamps)

    raw_paths: list[str] = []
    for rx in (_UNC_RE, _WIN_PATH_RE, _UNIX_PATH_RE):
        work = _blank(work, rx, raw_paths)
    c.paths = _uniq(norm_path(p) for p in raw_paths if norm_path(p))

    emails: list[str] = []
    work = _blank(work, _EMAIL_RE, emails)
    for e in emails:
        full = e.lower()
        c.user_groups.append((full, full.split("@", 1)[0]))
    doms: list[tuple[str, str]] = []
    work = _DOMUSER_RE.sub(lambda m: (doms.append((m.group(1), m.group(2))), " " * len(m.group(0)))[1], work)
    for d, u in doms:
        c.user_groups.append((f"{d}/{u}".lower(), u.lower()))
    seen: set = set()
    groups = []
    for g in c.user_groups:
        if g not in seen:
            seen.add(g)
            groups.append(g)
    c.user_groups = groups
    c.users = _uniq(x for g in groups for x in (g[1], g[0]))

    ips: list[str] = []
    for m in _IPV4_RE.finditer(work):
        try:
            ips.append(str(ipaddress.IPv4Address(m.group(0))))
        except ValueError:
            pass
    work = _blank(work, _IPV4_RE)
    for m in _IPV6_RE.finditer(work):
        tok = m.group(0)
        if tok.count(":") >= 2 and re.search(r"[0-9A-Fa-f]", tok):
            try:
                ips.append(str(ipaddress.IPv6Address(tok)))
            except ValueError:
                pass
    c.ips = _uniq(ips)

    domains = []
    for m in _DOMAIN_RE.finditer(work):
        d = m.group(0).lower()
        labels = d.split(".")
        tld = labels[-1]
        if tld in _FILE_EXTS:
            continue  # a file name, not a host
        if tld in _KNOWN_TLDS or (len(labels) >= 3 and tld.isalpha()):
            domains.append(d)
    c.domains = _uniq(domains)
    return c


# --- checking -----------------------------------------------------------------------------

def _norm_hay(s: str) -> str:
    return re.sub(r"/+", "/", s.lower().replace("\\", "/"))


def _haystack(con, ids) -> tuple[str, list[datetime]]:
    ids = [i for i in (ids or []) if i is not None]
    if not ids:
        return "", []
    cur = con.execute("SELECT * FROM events WHERE id IN (SELECT unnest(?::BIGINT[]))", [ids])
    cols = [d[0] for d in cur.description]
    parts: list[str] = []
    stamps: list[datetime] = []
    for row in cur.fetchall():
        for col, v in zip(cols, row):
            if v is None:
                continue
            if col == "ts_utc" and isinstance(v, datetime):
                stamps.append(v if v.tzinfo else v.replace(tzinfo=timezone.utc))
            parts.append(v.isoformat() if isinstance(v, datetime) else str(v))
    return _norm_hay("\n".join(parts)), stamps


def _parse_ts(s: str) -> datetime | None:
    s = s.strip().replace(" ", "T", 1)
    s = re.sub(r"Z$", "+00:00", s)
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _has(hay: str, needle: str, left: str = "", right: str = "") -> bool:
    return re.search(f"{left}{re.escape(needle)}{right}", hay) is not None


def check_finding(con, finding) -> ClaimCheck:
    get = finding.get if hasattr(finding, "get") else lambda k, d=None: getattr(finding, k, d)
    claims = extract_claims(f"{get('title', '') or ''}\n{get('narrative', '') or ''}")
    hay, stamps = _haystack(con, get("event_ids", []) or [])
    supported: list[str] = []
    unsupported: list[str] = []

    def record(label: str, ok: bool):
        (supported if ok else unsupported).append(label)

    for ip in claims.ips:
        record(ip, _has(hay, ip, r"(?<![\w.:])", r"(?![\w:]|\.\d)"))
    for h in claims.hashes:
        record(h, h in hay)
    for p in claims.paths:
        record(p, _norm_hay(p) in hay)
    for g in claims.user_groups:
        record(g[0], any(_has(hay, f, r"(?<![\w])", r"(?![\w])") for f in g))
    for d in claims.domains:
        record(d, _has(hay, d, r"(?<![\w-])", r"(?![\w-])"))
    for t in claims.timestamps:
        dt = _parse_ts(t)
        ok = dt is not None and any(abs(dt - s) <= TS_WINDOW for s in stamps)
        record(t, ok or _norm_hay(t.replace(" ", "t")) in hay or t.lower() in hay)
    return ClaimCheck(supported, unsupported, len(supported) + len(unsupported))
