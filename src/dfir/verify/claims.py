"""Claim-level verification: facts a finding states must appear in the events it cites.

A finding's title and narrative are scanned for checkable claims (IPs, hashes, paths,
users, domains, timestamps). Each claim must be found, after normalisation, in the
columns or ``extra`` JSON of at least one cited event; otherwise it is "unsupported".
Normalisation is deliberately forgiving (case, ``\\`` vs ``/``, ``DOMAIN\\user`` vs
``user``) so format differences never cause a false rejection.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

TS_WINDOW = timedelta(seconds=60)

_KNOWN_TLDS = {
    "com", "net", "org", "io", "edu", "gov", "mil", "info", "biz", "ru", "cn", "de", "uk", "us",
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "onion", "local", "lan", "corp", "fr", "nl",
    "br", "jp", "kr", "ir", "su", "pw", "club", "site", "online",
}
_FILE_EXTS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jse", "lnk", "txt", "log", "evtx", "dat",
    "tmp", "zip", "rar", "7z", "doc", "docx", "xls", "xlsx", "pdf", "ini", "cfg", "conf", "json",
    "xml", "csv", "db", "sqlite", "py", "sh", "pf", "hve", "reg", "msi", "scr", "jar", "bin", "img",
    "iso", "cc", "sh", "me", "co", "in", "c", "h", "cpp", "cs", "go", "rb", "pl", "vhd", "vhdx", "e01", "raw", "pcap", "html", "htm", "php", "asp", "aspx", "tar", "gz",
}

_VERSION_BEFORE = re.compile(r"(?:version|ver|build|release|rev)[\s:=]*$", re.I)
_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?")
# backtick and `*` end a path (markdown code/emphasis); `_` can lead one (``_C:\x_``)
_WIN_PATH_RE = re.compile(r"(?<![A-Za-z0-9\\])[A-Za-z]:[\\/][^\s\"'<>|*?`]+")
_UNC_RE = re.compile(r"(?<![A-Za-z0-9\\])\\\\[\w.$-]+\\[^\s\"'<>|*?`]+")
_UNIX_PATH_RE = re.compile(r"(?<![\w/:.\\-])/(?:[\w.~$@%+-]+/)+[\w.~$@%+-]+")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_DOMUSER_RE = re.compile(r"(?<![\w\\])([A-Za-z0-9][\w.-]*)\\([\w.$-]+)(?![\w\\])")
_HIVE = r"(?:HKLM|HKCU|HKU|HKCR|HKCC|HKEY_[A-Z_]+)"
_REG_RE = re.compile(r"(?<![A-Za-z0-9\\])(?i:" + _HIVE + r")(?:\\[^\s\"'<>|*?`\\]+)+")
_HIVE_ALIAS = {"hkey_local_machine": "hklm", "hkey_current_user": "hkcu", "hkey_users": "hku",
               "hkey_classes_root": "hkcr", "hkey_current_config": "hkcc"}
# left-hand names marking a relative path (System32\drivers), not a DOMAIN\user
_PATH_DIRS = {"system32", "syswow64", "windows", "temp", "tmp", "users", "programdata", "appdata", "drivers",
              "microsoft", "software", "system", "winsxs", "inetpub", "roaming", "local", "locallow",
              "startup", "tasks", "downloads", "desktop", "documents", "etc", "logs", "config"}
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_IPV6_RE = re.compile(r"(?<![\w:])[0-9A-Fa-f:]{2,45}(?![\w:])")
_HASH_RE = re.compile(r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Za-z])")
_DOMAIN_RE = re.compile(r"(?<![\w.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9]\b")
_URL_HOST_RE = re.compile(
    r"(?i:\b[a-z][a-z0-9+.-]*://(?:[^/\s@]*@)?|\b(?:host|hostname|domain|fqdn|query|queryname|qname)\s*[=:]\s*[\"']?)"
    r"([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)")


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


def _aliases(s: str) -> str:
    for long, short in _HIVE_ALIAS.items():
        s = s.replace(long + "/", short + "/")
    return s


def norm_path(p: str) -> str:
    p = p.strip().strip("`*_").rstrip(".,;:)]}'\"`*_").lower().replace("\\", "/")  # strip markdown wrappers + prose punctuation
    return _aliases(re.sub(r"/+", "/", p))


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
    for rx in (_UNC_RE, _WIN_PATH_RE, _REG_RE, _UNIX_PATH_RE):
        work = _blank(work, rx, raw_paths)
    c.paths = _uniq(norm_path(p) for p in raw_paths if norm_path(p))

    emails: list[str] = []
    work = _blank(work, _EMAIL_RE, emails)
    for e in emails:
        full = e.lower()
        c.user_groups.append((full, full.split("@", 1)[0]))
    doms: list[tuple[str, str]] = []
    rel: list[str] = []

    def domuser(m):
        if m.group(1).lower() in _PATH_DIRS:  # System32\drivers: a relative path, not a user
            rel.append(m.group(0))
        else:
            doms.append((m.group(1), m.group(2)))
        return " " * len(m.group(0))
    work = _DOMUSER_RE.sub(domuser, work)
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
        if _VERSION_BEFORE.search(work[:m.start()]):
            continue  # "version 1.2.3.4" / "build 10.0.19041.1"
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
    # hosts named by URL or by an explicit host/domain/query field are domain claims whatever
    # their TLD (a .cc/.co/.app C2 host); the TLD list below only guards bare tokens
    for m in _URL_HOST_RE.finditer(work):
        h = m.group(1).lower().strip(".")
        if "." in h and not h.rsplit(".", 1)[1].isdigit():
            domains.append(h)
    work = _blank(work, _URL_HOST_RE)
    for m in _DOMAIN_RE.finditer(work):
        raw = m.group(0)
        if re.fullmatch(r"[A-Z][a-z0-9]+\.NET", raw):
            continue  # ".NET" product name, not a TLD
        d = raw.lower()
        labels = d.split(".")
        tld = labels[-1]
        if tld in _FILE_EXTS:
            continue  # a file name, not a host
        if tld in _KNOWN_TLDS:
            domains.append(d)
    c.domains = _uniq(domains)
    return c


# --- checking -----------------------------------------------------------------------------

def _norm_hay(s: str) -> str:
    return _aliases(re.sub(r"/+", "/", s.lower().replace("\\", "/")))


_HAY_V4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_HAY_RUN = re.compile(r"[0-9a-f:]{3,}")


def _hay_ips(hay: str) -> set[str]:
    """Canonical IPs present in event text (handles ip:port, src:ip, ::ffff:ip, expanded IPv6)."""
    out: set[str] = set()
    for m in _HAY_V4.finditer(hay):
        try:
            out.add(str(ipaddress.IPv4Address(m.group(0))))
        except ValueError:
            pass
    for m in _HAY_RUN.finditer(hay):
        run = m.group(0)
        if run.count(":") < 2:
            continue
        for i in range(min(len(run), 6)):  # a label such as "src:" can glue hex letters onto the address
            for j in range(len(run), i + 2, -1):
                tok = run[i:j]
                if tok.count(":") >= 2 and "::" in tok or tok.count(":") == 7:
                    try:
                        out.add(str(ipaddress.IPv6Address(tok)))
                        break  # longest valid candidate for this start
                    except ValueError:
                        pass
    return out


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
            s = v.isoformat() if isinstance(v, datetime) else str(v)
            parts.append(s)
            if isinstance(v, str) and v[:1] in "{[":
                # JSON columns (extra) are stored with ensure_ascii=True, so "Ü" stands for "Ü";
                # add the decoded form so non-ASCII values in extra can be matched
                try:
                    parts.append(json.dumps(json.loads(v), ensure_ascii=False))
                except ValueError:
                    pass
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
    hay_ips = _hay_ips(hay)
    supported: list[str] = []
    unsupported: list[str] = []

    def record(label: str, ok: bool):
        (supported if ok else unsupported).append(label)

    for ip in claims.ips:
        record(ip, ip in hay_ips)
    for h in claims.hashes:
        record(h, _has(hay, h, r"(?<![0-9a-z])", r"(?![0-9a-z])"))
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
