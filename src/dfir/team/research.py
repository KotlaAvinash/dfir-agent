"""Researcher internet policy: a deterministic outgoing-query filter and an audited lookup gate.

Policy A (default): public, non-identifying lookups only. B also allows public IPs and
non-case domains. C is offline. Case hosts, users and domains never leave the machine.
The filter is a leak-prevention control, so it fails closed: it normalises the query
(NFKC, zero-width characters, percent-encoding, ideographic full stops) before matching and accepts false positives.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import unquote

from dfir.intake.manifest import Manifest

_BUILTIN = {"system", "local service", "network service", "administrator", "guest", "defaultaccount",
            "wdagutilityaccount", "nt authority", "-", "n/a", "none", "null", "unknown"}
_MAX_QUERY = 300
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

# Under policy A a dotted token whose last label is alphabetic is a domain unless that label is a
# file extension. (.zip and .mov are real TLDs and deliberately not listed.)
_FILE_EXTS = frozenset("""
exe dll sys ps1 psm1 psd1 bat cmd vbs vbe js jse wsf hta lnk msi msp scr jar py sh dmp evtx evt etl pf dat
hve log txt ini xml json csv rar iso img vhd vhdx doc docx docm xls xlsx xlsm ppt pptx pdf tmp bin cfg conf
reg db sqlite mdb pst ost mem raw e01 dit pcap pcapng jpg jpeg png gif html htm yml yaml md rtf cab gz tar
tgz bak old url ocx drv cpl inf job tbl sdb
""".split()) | {"7z"}
_LABEL = r"\w(?:[\w-]*\w)?"
_DOTTED_RE = re.compile(rf"(?<![\w.-]){_LABEL}(?:\.{_LABEL})+(?![\w-])")
_IPISH_RE = re.compile(r"(?<![\w.])\d+(?:\.\d+)+(?![\w-])")
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I)
_INT_RE = re.compile(r"(?<![\w.])\d{8,}(?![\w.])")
_HEX_RE = re.compile(r"(?<![\w.])0x[0-9a-f]{1,8}(?![\w.])", re.I)
_HASH_LENGTHS = {32, 40, 64, 128}
_PATH_RE = re.compile(
    r"(?:(?<![\w])[a-z]:[\\/]"                       # C:\ or C:/
    r"|\\\\[\w$.-]"                                  # \\unc\share
    r"|(?<![\w\\])\\[\w$.-]+\\"                      # rooted \Users\x
    r"|(?<![\w.])~?/[\w.$-]+/"                       # /home/x, '/etc/x', path:/home/x
    r"|(?<![\w.])/(?:etc|home|usr|var|tmp|opt|root|mnt|bin|proc|users)\b)", re.I)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_SEPARATORS = re.compile(r"[_\-.\s]")
# ideographic, fullwidth and halfwidth ideographic full stops: label separators in IDNA
_DOTS = str.maketrans({"。": ".", "．": ".", "｡": "."})
_HEX_LABEL = re.compile(r"0x[0-9a-f]*")


@dataclass
class CaseEntities:
    hosts: set[str] = field(default_factory=set)
    users: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)


@dataclass
class Verdict:
    allowed: bool
    reason: str


class LookupBackend(Protocol):
    name: str

    def search(self, query: str) -> str: ...


def _ok(v: str) -> bool:
    return len(v) >= 3 and v not in _BUILTIN


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _add_host(e: CaseEntities, raw: str) -> None:
    h = raw.strip().lower().rstrip(".")
    if not _ok(h):
        return
    e.hosts.add(h)
    if _is_ip(h):  # an IP stored as a host has no short name or parent domains
        return
    labels = h.split(".")
    if len(labels) > 1:
        if _ok(labels[0]):
            e.hosts.add(labels[0])
        for i in range(1, len(labels) - 1):  # every parent suffix with >= 2 labels
            e.domains.add(".".join(labels[i:]))


def _add_user(e: CaseEntities, raw: str) -> None:
    u = raw.strip().lower()
    if not u:
        return
    if "\\" in u:
        dom, u = u.split("\\", 1)
        if _ok(dom):
            e.domains.add(dom)
    elif "@" in u:
        u, dom = u.split("@", 1)
        if _ok(dom):
            e.domains.add(dom)
    if _ok(u):
        e.users.add(u)


def case_entities(con: Any, manifest: Manifest | None = None) -> CaseEntities:
    e = CaseEntities()
    for (h,) in con.execute("SELECT DISTINCT host FROM events WHERE host IS NOT NULL").fetchall():
        _add_host(e, h)
    # the loader stores `host` as the short upper-case name and keeps the original (e.g. an FQDN)
    # in extra.host_raw; both must be blocked from external lookups
    for (h,) in con.execute("SELECT DISTINCT json_extract_string(extra, '$.host_raw') FROM events "
                            "WHERE json_extract_string(extra, '$.host_raw') IS NOT NULL").fetchall():
        _add_host(e, h)
    for (u,) in con.execute("SELECT DISTINCT user FROM events WHERE user IS NOT NULL").fetchall():
        _add_user(e, u)
    for kind, value in con.execute("SELECT DISTINCT kind, value FROM entities "
                                   "WHERE value IS NOT NULL AND kind IN ('host','user','domain')").fetchall():
        if kind == "host":
            _add_host(e, value)
        elif kind == "user":
            _add_user(e, value)
        elif _ok(value.strip().lower()):
            e.domains.add(value.strip().lower())
    if manifest is not None:
        for item in manifest.items:
            if item.host:
                _add_host(e, item.host)
    return e


def _normalise(query: str) -> str:
    q = query
    for _ in range(2):  # percent-decode (twice: %2577 -> %77 -> w)
        q = unquote(q)
    q = unicodedata.normalize("NFKC", q)
    q = "".join(c for c in q if unicodedata.category(c) != "Cf")  # zero-width and other format chars
    return q.translate(_DOTS).lower()


def _has_control(text: str) -> bool:
    return any(unicodedata.category(c) in ("Cc", "Zl", "Zp") for c in text)


def _has_token(q: str, values: set[str]) -> bool:
    return any(re.search(rf"(?<![\w.-]){re.escape(v)}(?![\w-])", q) for v in values)


def _has_squashed(q: str, values: set[str]) -> bool:
    squashed = _SEPARATORS.sub("", q)
    for v in values:
        s = _SEPARATORS.sub("", v)
        if len(s) >= 4 and s in squashed:
            return True
    return False


def _in_case_domain(q: str, domains: set[str]) -> bool:
    for m in _DOTTED_RE.finditer(q):
        tok = m.group(0)
        if any(tok == d or tok.endswith("." + d) for d in domains):
            return True
    return False


def _is_domain(tok: str) -> bool:
    last = tok.rsplit(".", 1)[1]
    if last.startswith("xn--"):
        return True
    return len(last) >= 2 and last.isalpha() and last not in _FILE_EXTS


def _ip_findings(q: str) -> tuple[list[Any], bool]:
    """Parsed IPs (any notation seen) and whether an IP-shaped token could not be parsed."""
    ips: list[Any] = []
    malformed = False
    for m in _IPISH_RE.finditer(q):
        try:
            ips.append(ipaddress.ip_address(m.group(0)))
        except ValueError:
            malformed = True  # short forms (10.1), leading zeros (010.0.0.5), out-of-range octets
    for m in _DOTTED_RE.finditer(q):  # hex octets (0x0a.0.0.5) resolve as IPs in many resolvers
        if any(_HEX_LABEL.fullmatch(label) for label in m.group(0).split(".")):
            malformed = True
    for m in _IPV6_RE.finditer(q):
        try:
            ips.append(ipaddress.ip_address(m.group(0)))
        except ValueError:
            pass
    for m in _INT_RE.finditer(q):
        n = int(m.group(0))
        if n < 2 ** 32 and len(m.group(0)) not in _HASH_LENGTHS:
            ips.append(ipaddress.IPv4Address(n))
    for m in _HEX_RE.finditer(q):
        ips.append(ipaddress.IPv4Address(int(m.group(0), 16)))
    return ips, malformed


def _non_public(ip: Any) -> bool:
    if any(ip in n for n in _DOC_NETS if ip.version == 4):  # documentation ranges stand in for public
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
            or ip.is_unspecified or not ip.is_global)


def normalise_policy(policy: str) -> str:
    p = str(policy).strip().upper()
    return p if p in ("A", "B", "C") else "C"  # unknown values fail closed


def check_query(query: str, policy: str, entities: CaseEntities) -> Verdict:
    policy = normalise_policy(policy)
    if policy == "C":
        return Verdict(False, "research policy C: offline")
    if not query.strip() or len(query) > _MAX_QUERY or _has_control(query):
        return Verdict(False, "looks like case text")
    q = _normalise(query)
    if _has_control(q):
        return Verdict(False, "looks like case text")
    if _has_token(q, entities.hosts) or _has_squashed(q, entities.hosts):
        return Verdict(False, "query names a case host")
    if _has_token(q, entities.users) or _has_squashed(q, entities.users):
        return Verdict(False, "query names a case user")
    if (_has_token(q, entities.domains) or _in_case_domain(q, entities.domains)
            or _has_squashed(q, entities.domains)):
        return Verdict(False, "query names a case domain")
    ips, malformed = _ip_findings(q)
    if malformed or any(_non_public(ip) for ip in ips):
        return Verdict(False, "query contains a private, reserved or malformed IP address")
    if _PATH_RE.search(q):
        return Verdict(False, "query contains a file path")
    if _EMAIL_RE.search(q):
        return Verdict(False, "query contains an email address")
    if policy == "A":
        big_int = any(int(m.group(0)) >= 2 ** 24 and len(m.group(0)) not in _HASH_LENGTHS
                      for m in _INT_RE.finditer(q))
        if ips or big_int or _HEX_RE.search(q) or any(_is_domain(m.group(0)) for m in _DOTTED_RE.finditer(q)):
            return Verdict(False, "policy A: no IPs or domains")
    return Verdict(True, "allowed")


def _summary(text: str, n: int = 300) -> str:
    return text if len(text) <= n else text[:n]


class ResearchGate:
    def __init__(self, policy: str, entities: CaseEntities, backend: LookupBackend | None = None,
                 activity: Any = None, records: Any = None) -> None:
        self.policy = normalise_policy(policy)
        self.entities = entities
        self.backend = backend
        self.activity = activity
        self.records = records

    def _log(self, kind: str, instance: str, query: str, allowed: bool, reason: str, source: str,
             result: str, status: str) -> None:
        details = {"query": query, "policy": self.policy, "allowed": allowed, "reason": reason,
                   "source": source, "result_summary": _summary(result)}
        if self.activity is not None:
            self.activity.event("analysis", kind, f"agent:{instance}", "web_lookup",
                                status=status, details=details)
        if self.records is not None:
            self.records.note(kind, **details)

    def lookup(self, query: str, instance: str) -> str:
        verdict = check_query(query, self.policy, self.entities)
        source = self.backend.name if self.backend is not None else "none"
        if not verdict.allowed:
            out = f"blocked by research policy {self.policy}: {verdict.reason}"
            self._log("research_lookup", instance, query, False, verdict.reason, source, out, "done")
            return out
        if self.backend is None:
            out = ("no research backend is configured (offline in this version); "
                   "answer from general knowledge and say so")
            self._log("research_lookup", instance, query, True, verdict.reason, source, out, "done")
            return out
        # audit before the query leaves the machine ("started" is reserved by the activity log)
        self._log("research_lookup_sent", instance, query, True, verdict.reason, source, "", "done")
        try:
            out = self.backend.search(query)
        except Exception as exc:  # noqa: BLE001 - a lookup failure must not abort the agent
            out = f"research lookup failed: {exc}"
            self._log("research_lookup", instance, query, True, verdict.reason, source, out, "failed")
            return out
        self._log("research_lookup", instance, query, True, verdict.reason, source, out, "done")
        return out
