"""Researcher internet policy: a deterministic outgoing-query filter and an audited lookup gate.

Policy A (default): public, non-identifying lookups only. B also allows public IPs and
non-case domains. C is offline. Case hosts, users and domains never leave the machine.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Protocol

from dfir.intake.manifest import Manifest

_BUILTIN = {"system", "local service", "network service", "administrator", "guest", "defaultaccount",
            "wdagutilityaccount", "nt authority", "-", "n/a", "none", "null", "unknown"}
_MAX_QUERY = 300
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

# Known TLD idea: file extensions such as .exe/.dll are not TLDs, so tool names stay allowed.
_TLDS = ("com|net|org|io|info|biz|edu|gov|mil|int|ru|cn|su|tk|cc|xyz|top|site|online|club|me|us|uk|de|fr|nl|"
         "jp|kr|br|in|ir|ua|pl|it|es|ch|se|no|fi|eu|asia|pw|ws|to|ly|example|test|local|corp|lan|internal|"
         "home|intranet|localdomain")
_DOMAIN_RE = re.compile(rf"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:{_TLDS})(?![\w-])", re.I)
_IPV4_RE = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w]|\.\d)")
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I)
_PATH_RE = re.compile(r"(?:(?<![\w])[a-z]:[\\/]|\\\\[\w$.-]|(?:^|\s)~?/[\w.-]+/|(?:^|\s)/(?:etc|home|usr|var|tmp|opt|"
                      r"root|mnt|bin|proc|users)\b)", re.I)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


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


def _add_host(e: CaseEntities, raw: str) -> None:
    h = raw.strip().lower().rstrip(".")
    if not _ok(h):
        return
    e.hosts.add(h)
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


def _has_token(query: str, values: set[str]) -> bool:
    return any(re.search(rf"(?<![\w.-]){re.escape(v)}(?![\w-])", query, re.I) for v in values)


def _ips(query: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    out = []
    for rx in (_IPV4_RE, _IPV6_RE):
        for m in rx.finditer(query):
            try:
                out.append(ipaddress.ip_address(m.group(0)))
            except ValueError:
                pass
    return out


def _non_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if any(ip in n for n in _DOC_NETS):  # documentation ranges stand in for public addresses
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
            or ip.is_unspecified or not ip.is_global)


def check_query(query: str, policy: str, entities: CaseEntities) -> Verdict:
    if policy == "C":
        return Verdict(False, "research policy C: offline")
    q = query.strip()
    if not q or len(query) > _MAX_QUERY or "\n" in query or "\r" in query:
        return Verdict(False, "looks like case text")
    if _has_token(q, entities.hosts):
        return Verdict(False, "query names a case host")
    if _has_token(q, entities.users):
        return Verdict(False, "query names a case user")
    if _has_token(q, entities.domains) or any(
            m.group(0).lower().endswith(tuple(f".{d}" for d in entities.domains))
            for m in _DOMAIN_RE.finditer(q)):  # also subdomains of a case domain
        return Verdict(False, "query names a case domain")
    ips = _ips(q)
    if any(_non_public(ip) for ip in ips):
        return Verdict(False, "query contains a private or reserved IP address")
    if _PATH_RE.search(q):
        return Verdict(False, "query contains a file path")
    if _EMAIL_RE.search(q):
        return Verdict(False, "query contains an email address")
    if policy != "B" and (ips or _DOMAIN_RE.search(q)):
        return Verdict(False, "policy A: no IPs or domains")
    return Verdict(True, "allowed")


def _summary(text: str, n: int = 300) -> str:
    return text if len(text) <= n else text[:n]


class ResearchGate:
    def __init__(self, policy: str, entities: CaseEntities, backend: LookupBackend | None = None,
                 activity: Any = None, records: Any = None) -> None:
        self.policy = policy
        self.entities = entities
        self.backend = backend
        self.activity = activity
        self.records = records

    def _log(self, instance: str, query: str, allowed: bool, reason: str, source: str, result: str,
             status: str) -> None:
        details = {"query": query, "policy": self.policy, "allowed": allowed, "reason": reason,
                   "source": source, "result_summary": _summary(result)}
        if self.activity is not None:
            self.activity.event("analysis", "research_lookup", f"agent:{instance}", "web_lookup",
                                status=status, details=details)
        if self.records is not None:
            self.records.note("research_lookup", **details)

    def lookup(self, query: str, instance: str) -> str:
        verdict = check_query(query, self.policy, self.entities)
        source = self.backend.name if self.backend is not None else "none"
        if not verdict.allowed:
            out = f"blocked by research policy {self.policy}: {verdict.reason}"
            self._log(instance, query, False, verdict.reason, source, out, "done")
            return out
        if self.backend is None:
            out = ("no research backend is configured (offline in this version); "
                   "answer from general knowledge and say so")
            self._log(instance, query, True, verdict.reason, source, out, "done")
            return out
        try:
            out = self.backend.search(query)
        except Exception as exc:  # noqa: BLE001 - a lookup failure must not abort the agent
            out = f"research lookup failed: {exc}"
            self._log(instance, query, True, verdict.reason, source, out, "failed")
            return out
        self._log(instance, query, True, verdict.reason, source, out, "done")
        return out
