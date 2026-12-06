"""Host-name normalisation (Plan H2 M1), one rule in two forms that must not drift: ``host_norm_sql``
(used by the loader when rows are stored) and ``normalise_host`` (its Python mirror, used to
compare an agent's host argument with the stored values)."""
from __future__ import annotations

import re

_IPV4 = re.compile(r"^[0-9]{1,3}([.][0-9]{1,3}){3}$")
_IPV4_SQL = "^[0-9]{1,3}([.][0-9]{1,3}){3}$"


def host_norm_sql(h: str) -> str:
    """SQL: the host name used for grouping and timelines. ``HOST.domain.local`` and ``host`` both
    become ``HOST`` (first DNS label, upper case). IP addresses (IPv4, or anything with a colon) and
    names whose first label is empty are left as they are."""
    return (f"CASE WHEN {h} IS NULL THEN NULL "
            f"WHEN regexp_matches(trim({h}), '{_IPV4_SQL}') OR contains({h}, ':') THEN {h} "
            f"WHEN length(split_part(trim({h}), '.', 1)) = 0 THEN {h} "
            f"ELSE upper(split_part(trim({h}), '.', 1)) END")


def normalise_host(h: str | None) -> str | None:
    """Python mirror of ``host_norm_sql``."""
    if h is None:
        return None
    t = h.strip(" ")
    if _IPV4.match(t) or ":" in h:
        return h
    first = t.split(".", 1)[0]
    return h if not first else first.upper()
