"""Are model credentials there? Checked from the environment before a run, so a missing key is said up
front instead of hours later at the first model call.

Only the *names* of variables are ever reported: a key's value, prefix, length or hash is never read
out, printed, logged or stored.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

NO_CREDENTIALS = ("AI analysis skipped: no model credentials "
                  "(set ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN)")
AUTH_FAILED = "AI analysis failed: the model provider rejected the credentials (401)"
MISSING_EVENT_MESSAGE = (
    "no model credentials: the AI analysis stage will be skipped. Set ANTHROPIC_API_KEY (or "
    "ANTHROPIC_AUTH_TOKEN), e.g. [Environment]::SetEnvironmentVariable('ANTHROPIC_API_KEY','<key>','User') "
    "in PowerShell and open a new terminal, then run again")

ANTHROPIC_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
CHECKED_PROVIDERS = ("anthropic", "openai_compat")

_VAR = re.compile(r"\$\{([^}]+)\}")
_AUTH = re.compile(r"APIStatusError 401\b|AuthenticationError|\b401 Unauthorized\b")


@dataclass(frozen=True)
class ProviderStatus:
    provider: str
    ok: bool | None  # None: a provider whose credentials cannot be checked here
    missing_hint: str = ""  # names of the unset variables, never a value


def _is_set(name: str) -> bool:
    return bool((os.environ.get(name) or "").strip())


def _missing_vars(entry: dict) -> list[str]:
    out: list[str] = []
    for k, v in entry.items():
        if k.endswith("_env") and isinstance(v, str):
            names = [v]
        elif isinstance(v, str):
            names = _VAR.findall(v)
        else:
            continue
        out.extend(n for n in names if not _is_set(n) and n not in out)
    return out


def entry_missing(entry: dict) -> list[str] | None:
    """Unset variable names for one models.yaml entry ([] = usable); None for an unchecked provider."""
    provider = entry.get("provider")
    if provider not in CHECKED_PROVIDERS:
        return None
    missing = _missing_vars(entry)
    if provider == "anthropic" and not any(_is_set(v) for v in ANTHROPIC_ENV):
        missing.insert(0, ANTHROPIC_ENV[0])
    return missing


def _status(entries: list[dict], checkable) -> list[ProviderStatus]:
    by: dict[str, ProviderStatus] = {}
    for e in entries:
        if not isinstance(e, dict):
            continue
        p = str(e.get("provider", "?"))
        missing = entry_missing(e) if checkable(p) else None
        if missing is None:
            st = ProviderStatus(p, None)
        else:
            st = ProviderStatus(p, not missing, ", ".join(missing))
        prev = by.get(p)
        if prev is None or (prev.ok is False and st.ok is not False):
            by[p] = st
    return list(by.values())


def _entries(roles: dict, voters: list) -> list[dict]:
    out = [e for es in (roles or {}).values() for e in (es or [])]
    return out + list(voters or [])


def models_yaml_status(path: Path) -> list[ProviderStatus]:
    """Per provider named in models.yaml: credentials present? (raises OSError / yaml errors)."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return _status(_entries(data.get("roles") or {}, data.get("voters") or []),
                   lambda p: p in CHECKED_PROVIDERS)


def router_status(router) -> list[ProviderStatus]:
    """Like models_yaml_status for a Router; a provider served by an injected (non-default) factory
    is not an environment-key provider and is not checked."""
    from .router import DEFAULT_FACTORIES

    def checkable(p: str) -> bool:
        f = router.factories.get(p)
        return p in CHECKED_PROVIDERS and f is not None and f is DEFAULT_FACTORIES.get(p)
    return _status(_entries(router.roles, router.voters), checkable)


def any_usable(statuses: list[ProviderStatus]) -> bool:
    """True when some provider has credentials (or cannot be checked here)."""
    return any(s.ok is not False for s in statuses)


def explain_model_error(error: str) -> str:
    """The plain-language limitation for a credential rejection (401); other errors unchanged."""
    return AUTH_FAILED if error and _AUTH.search(error) else error
