"""Model API keys: the environment variable first, then the OS credential store (Windows Credential
Manager, through `keyring`), then a key entered for this run only.

A key's value is handed only to an SDK client constructor. It is never printed, logged, written to a
file, put into os.environ, or included in an exception message or a repr; status reports carry only
whether a key is present and where it comes from.

Without a usable credential store (e.g. headless Linux with no keyring service) this degrades to the
environment only: lookups find nothing there, and saving raises KeystoreError saying so.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass

SERVICE = "dfir-agent"

# Environment variables per provider, in lookup order. The stored entry's name is the provider.
ENV_VARS: dict[str, tuple[str, ...]] = {
    "anthropic": ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"),
    "openai_compat": ("DFIR_ALT_API_KEY",),
}
TOKEN_VARS = frozenset({"ANTHROPIC_AUTH_TOKEN"})  # bearer tokens, not x-api-key keys
_LABELS = {"anthropic": "Anthropic", "openai_compat": "the OpenAI-compatible provider"}

SOURCE_ENV = "env"
SOURCE_STORE = "credential-manager"
SOURCE_SESSION = "session"

MAX_KEY_CHARS = 4096

_BACKEND = None  # a keyring backend to use instead of the system one (tests set an in-memory one)
_session: dict[str, str] = {}  # keys entered for this run only, never saved


class KeystoreError(Exception):
    """The credential store could not be used. The message never contains a key."""


@dataclass(frozen=True, repr=False, eq=False)
class Credential:
    value: str
    source: str  # SOURCE_ENV | SOURCE_STORE | SOURCE_SESSION
    kind: str  # "api_key" | "auth_token"

    def __repr__(self) -> str:
        return f"Credential(source={self.source!r}, kind={self.kind!r})"

    __str__ = __repr__


def known(provider: str) -> bool:
    return provider in ENV_VARS


def label(provider: str) -> str:
    return _LABELS.get(provider, provider)


def store_name() -> str:
    return "Windows Credential Manager" if sys.platform == "win32" else "the system keyring"


def describe_source(source: str | None) -> str:
    return {SOURCE_ENV: "environment variable", SOURCE_STORE: store_name(),
            SOURCE_SESSION: "entered for this run"}.get(source or "", "not set")


def _keyring():
    """The usable keyring backend, or None when there is none."""
    kr = _BACKEND
    if kr is None:
        try:
            import keyring
            kr = keyring.get_keyring()
        except Exception:  # noqa: BLE001 - not installed / broken config: environment only
            return None
    try:
        from keyring.backends import fail
        if isinstance(kr, fail.Keyring):
            return None
    except ImportError:
        pass
    try:
        if kr.priority <= 0:  # e.g. an empty chainer: no backend to chain
            return None
    except Exception:  # noqa: BLE001
        return None
    return kr


def available() -> bool:
    """Is there an OS credential store to save keys in?"""
    return _keyring() is not None


def validate(value) -> str:
    """The key with outer whitespace trimmed; ValueError (never quoting it) when unusable."""
    if not isinstance(value, str):
        raise ValueError("the key must be text")
    v = value.strip()
    if not v:
        raise ValueError("the key is empty")
    if any(c.isspace() for c in v):
        raise ValueError("the key contains whitespace")
    if len(v) > MAX_KEY_CHARS:
        raise ValueError("the key is too long")
    if not v.isprintable():
        raise ValueError("the key contains control characters")
    return v


def _check_provider(provider: str) -> None:
    if not known(provider):
        raise ValueError(f"unknown provider {provider!r} (known: {', '.join(ENV_VARS)})")


def _stored(provider: str) -> str | None:
    kr = _keyring()
    if kr is None:
        return None
    try:
        v = kr.get_password(SERVICE, provider)
    except Exception:  # noqa: BLE001 - a locked/broken store is "no stored key"
        return None
    return v.strip() if isinstance(v, str) and v.strip() else None


def resolve(provider: str, env_names: tuple[str, ...] | list[str] | None = None) -> Credential | None:
    """The key to use for provider: environment variable(s), then the credential store, then a key
    entered for this run. env_names overrides the provider's default variable names."""
    names = tuple(env_names) if env_names else ENV_VARS.get(provider, ())
    for n in names:
        v = (os.environ.get(n) or "").strip()
        if v:
            return Credential(v, SOURCE_ENV, "auth_token" if n in TOKEN_VARS else "api_key")
    v = _stored(provider)
    if v:
        return Credential(v, SOURCE_STORE, "api_key")
    v = _session.get(provider)
    if v:
        return Credential(v, SOURCE_SESSION, "api_key")
    return None


def get(provider: str, env_names=None) -> str | None:
    c = resolve(provider, env_names)
    return c.value if c else None


def source(provider: str, env_names=None) -> str | None:
    c = resolve(provider, env_names)
    return c.source if c else None


def set(provider: str, value: str) -> None:  # noqa: A001 - the module's API is get/set/delete
    """Save the key in the credential store. ValueError for a bad provider/key, KeystoreError when
    there is no usable store or it refuses."""
    _check_provider(provider)
    v = validate(value)
    kr = _keyring()
    if kr is None:
        raise KeystoreError("no secure credential store is available on this system; "
                            f"set the environment variable {ENV_VARS[provider][0]} instead")
    try:
        kr.set_password(SERVICE, provider, v)
    except Exception as e:  # noqa: BLE001 - the backend's message is not repeated: it could quote the key
        raise KeystoreError(f"could not save the key to {store_name()} ({type(e).__name__})") from None


def delete(provider: str) -> bool:
    """Remove the stored (and any this-run) key. True when something was removed."""
    _check_provider(provider)
    removed = _session.pop(provider, None) is not None
    kr = _keyring()
    if kr is None:
        return removed
    try:
        if kr.get_password(SERVICE, provider) is None:
            return removed
        kr.delete_password(SERVICE, provider)
    except Exception as e:  # noqa: BLE001
        from keyring.errors import PasswordDeleteError
        if isinstance(e, PasswordDeleteError):
            return removed
        raise KeystoreError(f"could not delete the key from {store_name()} ({type(e).__name__})") from None
    return True


def use_for_session(provider: str, value: str) -> None:
    """Use this key for the rest of this process only; it is never saved."""
    _check_provider(provider)
    _session[provider] = validate(value)
