"""`dfir keys`: store model API keys in the OS credential store (Windows Credential Manager).

The key is read with hidden input and handed to `keystore`; it is never echoed, and status output
says only whether a key is present and where it comes from (never any part of it, its length or a
hash). An environment variable, when set, still takes precedence over the stored key.
"""
from __future__ import annotations

import getpass
from pathlib import Path
from typing import Callable, Optional

import typer

from dfir.llm import keystore

keys_app = typer.Typer(add_completion=False, no_args_is_help=True,
                       pretty_exceptions_show_locals=False,
                       help="Store model API keys securely (Windows Credential Manager).")

PROVIDER_ARG = typer.Argument("anthropic", help="Provider name from models.yaml "
                                                "(anthropic or openai_compat).")
_CONFIG_OPT = typer.Option(None, "--config", help="Directory with models.yaml "
                                                  "(default: the repo's config/, else ./config).")


def read_secret(prompt: str) -> str:
    """Hidden terminal input (tests replace this)."""
    return getpass.getpass(prompt)


def _out(msg: str) -> None:
    typer.echo(msg)


def _err(msg: str, code: int) -> typer.Exit:
    typer.echo(f"error: {msg}", err=True)
    return typer.Exit(code)


def _check_provider(provider: str) -> None:
    if not keystore.known(provider):
        raise _err(f"unknown provider {provider!r} (known: {', '.join(keystore.ENV_VARS)})", 2)


def _no_store_message(provider: str) -> str:
    return (f"no secure credential store is available on this system; set the environment variable "
            f"{keystore.ENV_VARS[provider][0]} instead")


def _env_override(provider: str) -> str | None:
    """The environment variable that currently wins over a stored key, if any (name only)."""
    import os
    for n in keystore.ENV_VARS.get(provider, ()):
        if (os.environ.get(n) or "").strip():
            return n
    return None


@keys_app.command("set")
def set_cmd(provider: str = PROVIDER_ARG) -> None:
    """Ask for the API key (hidden input) and save it in the credential store."""
    _check_provider(provider)
    if not keystore.available():
        raise _err(_no_store_message(provider), 1)
    value = read_secret(f"API key for {keystore.label(provider)} (input hidden): ")
    try:
        keystore.set(provider, value)
    except ValueError as e:
        raise _err(f"{e}; nothing saved", 1)
    except keystore.KeystoreError as e:
        raise _err(str(e), 1)
    _out(f"{provider}: saved to {keystore.store_name()}")
    env = _env_override(provider)
    if env:
        _out(f"note: {env} is set in the environment and is used instead of the stored key")


def _status_providers(config: Optional[Path]) -> list[tuple[str, bool, str | None]]:
    from dfir import doctor
    from dfir.llm import credentials as cr
    cfg = Path(config) if config is not None else doctor.default_config_dir()
    try:
        return [(k.name, k.present, k.source) for k in cr.key_status(cfg / "models.yaml")]
    except Exception:  # noqa: BLE001 - no models.yaml: every provider this tool knows
        out = []
        for p in keystore.ENV_VARS:
            src = keystore.source(p)
            out.append((p, src is not None, src))
        return out


@keys_app.command("status")
def status_cmd(config: Optional[Path] = _CONFIG_OPT) -> None:
    """Per provider: is a key present, and where does it come from? Never the key itself."""
    for name, present, src in _status_providers(config):
        _out(f"{name}: present ({keystore.describe_source(src)})" if present else f"{name}: not set")
    if not keystore.available():
        _out("note: no secure credential store is available on this system; "
             "keys come from environment variables only")


@keys_app.command("delete")
def delete_cmd(provider: str = PROVIDER_ARG) -> None:
    """Delete the stored key."""
    _check_provider(provider)
    try:
        removed = keystore.delete(provider)
    except keystore.KeystoreError as e:
        raise _err(str(e), 1)
    _out(f"{provider}: deleted from {keystore.store_name()}" if removed
         else f"{provider}: no stored key")
    env = _env_override(provider)
    if env:
        _out(f"note: {env} is still set in the environment")


def _probe(provider: str, cred: keystore.Credential) -> None:
    """One tiny real request that needs a valid key (lists models; no tokens are spent)."""
    import os
    if provider == "anthropic":
        import anthropic
        kw = ({"auth_token": cred.value, "api_key": None} if cred.kind == "auth_token"
              else {"api_key": cred.value})
        anthropic.Anthropic(max_retries=0, **kw).models.list(limit=1)
    else:
        import openai
        base = (os.environ.get("DFIR_ALT_BASE_URL") or "").strip()
        if not base:
            raise _err("DFIR_ALT_BASE_URL is not set: cannot reach the OpenAI-compatible provider", 1)
        openai.OpenAI(base_url=base, api_key=cred.value, max_retries=0).models.list()


@keys_app.command("test")
def test_cmd(provider: str = PROVIDER_ARG) -> None:
    """Make one small real API call to check that the provider accepts the key."""
    _check_provider(provider)
    cred = keystore.resolve(provider)
    if cred is None:
        raise _err(f"{provider}: no key (run `dfir keys set {provider}`)", 1)
    try:
        _probe(provider, cred)
    except typer.Exit:
        raise
    except Exception as e:  # noqa: BLE001 - only the type and status are shown, never the message
        status = getattr(e, "status_code", None)
        if status in (401, 403):
            raise _err(f"{provider}: the provider rejected the key ({status})", 1)
        detail = f"{type(e).__name__}" + (f" {status}" if status else "")
        raise _err(f"{provider}: could not check the key ({detail})", 1)
    _out(f"{provider}: key accepted ({keystore.describe_source(cred.source)})")


def prompt_for_key(provider: str, say: Callable[[str], None]) -> bool:
    """Before a run with no credentials: ask for the key (hidden), offer to save it. True when a key
    is now available (saved, or held in memory for this run only)."""
    value = read_secret(f"No API key found for {keystore.label(provider)}. Enter it now to enable AI "
                        "analysis (input hidden, press Enter to skip): ")
    if not (value or "").strip():
        return False
    try:
        value = keystore.validate(value)
    except ValueError as e:
        say(f"warning: {e}: not used")
        return False
    if keystore.available():
        if typer.confirm(f"Save it securely in {keystore.store_name()} for next time?",
                         default=True, err=True):
            try:
                keystore.set(provider, value)
                say(f"{provider}: saved to {keystore.store_name()}")
                return True
            except keystore.KeystoreError as e:
                say(f"warning: {e}; using the key for this run only")
    else:
        say("no secure credential store on this system: using the key for this run only")
    keystore.use_for_session(provider, value)
    return True
