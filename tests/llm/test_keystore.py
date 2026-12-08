"""The key store: environment first, then the OS credential store; a value is never shown."""
import os

import pytest
from keyring.backends import fail

from dfir.llm import keystore

_VARS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "DFIR_ALT_API_KEY")


def _key(c: str = "k") -> str:
    return c * 40  # low entropy, built at runtime


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for v in _VARS:
        monkeypatch.delenv(v, raising=False)


def test_nothing_anywhere():
    assert keystore.get("anthropic") is None
    assert keystore.source("anthropic") is None
    assert keystore.resolve("anthropic") is None


def test_set_get_delete_in_the_credential_store(memory_keyring):
    keystore.set("anthropic", _key())
    assert memory_keyring.store[("dfir-agent", "anthropic")] == _key()
    assert keystore.get("anthropic") == _key()
    assert keystore.source("anthropic") == "credential-manager"
    assert keystore.delete("anthropic") is True
    assert keystore.get("anthropic") is None and keystore.source("anthropic") is None
    assert keystore.delete("anthropic") is False


def test_environment_wins_over_the_store(monkeypatch):
    keystore.set("anthropic", _key("s"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", _key("e"))
    assert keystore.get("anthropic") == _key("e")
    assert keystore.source("anthropic") == "env"
    assert keystore.resolve("anthropic").kind == "api_key"


def test_auth_token_variable_is_a_token(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", _key("t"))
    c = keystore.resolve("anthropic")
    assert c.kind == "auth_token" and c.source == "env" and c.value == _key("t")


def test_blank_environment_variable_falls_through_to_the_store(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "   ")
    keystore.set("anthropic", _key())
    assert keystore.source("anthropic") == "credential-manager"


def test_explicit_env_names_for_openai_compat(monkeypatch):
    monkeypatch.setenv("MY_ALT_KEY", _key("a"))
    assert keystore.get("openai_compat", ("MY_ALT_KEY",)) == _key("a")
    assert keystore.get("openai_compat") is None  # default name DFIR_ALT_API_KEY is unset
    keystore.set("openai_compat", _key("b"))
    assert keystore.get("openai_compat") == _key("b")


def test_set_never_touches_the_environment():
    before = dict(os.environ)
    keystore.set("anthropic", _key())
    keystore.use_for_session("openai_compat", _key("x"))
    assert dict(os.environ) == before


@pytest.mark.parametrize("bad", ["", "   ", "ab cd" * 10, "abc\tdef" * 5, "x\ny" * 10])
def test_validation_rejects_empty_and_whitespace(bad):
    with pytest.raises(ValueError) as ei:
        keystore.set("anthropic", bad)
    assert bad.strip() == "" or bad not in str(ei.value)
    assert keystore.get("anthropic") is None


def test_outer_whitespace_is_trimmed():
    keystore.set("anthropic", "  " + _key() + "\n")
    assert keystore.get("anthropic") == _key()


def test_unknown_provider_is_rejected():
    with pytest.raises(ValueError):
        keystore.set("nope", _key())


def test_session_key_used_when_nothing_else(memory_keyring):
    keystore.use_for_session("anthropic", _key())
    assert keystore.source("anthropic") == "session"
    assert keystore.get("anthropic") == _key()
    assert memory_keyring.store == {}  # held in memory only
    keystore.delete("anthropic")
    assert keystore.get("anthropic") is None


def test_repr_and_messages_never_carry_the_value(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", _key())
    c = keystore.resolve("anthropic")
    assert _key() not in repr(c) and _key() not in str(c)
    assert _key()[:6] not in repr(c) and str(len(_key())) not in repr(c)


def test_no_usable_backend_degrades_to_env_only(monkeypatch):
    monkeypatch.setattr(keystore, "_BACKEND", fail.Keyring())
    assert keystore.available() is False
    assert keystore.get("anthropic") is None
    with pytest.raises(keystore.KeystoreError) as ei:
        keystore.set("anthropic", _key())
    assert _key() not in str(ei.value)
    assert keystore.delete("anthropic") is False
    monkeypatch.setenv("ANTHROPIC_API_KEY", _key("e"))
    assert keystore.get("anthropic") == _key("e") and keystore.source("anthropic") == "env"


def test_backend_errors_are_not_fatal_and_say_nothing_of_the_value(monkeypatch):
    class Broken(type(keystore._BACKEND)):
        def get_password(self, s, u):
            raise RuntimeError("boom")

        def set_password(self, s, u, p):
            raise RuntimeError("cannot write " + p)  # a backend that leaks into its message

    monkeypatch.setattr(keystore, "_BACKEND", Broken())
    assert keystore.get("anthropic") is None
    with pytest.raises(keystore.KeystoreError) as ei:
        keystore.set("anthropic", _key())
    assert _key() not in str(ei.value)
    assert ei.value.__cause__ is None and ei.value.__suppress_context__


def test_available_with_a_real_backend():
    assert keystore.available() is True


def test_store_name_and_labels():
    assert keystore.SERVICE == "dfir-agent"
    assert keystore.store_name()
    assert keystore.describe_source("env") == "environment variable"
    assert keystore.describe_source("credential-manager") == keystore.store_name()
    assert keystore.label("anthropic") == "Anthropic"
