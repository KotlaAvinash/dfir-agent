"""`dfir keys set|status|delete|test`: hidden input, the OS credential store, never the value."""
import re
from types import SimpleNamespace as NS

import pytest
from keyring.backends import fail
from typer.testing import CliRunner

from dfir import keys_cli
from dfir.cli import app
from dfir.llm import keystore

_VARS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "DFIR_ALT_MODEL", "DFIR_ALT_BASE_URL",
         "DFIR_ALT_API_KEY")


def _key(c: str = "k") -> str:
    return c * 40  # low entropy, built at runtime


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for v in _VARS:
        monkeypatch.delenv(v, raising=False)


@pytest.fixture
def cfg(tmp_path):
    (tmp_path / "models.yaml").write_text(
        "roles:\n  lead:\n    - {provider: anthropic, model: m}\n"
        '    - {provider: openai_compat, model: "${DFIR_ALT_MODEL}", base_url_env: DFIR_ALT_BASE_URL, '
        "api_key_env: DFIR_ALT_API_KEY}\n", encoding="utf-8")
    return tmp_path


def _secret(monkeypatch, value):
    prompts = []
    monkeypatch.setattr(keys_cli, "read_secret", lambda p: prompts.append(p) or value)
    return prompts


def _invoke(*args):
    return CliRunner().invoke(app, ["keys", *args])


def _no_value(res, key=None):
    key = key or _key()
    assert key not in res.output and key[:4] not in res.output
    assert not re.search(rf"(?<!\d){len(key)}(?!\d)", res.output)


def test_set_defaults_to_anthropic_and_saves(monkeypatch, memory_keyring):
    prompts = _secret(monkeypatch, _key())
    res = _invoke("set")
    assert res.exit_code == 0, res.output
    assert memory_keyring.store[("dfir-agent", "anthropic")] == _key()
    assert f"saved to {keystore.store_name()}" in res.output
    assert prompts and "hidden" in prompts[0]
    _no_value(res)


def test_set_other_provider(monkeypatch, memory_keyring):
    _secret(monkeypatch, _key("o"))
    res = _invoke("set", "openai_compat")
    assert res.exit_code == 0, res.output
    assert memory_keyring.store[("dfir-agent", "openai_compat")] == _key("o")


@pytest.mark.parametrize("bad", ["", "   ", "ab cd" * 8])
def test_set_rejects_empty_and_whitespace(monkeypatch, memory_keyring, bad):
    _secret(monkeypatch, bad)
    res = _invoke("set")
    assert res.exit_code != 0
    assert memory_keyring.store == {}
    if bad.strip():
        assert bad not in res.output


def test_set_unknown_provider(monkeypatch, memory_keyring):
    prompts = _secret(monkeypatch, _key())
    res = _invoke("set", "nope")
    assert res.exit_code == 2 and not prompts and memory_keyring.store == {}


def test_set_without_a_credential_store(monkeypatch):
    monkeypatch.setattr(keystore, "_BACKEND", fail.Keyring())
    prompts = _secret(monkeypatch, _key())
    res = _invoke("set")
    assert res.exit_code == 1 and not prompts
    assert "no secure credential store" in res.output and "ANTHROPIC_API_KEY" in res.output


def test_set_notes_an_environment_variable_that_wins(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", _key("e"))
    _secret(monkeypatch, _key())
    res = _invoke("set")
    assert res.exit_code == 0 and "ANTHROPIC_API_KEY" in res.output
    _no_value(res, _key("e"))


def test_status_shows_presence_and_source_only(monkeypatch, cfg):
    keystore.set("anthropic", _key())
    res = _invoke("status", "--config", str(cfg))
    assert res.exit_code == 0, res.output
    assert f"anthropic: present ({keystore.store_name()})" in res.output
    assert "openai_compat: not set" in res.output
    _no_value(res)
    monkeypatch.setenv("ANTHROPIC_API_KEY", _key("e"))
    res = _invoke("status", "--config", str(cfg))
    assert "anthropic: present (environment variable)" in res.output
    _no_value(res, _key("e"))


def test_status_without_a_credential_store(monkeypatch, cfg):
    monkeypatch.setattr(keystore, "_BACKEND", fail.Keyring())
    res = _invoke("status", "--config", str(cfg))
    assert res.exit_code == 0 and "no secure credential store" in res.output


def test_delete(memory_keyring):
    keystore.set("anthropic", _key())
    res = _invoke("delete")
    assert res.exit_code == 0 and memory_keyring.store == {}
    assert "deleted" in res.output
    res = _invoke("delete")
    assert res.exit_code == 0 and "no stored key" in res.output


class _StubAnthropic:
    calls: list = []
    fail_with = None

    def __init__(self, **kw):
        _StubAnthropic.calls.append(kw)
        self.models = NS(list=self._list)

    def _list(self, **kw):
        if _StubAnthropic.fail_with is not None:
            raise _StubAnthropic.fail_with
        return NS(data=[])


def test_test_makes_one_call_with_the_key(monkeypatch):
    import anthropic
    _StubAnthropic.calls, _StubAnthropic.fail_with = [], None
    monkeypatch.setattr(anthropic, "Anthropic", _StubAnthropic)
    keystore.set("anthropic", _key())
    res = _invoke("test")
    assert res.exit_code == 0, res.output
    assert len(_StubAnthropic.calls) == 1 and _StubAnthropic.calls[0]["api_key"] == _key()
    assert "accepted" in res.output
    _no_value(res)


def test_test_reports_a_rejected_key(monkeypatch):
    import anthropic
    import httpx2 as httpx
    req = httpx.Request("GET", "https://api.anthropic.com/v1/models")
    err = anthropic.AuthenticationError("invalid x-api-key", response=httpx.Response(401, request=req),
                                        body=None)
    _StubAnthropic.calls, _StubAnthropic.fail_with = [], err
    monkeypatch.setattr(anthropic, "Anthropic", _StubAnthropic)
    keystore.set("anthropic", _key())
    res = _invoke("test")
    assert res.exit_code == 1 and "rejected" in res.output and "401" in res.output
    _no_value(res)


def test_crash_tracebacks_never_show_local_variables():
    # a key held in a local (prompt, SDK constructor) must not reach stderr or a run log on a crash
    from dfir.cli import app as main_app
    assert main_app.pretty_exceptions_show_locals is False
    assert keys_cli.keys_app.pretty_exceptions_show_locals is False


def test_test_without_a_key():
    res = _invoke("test")
    assert res.exit_code == 1 and "no key" in res.output
