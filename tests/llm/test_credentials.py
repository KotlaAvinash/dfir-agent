"""Model credential checks (no key value is ever read out, printed or hashed; no API call)."""
from pathlib import Path

import pytest

from dfir.llm import credentials as cr
from dfir.llm.router import Router

_VARS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "DFIR_ALT_MODEL", "DFIR_ALT_BASE_URL",
         "DFIR_ALT_API_KEY")


def _fake_key() -> str:
    return "-".join(["fake"] * 4)  # low entropy, built at runtime


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for v in _VARS:
        monkeypatch.delenv(v, raising=False)


def _models(tmp_path: Path) -> Path:
    p = tmp_path / "models.yaml"
    p.write_text(
        "roles:\n  lead:\n"
        "    - {provider: anthropic, model: m1, effort: high}\n"
        '    - {provider: openai_compat, model: "${DFIR_ALT_MODEL}", base_url_env: DFIR_ALT_BASE_URL, '
        "api_key_env: DFIR_ALT_API_KEY}\n", encoding="utf-8")
    return p


def test_no_credentials_for_any_provider(tmp_path):
    st = cr.models_yaml_status(_models(tmp_path))
    assert [(s.provider, s.ok) for s in st] == [("anthropic", False), ("openai_compat", False)]
    assert not cr.any_usable(st)
    assert "ANTHROPIC_API_KEY" in st[0].missing_hint
    assert "DFIR_ALT_MODEL" in st[1].missing_hint


@pytest.mark.parametrize("var", ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"])
def test_anthropic_key_or_token(tmp_path, monkeypatch, var):
    monkeypatch.setenv(var, _fake_key())
    st = cr.models_yaml_status(_models(tmp_path))
    assert st[0].ok is True and cr.any_usable(st)


def test_blank_key_is_not_a_credential(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "   ")
    assert not cr.any_usable(cr.models_yaml_status(_models(tmp_path)))


def test_openai_compat_needs_all_its_variables(tmp_path, monkeypatch):
    monkeypatch.setenv("DFIR_ALT_MODEL", "alt")
    monkeypatch.setenv("DFIR_ALT_BASE_URL", "http://localhost:1")
    st = cr.models_yaml_status(_models(tmp_path))
    assert st[1].ok is False and "DFIR_ALT_API_KEY" in st[1].missing_hint
    monkeypatch.setenv("DFIR_ALT_API_KEY", _fake_key())
    st = cr.models_yaml_status(_models(tmp_path))
    assert st[1].ok is True and cr.any_usable(st)


def test_status_text_never_contains_the_key(tmp_path, monkeypatch):
    key = _fake_key()
    monkeypatch.setenv("ANTHROPIC_API_KEY", key)
    monkeypatch.setenv("DFIR_ALT_API_KEY", key)
    st = cr.models_yaml_status(_models(tmp_path))
    assert key not in repr(st)


def test_unknown_provider_with_custom_factory_counts_as_usable(tmp_path):
    p = tmp_path / "models.yaml"
    p.write_text("roles:\n  lead:\n    - {provider: fake, model: f}\n", encoding="utf-8")
    r = Router(p, factories={"fake": lambda c: None})
    assert cr.any_usable(cr.router_status(r))


def test_router_with_injected_anthropic_factory_is_not_checked(tmp_path):
    """A test double registered under a known provider name is not an env-key provider."""
    r = Router(_models(tmp_path), factories={"anthropic": lambda c: None})
    assert cr.any_usable(cr.router_status(r))


def test_router_with_default_factories_is_checked(tmp_path):
    r = Router(_models(tmp_path))
    assert not cr.any_usable(cr.router_status(r))


def test_voters_count(tmp_path, monkeypatch):
    p = tmp_path / "models.yaml"
    p.write_text("roles:\n  lead:\n    - {provider: anthropic, model: m}\n"
                 "voters:\n  - {provider: openai_compat, model: v, base_url_env: DFIR_ALT_BASE_URL, "
                 "api_key_env: DFIR_ALT_API_KEY}\n", encoding="utf-8")
    assert [s.provider for s in cr.models_yaml_status(p)] == ["anthropic", "openai_compat"]


@pytest.mark.parametrize("err", [
    "all providers failed for role 'lead': anthropic: anthropic APIStatusError 401: Error code: 401",
    "anthropic AuthenticationError: invalid x-api-key",
    "openai APIStatusError 401: unauthorized",
])
def test_auth_failure_is_explained(err):
    assert cr.explain_model_error(err) == cr.AUTH_FAILED


@pytest.mark.parametrize("err", ["provider down", "anthropic APIStatusError 529: overloaded",
                                 "anthropic APIStatusError 4010: odd", ""])
def test_other_failures_are_left_alone(err):
    assert cr.explain_model_error(err) == err


def test_messages():
    assert cr.NO_CREDENTIALS == ("AI analysis skipped: no model credentials "
                                 "(set ANTHROPIC_API_KEY or run `ant auth login`)")
    assert cr.AUTH_FAILED == "AI analysis failed: the model provider rejected the credentials (401)"
