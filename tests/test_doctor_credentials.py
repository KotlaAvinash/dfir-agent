"""`dfir doctor` model_credentials check: a WARN, never a FAIL, and never the key itself."""
import pytest

from dfir import doctor

_VARS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "DFIR_ALT_MODEL", "DFIR_ALT_BASE_URL",
         "DFIR_ALT_API_KEY")


def _fake_key() -> str:
    return "".join(["ab"] * 6)  # low entropy, built at runtime


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for v in _VARS:
        monkeypatch.delenv(v, raising=False)


def _cfg(tmp_path):
    (tmp_path / "models.yaml").write_text(
        "roles:\n  lead:\n    - {provider: anthropic, model: m}\n"
        '    - {provider: openai_compat, model: "${DFIR_ALT_MODEL}", base_url_env: DFIR_ALT_BASE_URL, '
        "api_key_env: DFIR_ALT_API_KEY}\n", encoding="utf-8")
    return tmp_path


def test_no_credentials_warns(tmp_path):
    lines = doctor.model_credentials_lines(_cfg(tmp_path))
    assert ("[WARN] model_credentials: no credentials for anthropic: the AI analysis stage will be "
            "skipped; run `dfir keys set anthropic` or set ANTHROPIC_API_KEY") in lines
    assert any(l.startswith("[WARN] model_credentials: no credentials for openai_compat") for l in lines)
    assert not any("[FAIL]" in l for l in lines)


def test_credentials_present(tmp_path, monkeypatch):
    key = _fake_key()
    monkeypatch.setenv("ANTHROPIC_API_KEY", key)
    lines = doctor.model_credentials_lines(_cfg(tmp_path))
    assert "[OK] model_credentials: anthropic: credentials present (environment variable)" in lines
    # the alternative is unused while anthropic works: not the "stage will be skipped" warning
    alt = [l for l in lines if "openai_compat" in l]
    assert alt and "will be skipped" not in alt[0]
    text = "\n".join(lines)
    assert key not in text and key[:4] not in text and str(len(key)) not in text


def test_stored_key_is_named_by_its_source(tmp_path):
    from dfir.llm import keystore
    key = "k" * 40
    keystore.set("anthropic", key)
    lines = doctor.model_credentials_lines(_cfg(tmp_path))
    assert (f"[OK] model_credentials: anthropic: credentials present ({keystore.store_name()})"
            in lines)
    text = "\n".join(lines)
    assert key[:4] not in text and "40" not in text


def test_no_credential_store_is_reported(tmp_path, monkeypatch):
    from keyring.backends import fail
    from dfir.llm import keystore
    monkeypatch.setattr(keystore, "_BACKEND", fail.Keyring())
    lines = doctor.model_credentials_lines(_cfg(tmp_path))
    assert any("no secure credential store" in l and "environment variables only" in l for l in lines)


def test_missing_models_yaml_is_a_warning(tmp_path):
    lines = doctor.model_credentials_lines(tmp_path)
    assert len(lines) == 1 and lines[0].startswith("[WARN] model_credentials:")


def test_run_doctor_prints_it_and_still_passes(monkeypatch, tmp_path, capsys):
    from dfir import deps
    from dfir.deps import Dependency, ToolCheck
    from dfir.settings import Settings
    cfg = _cfg(tmp_path)
    (cfg / "settings.yaml").write_text("workers: 1\n", encoding="utf-8")
    monkeypatch.setattr(doctor, "load_settings", lambda p: Settings(workers=1, tools={}))
    monkeypatch.setattr(doctor, "check_tools", lambda s: [ToolCheck("python", True, "3.12")])
    monkeypatch.setattr(doctor, "defender_lines", lambda s: [])
    monkeypatch.setattr(deps, "REGISTRY", [Dependency("python", lambda s: None, required=True)])
    assert doctor.run_doctor(cfg) == 0
    out = capsys.readouterr().out
    assert "[WARN] model_credentials: no credentials for anthropic" in out
