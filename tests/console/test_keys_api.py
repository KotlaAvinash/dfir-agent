"""Console key endpoints: status, store, delete. Same auth as every mutating endpoint; the value is
never echoed, logged or written anywhere but the credential store."""
from __future__ import annotations

import json

import pytest
from keyring.backends import fail

from dfir.console.runs import RunManager
from dfir.console.server import ConsoleServer
from dfir.llm import keystore

from .test_server import TOKEN, req

_VARS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "DFIR_ALT_API_KEY")


def _key(c: str = "k") -> str:
    return c * 40  # low entropy, built at runtime


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for v in _VARS:
        monkeypatch.delenv(v, raising=False)


@pytest.fixture
def server(tmp_path, case_root):
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "models.yaml").write_text(
        "roles:\n  lead:\n    - {provider: anthropic, model: m}\n", encoding="utf-8")
    runs = RunManager(holder=lambda d: None, runtime_dir=tmp_path / "rt", config=cfg)
    srv = ConsoleServer(case_root, port=0, token=TOKEN, runs=runs, static_dir=tmp_path)
    srv.start_in_thread()
    try:
        yield srv
    finally:
        srv.shutdown()


def _post(srv, path, obj=None, *, raw=None, headers=None, **kw):
    body = raw if raw is not None else json.dumps(obj).encode()
    h = {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{srv.port}", **(headers or {})}
    return req(srv, "POST", path, body=body, headers=h, **kw)


def test_status_lists_configured_providers(server):
    r, body = req(server, "GET", "/api/keys/status")
    assert r.status == 200 and r.getheader("Cache-Control") == "no-store"
    assert json.loads(body) == {"providers": [{"name": "anthropic", "present": False, "source": None}]}
    keystore.set("anthropic", _key())
    r, body = req(server, "GET", "/api/keys/status")
    assert json.loads(body) == {"providers": [
        {"name": "anthropic", "present": True, "source": "credential-manager"}]}
    assert _key().encode() not in body and b"40" not in body


def test_store_a_key(server, memory_keyring, capfd):
    r, body = _post(server, "/api/keys/anthropic", {"value": _key()})
    assert r.status == 200, body
    assert json.loads(body) == {"ok": True}
    assert memory_keyring.store[("dfir-agent", "anthropic")] == _key()
    out, err = capfd.readouterr()
    assert _key() not in out and _key() not in err


def test_delete_a_key(server, memory_keyring):
    keystore.set("anthropic", _key())
    r, body = req(server, "DELETE", "/api/keys/anthropic",
                  headers={"Origin": f"http://127.0.0.1:{server.port}"})
    assert r.status == 200 and json.loads(body) == {"ok": True}
    assert memory_keyring.store == {}


def test_provider_not_in_models_yaml_is_rejected(server, memory_keyring):
    for prov in ("openai_compat", "nope"):
        r, body = _post(server, f"/api/keys/{prov}", {"value": _key()})
        assert r.status == 404 and memory_keyring.store == {}
        r, _ = req(server, "DELETE", f"/api/keys/{prov}")
        assert r.status == 404


def test_auth_origin_and_host_are_enforced(server, memory_keyring):
    r, _ = _post(server, "/api/keys/anthropic", {"value": _key()}, cookie=False)
    assert r.status == 401
    r, _ = _post(server, "/api/keys/anthropic", {"value": _key()}, headers={"Origin": "http://evil.example"})
    assert r.status == 403
    r, _ = _post(server, "/api/keys/anthropic", {"value": _key()}, host="evil.example")
    assert r.status == 403
    r, _ = req(server, "DELETE", "/api/keys/anthropic", cookie=False)
    assert r.status == 401
    r, _ = req(server, "GET", "/api/keys/status", cookie=False)
    assert r.status == 401
    r, _ = _post(server, "/api/keys/anthropic", raw=json.dumps({"value": _key()}).encode(),
                 headers={"Content-Type": "text/plain"})
    assert r.status == 415
    assert memory_keyring.store == {}


@pytest.mark.parametrize("raw,status", [
    (b"not json", 400),
    (b"[1]", 400),
    (b"{}", 400),
    (json.dumps({"value": 5}).encode(), 400),
    (json.dumps({"value": ""}).encode(), 400),
    (json.dumps({"value": "ab cd" * 8}).encode(), 400),
])
def test_bad_bodies(server, memory_keyring, raw, status):
    r, body = _post(server, "/api/keys/anthropic", raw=raw)
    assert r.status == status and memory_keyring.store == {}
    assert b"ab cd" not in body


def test_body_size_limit(server, memory_keyring):
    r, body = _post(server, "/api/keys/anthropic", {"value": "k" * 20000})
    assert r.status == 413 and memory_keyring.store == {}
    assert b"kkkk" not in body


def test_methods(server):
    r, _ = req(server, "GET", "/api/keys/anthropic")
    assert r.status == 405
    r, _ = _post(server, "/api/keys/status", {"value": _key()})
    assert r.status == 405
    r, _ = req(server, "GET", "/api/keys")
    assert r.status == 404


def test_no_credential_store(server, monkeypatch):
    monkeypatch.setattr(keystore, "_BACKEND", fail.Keyring())
    r, body = _post(server, "/api/keys/anthropic", {"value": _key()})
    assert r.status == 503 and _key().encode() not in body
    assert "no secure credential store" in json.loads(body)["detail"]


def test_unreadable_models_yaml(server, tmp_path):
    (tmp_path / "config" / "models.yaml").write_text(":\n  - [", encoding="utf-8")
    r, _ = req(server, "GET", "/api/keys/status")
    assert r.status == 503
