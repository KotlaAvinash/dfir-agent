"""Console endpoints for model API keys (the server has already checked Host, cookie, Origin, the
JSON content type and the overall body size):

  GET    /api/keys/status      -> {"providers": [{"name", "present", "source"}]}
  POST   /api/keys/{provider}  body {"value": "..."} -> {"ok": true}   (saved to the credential store)
  DELETE /api/keys/{provider}  -> {"ok": true}

A provider must be named in models.yaml. The value is never echoed, logged or written anywhere but
the OS credential store; error details never quote it.
"""
from __future__ import annotations

import json
from pathlib import Path

from dfir.console.api import Request, Response
from dfir.llm import credentials as cr
from dfir.llm import keystore

MAX_KEY_BODY = 8 * 1024


def _err(status: int, detail: str) -> Response:
    return Response(status, {"detail": detail})


def _config_dir(config: Path | None) -> Path:
    if config is not None:
        return Path(config)
    from dfir import doctor
    return doctor.default_config_dir()


def handle(method: str, rest: list[str], req: Request, config: Path | None) -> Response:
    """rest: the path segments after /api/keys."""
    models = _config_dir(config) / "models.yaml"
    if len(rest) != 1:
        return _err(404, "unknown endpoint")
    name = rest[0]
    if name == "status":
        if method != "GET":
            return _err(405, "method not allowed")
        try:
            statuses = cr.key_status(models)
        except Exception:  # noqa: BLE001
            return _err(503, "models.yaml is not readable")
        return Response(200, {"providers": [{"name": s.name, "present": s.present, "source": s.source}
                                            for s in statuses]})
    if method not in ("POST", "DELETE"):
        return _err(405, "method not allowed")
    try:
        providers = cr.configured_providers(models)
    except Exception:  # noqa: BLE001
        return _err(503, "models.yaml is not readable")
    if name not in providers:
        return _err(404, "unknown provider (not in models.yaml)")
    if method == "DELETE":
        try:
            keystore.delete(name)
        except keystore.KeystoreError as e:
            return _err(503, str(e))
        return Response(200, {"ok": True})
    return _store(name, req.body)


def _store(provider: str, raw: bytes) -> Response:
    if len(raw) > MAX_KEY_BODY:
        return _err(413, "request body too large")
    try:
        body = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return _err(400, "body must be JSON")
    if not isinstance(body, dict) or not isinstance(body.get("value"), str):
        return _err(400, 'body must be {"value": "<key>"}')
    try:
        keystore.set(provider, body["value"])
    except ValueError as e:  # the message names the problem, never the key
        return _err(400, str(e))
    except keystore.KeystoreError as e:
        return _err(503, str(e))
    return Response(200, {"ok": True})
