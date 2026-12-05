"""HTTP server tests: auth, request rules, static files, downloads, SSE and the CLI command."""
from __future__ import annotations

import http.client
import json
import re
import socket
import time
from pathlib import Path

import pytest

from dfir.activity import ActivityLog
from dfir.console import api as api_mod
from dfir.console.runs import RunManager
from dfir.console.server import ConsoleServer

from .conftest import make_case

TOKEN = "tok-test-123"
COOKIE = f"dfir_console={TOKEN}"


@pytest.fixture
def server(tmp_path, case_root):
    make_case(case_root, "case-a")
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("<!doctype html><title>t</title>", encoding="utf-8")
    (static / "assets" / "a.js").write_text("console.log(1)", encoding="utf-8")
    (tmp_path / "x").write_text("secret", encoding="utf-8")
    runs = RunManager(holder=lambda d: None, runtime_dir=tmp_path / "rt")
    srv = ConsoleServer(case_root, port=0, token=TOKEN, runs=runs, static_dir=static)
    srv.start_in_thread()
    try:
        yield srv
    finally:
        srv.shutdown()


def req(srv, method, path, *, headers=None, body=None, cookie=True, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
    h = {"Host": host or f"127.0.0.1:{srv.port}"}
    if cookie:
        h["Cookie"] = COOKIE
    h.update(headers or {})
    try:
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read()
        return r, data
    finally:
        conn.close()


def test_http_token_handshake(server):
    r, _ = req(server, "GET", f"/?token={TOKEN}&x=1", cookie=False)
    assert r.status == 303
    assert r.getheader("Location") == "/?x=1"
    sc = r.getheader("Set-Cookie")
    assert f"dfir_console={TOKEN}" in sc and "HttpOnly" in sc and "SameSite=Strict" in sc
    r, body = req(server, "GET", "/", cookie=False)
    assert r.status == 401
    r, body = req(server, "GET", "/")
    assert r.status == 200
    assert b"<title>t</title>" in body
    assert r.getheader("Content-Security-Policy") == "default-src 'self'"
    assert r.getheader("X-Content-Type-Options") == "nosniff"
    assert r.getheader("Referrer-Policy") == "no-referrer"


def test_http_wrong_token_and_no_cookie_api_401(server):
    r, body = req(server, "GET", "/api/cases", cookie=False)
    assert r.status == 401 and json.loads(body) == {"detail": "unauthorized"}
    r, body = req(server, "GET", "/api/cases?token=nope", cookie=False)
    assert r.status == 401 and json.loads(body) == {"detail": "unauthorized"}
    r, body = req(server, "GET", "/api/cases")
    assert r.status == 200
    assert r.getheader("Cache-Control") == "no-store"


def test_http_bad_host_403(server):
    r, body = req(server, "GET", "/api/cases", host=f"evil.example:{server.port}")
    assert r.status == 403 and json.loads(body) == {"detail": "forbidden host"}
    r, _ = req(server, "GET", "/api/cases", host=f"localhost:{server.port}")
    assert r.status == 200


def test_http_post_rules(server):
    j = {"Content-Type": "application/json"}
    r, _ = req(server, "POST", "/api/cases/case-a/stop", body=b"{}",
               headers={**j, "Origin": "http://evil"})
    assert r.status == 403
    r, body = req(server, "POST", "/api/cases/case-a/stop", body=b"{}",
                  headers={"Content-Type": "text/plain"})
    assert r.status == 415 and json.loads(body) == {"detail": "expected application/json"}
    r, _ = req(server, "POST", "/api/cases/case-a/stop", body=b"{}",
               headers={**j, "Origin": f"http://127.0.0.1:{server.port}"})
    assert r.status == 409


def test_http_oversized_body_413(server):
    big = b"x" * (api_mod.MAX_BODY + 10)
    r, _ = req(server, "POST", "/api/cases/case-a/stop", body=big,
               headers={"Content-Type": "application/json"})
    assert r.status == 413


def test_http_static(server):
    r, body = req(server, "GET", "/assets/a.js")
    assert r.status == 200 and r.getheader("Content-Type") == "text/javascript; charset=utf-8"
    assert r.getheader("Content-Length") == str(len(body))
    r, _ = req(server, "GET", "/assets/../../x")
    assert r.status == 404
    r, _ = req(server, "GET", "/%2e%2e/x")
    assert r.status == 404
    r, _ = req(server, "GET", "/nope.js")
    assert r.status == 404


def test_http_file_download(server, case_root):
    r, body = req(server, "GET", "/api/cases/case-a/files?path=00_brief/brief.md")
    assert r.status == 200
    assert body == (case_root / "case-a" / "00_brief" / "brief.md").read_bytes()
    assert r.getheader("Content-Disposition").startswith("attachment")
    assert r.getheader("Content-Length") == str(len(body))


def test_http_unexpected_exception_is_500_json(server, monkeypatch):
    def boom(self, request):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(api_mod.Api, "handle", boom)
    r, body = req(server, "GET", "/api/cases")
    assert r.status == 500 and json.loads(body) == {"detail": "internal error"}


def test_http_bundle_is_csp_safe():
    static = Path(api_mod.__file__).parent / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    for m in re.finditer(r"<script\b([^>]*)>", html):
        assert "src=" in m.group(1), "inline script"
    assert not re.search(r"https?:", html)
    refs = re.findall(r'(?:src|href)="([^"]+)"', html)
    assert refs
    for ref in refs:
        assert (static / ref).is_file(), ref


# -- SSE -----------------------------------------------------------------------
class Sse:
    def __init__(self, srv, path, headers=None, cookie=True):
        self.sock = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        lines = [f"GET {path} HTTP/1.1", f"Host: 127.0.0.1:{srv.port}"]
        if cookie:
            lines.append(f"Cookie: {COOKIE}")
        for k, v in (headers or {}).items():
            lines.append(f"{k}: {v}")
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        self.f = self.sock.makefile("rb")
        self.status = int(self.f.readline().split()[1])
        self.headers = {}
        while True:
            line = self.f.readline().decode().rstrip("\r\n")
            if not line:
                break
            k, _, v = line.partition(":")
            self.headers[k.strip().lower()] = v.strip()

    def block(self) -> list[str]:
        out = []
        while True:
            line = self.f.readline().decode().rstrip("\r\n")
            if line == "":
                return out
            out.append(line)

    def event(self):
        """Next block that carries an id."""
        while True:
            b = self.block()
            if any(x.startswith("id:") for x in b):
                ident = int(next(x for x in b if x.startswith("id:"))[3:].strip())
                data = json.loads(next(x for x in b if x.startswith("data:"))[5:].strip())
                return ident, data

    def close(self):
        self.f.close()
        self.sock.close()


def test_sse_stream_and_resume(server, case_root):
    case_dir = case_root / "case-a"
    s = Sse(server, "/api/cases/case-a/stream")
    assert s.status == 200
    assert s.headers["content-type"] == "text/event-stream; charset=utf-8"
    assert s.headers["cache-control"] == "no-cache"
    assert s.headers["content-security-policy"] == "default-src 'self'"
    assert s.block() == ["retry: 1000"]
    _, api_idx = server.api.stream_case("case-a")
    api_idx.refresh()
    total = api_idx.last_seq()
    seqs = []
    for _ in range(total):
        ident, data = s.event()
        assert data["seq"] == ident
        seqs.append(ident)
    assert seqs == sorted(seqs) and seqs[0] == 1
    assert seqs == [r["seq"] for r in api_idx.after(0)]

    # appended while connected: arrives once
    ActivityLog(case_dir, "20261205T000000Z").event(
        "system", "run_started", "system:cli", "run", message="again")
    s.sock.settimeout(4)
    got = []
    deadline = time.time() + 4
    while time.time() < deadline:
        ident, _data = s.event()
        got.append(ident)
        api_idx.refresh()
        if ident == api_idx.last_seq():
            break
    assert len(got) == len(set(got))
    assert got[-1] == api_idx.last_seq() and got[-1] > total
    s.close()

    s2 = Sse(server, "/api/cases/case-a/stream?after_seq=1", {"Last-Event-ID": "3"})
    s2.block()
    assert s2.event()[0] == 4
    s2.close()
    s3 = Sse(server, "/api/cases/case-a/stream?after_seq=2", {"Last-Event-ID": "garbage"})
    s3.block()
    assert s3.event()[0] == 3
    s3.close()
    s4 = Sse(server, "/api/cases/case-a/stream?after_seq=-5", {"Last-Event-ID": "-7"})
    s4.block()
    assert s4.event()[0] == 1
    s4.close()


def test_sse_unknown_case_404(server):
    s = Sse(server, "/api/cases/nope/stream")
    assert s.status == 404
    s.close()


def test_sse_requires_cookie(server):
    s = Sse(server, "/api/cases/case-a/stream", cookie=False)
    assert s.status == 401
    s.close()


def test_shutdown_closes_streams(server):
    s = Sse(server, "/api/cases/case-a/stream")
    s.block()
    t0 = time.time()
    server.shutdown()
    assert time.time() - t0 < 5
    s.close()


def test_server_properties(server):
    assert server.url == f"http://127.0.0.1:{server.port}/?token={TOKEN}"


def test_cli_console_registered():
    from typer.testing import CliRunner

    from dfir.cli import app
    result = CliRunner().invoke(app, ["console", "--help"])
    assert result.exit_code == 0
    for opt in ("--cases-dir", "--port", "--no-browser"):
        assert opt in result.output
