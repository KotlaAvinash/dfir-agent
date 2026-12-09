"""The console's HTTP server: auth, static bundle, file streaming and SSE.

Stdlib only. Binds 127.0.0.1; every request is checked for a local Host header and the session
cookie. Nothing here writes inside a case folder.
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import socket
import sys
import threading
import time
import traceback
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlencode

import dfir.console
from dfir.console.api import MAX_BODY, Api, Request, Response
from dfir.console.runs import RunManager

SSE_RETRY_MS = 1000
SSE_POLL_S = 0.5
SSE_KEEPALIVE_S = 15
COOKIE = "dfir_console"
_CHUNK = 64 * 1024
_DROPPED = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout)

_SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
    ".json": "application/json",
}
_UNAUTH_TEXT = "Open the console with the URL printed by `dfir console`."


def _allowed_hosts(port: int) -> tuple[str, ...]:
    hosts = (f"127.0.0.1:{port}", f"localhost:{port}")
    return hosts + ("127.0.0.1", "localhost") if port == 80 else hosts


def _json_bytes(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")


class _HttpServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def handle_error(self, request, client_address) -> None:
        if isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            return  # a client that went away mid-request is not worth a traceback
        super().handle_error(request, client_address)


class ConsoleServer:
    def __init__(self, root: Path, *, port: int = 0, token: str | None = None,
                 runs: RunManager | None = None, static_dir: Path | None = None, settings=None,
                 settings_problem: str | None = None) -> None:
        self.root = Path(root)
        self.token = token or secrets.token_urlsafe(32)
        self.static_dir = Path(static_dir) if static_dir is not None else Path(dfir.console.__file__).parent / "static"
        self.runs = runs if runs is not None else RunManager()
        # settings None: loaded from runs.config on first use
        self.api = Api(self.root, self.runs, settings=settings, settings_problem=settings_problem)
        self.stop_event = threading.Event()
        self._serving = threading.Event()
        self._down = False
        self._down_lock = threading.Lock()
        self._httpd = _HttpServer(("127.0.0.1", port), _Handler)
        self._httpd.console = self  # type: ignore[attr-defined]

    @property
    def port(self) -> int:
        return self._httpd.server_address[1]

    @property
    def cookie_name(self) -> str:
        return f"{COOKIE}_{self.port}"  # cookies ignore ports; keep two consoles apart

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?token={self.token}"

    def serve_forever(self) -> None:
        self._serving.set()
        try:
            self._httpd.serve_forever(poll_interval=0.2)
        finally:
            self._serving.clear()

    def start_in_thread(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, name="dfir-console", daemon=True)
        t.start()
        self._serving.wait(5)
        return t

    def shutdown(self) -> None:
        with self._down_lock:
            if self._down:
                return
            self._down = True
        self.stop_event.set()
        if self._serving.is_set():
            self._httpd.shutdown()
        self._httpd.server_close()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "dfir-console"
    sys_version = ""
    timeout = 60
    _sent = False

    def log_message(self, format, *args) -> None:  # noqa: A002 - stdlib signature
        pass

    @property
    def console(self) -> ConsoleServer:
        return self.server.console  # type: ignore[attr-defined]

    # -- verbs -------------------------------------------------------------
    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = lambda self: self._dispatch()

    # -- output helpers ----------------------------------------------------
    def send_error(self, code, message=None, explain=None) -> None:
        """Protocol-level errors (HEAD/OPTIONS 501, bad request line, 414, 431) as JSON."""
        try:
            phrase = HTTPStatus(code).phrase
        except ValueError:
            phrase = "error"
        data = _json_bytes({"detail": message or phrase})
        self.close_connection = True
        if self.request_version == "HTTP/0.9":  # unparsable request line: still answer with real headers
            self.request_version = "HTTP/1.1"
        self._head(code, {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
                          "Connection": "close"}, len(data))
        if self.command != "HEAD":
            self.wfile.write(data)

    def _head(self, status: int, headers: dict[str, str], length: int | None) -> None:
        self._sent = True
        self.send_response(status)
        for k, v in {**_SECURITY_HEADERS, **headers}.items():
            self.send_header(k, v)
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.end_headers()

    def _send(self, status: int, body: bytes, content_type: str, headers: dict[str, str] | None = None) -> None:
        self._head(status, {"Content-Type": content_type, **(headers or {})}, len(body))
        self.wfile.write(body)

    def _json(self, status: int, obj, headers: dict[str, str] | None = None) -> None:
        self._send(status, _json_bytes(obj), "application/json; charset=utf-8",
                   {"Cache-Control": "no-store", **(headers or {})})

    def _err(self, status: int, detail: str) -> None:
        self._json(status, {"detail": detail})

    # -- dispatch ----------------------------------------------------------
    def _dispatch(self) -> None:
        self._sent = False
        try:
            self._handle()
        except _DROPPED:
            self.close_connection = True
        except Exception:  # noqa: BLE001 - never drop the connection or leak an HTML page
            traceback.print_exc(file=sys.stderr)
            self.close_connection = True
            if not self._sent:  # once headers are out, an error body would corrupt the stream
                try:
                    self._err(500, "internal error")
                except Exception:  # noqa: BLE001
                    pass

    def _handle(self) -> None:
        con = self.console
        port = con.port
        method = self.command
        raw_path, _, raw_query = self.path.partition("?")
        raw_path = raw_path or "/"
        pairs = parse_qsl(raw_query, keep_blank_values=True)
        query: dict[str, str] = {}
        for k, v in pairs:
            query.setdefault(k, v)
        headers = {k.lower(): v for k, v in self.headers.items()}
        has_body = method != "GET"
        if has_body:
            self.close_connection = True  # until the body is consumed, a reject leaves it unread

        # 1. host check
        if headers.get("host", "") not in _allowed_hosts(port):
            return self._err(403, "forbidden host")

        # 2. token handshake
        tok = query.get("token")
        if method == "GET" and tok is not None and self._token_ok(tok):
            rest = [(k, v) for k, v in pairs if k != "token"]
            loc = "/" + raw_path.lstrip("/\\")
            if rest:
                loc += "?" + urlencode(rest)
            self._head(303, {"Location": loc, "Content-Type": "text/plain; charset=utf-8",
                             "Cache-Control": "no-store",
                             "Set-Cookie": f"{con.cookie_name}={con.token}; HttpOnly; SameSite=Strict; Path=/"}, 0)
            return

        # 3. auth
        is_api = raw_path == "/api" or raw_path.startswith("/api/")
        if not self._cookie_ok(headers.get("cookie", "")):
            if is_api:
                return self._err(401, "unauthorized")
            return self._send(401, _UNAUTH_TEXT.encode("utf-8"), "text/plain; charset=utf-8",
                              {"Cache-Control": "no-store"})

        # 4. POST checks
        body = b""
        if has_body:
            origin = headers.get("origin")
            if origin is not None and origin not in (f"http://127.0.0.1:{port}", f"http://localhost:{port}"):
                return self._err(403, "forbidden origin")
            if "transfer-encoding" in headers:
                return self._err(400, "transfer-encoding is not supported")
            try:
                length = int(headers.get("content-length") or 0)
            except ValueError:
                return self._err(400, "bad content-length")
            if length < 0:
                return self._err(400, "bad content-length")
            # a POST that declares no body (the UI's Stop) needs no content type
            if length > 0 and not headers.get("content-type", "").lower().startswith("application/json"):
                return self._err(415, "expected application/json")
            if length > MAX_BODY:
                self.rfile.read(MAX_BODY + 1)  # swallow what the client is sending, but no more
                return self._err(413, "request body too large")
            body = self.rfile.read(length) if length else b""
            if len(body) != length:
                return self._err(400, "incomplete body")
            self.close_connection = False

        # 5. SSE
        segs = [s for s in raw_path.split("/") if s]
        if method == "GET" and len(segs) == 4 and segs[:2] == ["api", "cases"] and segs[3] == "stream":
            return self._sse(unquote(segs[2]), query, headers)

        # 6. API
        if is_api:
            req = Request(method, raw_path, query, headers, body)
            try:
                resp = con.api.handle(req)
            except Exception:  # noqa: BLE001
                traceback.print_exc(file=sys.stderr)
                return self._err(500, "internal error")
            if resp is None:
                return self._err(404, "unknown endpoint")
            return self._send_api(resp)

        # 7. static
        if method != "GET":
            return self._err(405, "method not allowed")
        return self._static(raw_path)

    def _token_ok(self, tok: str) -> bool:
        return hmac.compare_digest(tok.encode("utf-8"), self.console.token.encode("utf-8"))

    def _cookie_ok(self, header: str) -> bool:
        for part in header.split(";"):
            name, _, value = part.strip().partition("=")
            if name == self.console.cookie_name and self._token_ok(value):
                return True
        return False

    # -- responses ---------------------------------------------------------
    def _send_api(self, resp: Response) -> None:
        if resp.file is not None:
            try:
                fh = open(resp.file, "rb")
            except (FileNotFoundError, IsADirectoryError):
                return self._err(404, "file not found")
            except OSError as exc:
                return self._err(409, f"file is in use: {resp.file.name} ({exc.__class__.__name__})")
            with fh:
                size = os.fstat(fh.fileno()).st_size
                hdrs = {"Cache-Control": "no-store", "Content-Type": "application/octet-stream", **resp.headers}
                self._head(resp.status, hdrs, size)
                left = size
                while left > 0:
                    chunk = fh.read(min(_CHUNK, left))
                    if not chunk:
                        self.close_connection = True  # file shrank under us; length promise broken
                        break
                    self.wfile.write(chunk)
                    left -= len(chunk)
            return
        body = resp.body
        if isinstance(body, (bytes, bytearray)):
            data, ctype = bytes(body), "application/octet-stream"
        elif isinstance(body, str):
            data, ctype = body.encode("utf-8"), "text/plain; charset=utf-8"
        else:
            data, ctype = _json_bytes(body), "application/json; charset=utf-8"
        hdrs = {"Cache-Control": "no-store", "Content-Type": ctype, **resp.headers}
        self._head(resp.status, hdrs, len(data))
        self.wfile.write(data)

    def _static(self, raw_path: str) -> None:
        base = self.console.static_dir
        decoded = unquote(raw_path, errors="replace")
        rel = decoded[1:] if decoded.startswith("/") else decoded
        # Reject before resolve(): resolving a UNC path would open an outbound SMB connection.
        if (not decoded.startswith("/") or rel[:1] in ("/", "\\") or "\\" in rel
                or ":" in rel or "\x00" in rel):
            return self._err(404, "not found")
        rel = rel or "index.html"
        try:
            base_r = base.resolve()
            target = (base_r / rel).resolve()
            target.relative_to(base_r)
            if not target.is_file():
                return self._err(404, "not found")
            data = target.read_bytes()
        except (ValueError, OSError):
            return self._err(404, "not found")
        ctype = _CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream")
        self._send(200, data, ctype, {"Cache-Control": "no-cache"})

    # -- SSE ---------------------------------------------------------------
    def _sse(self, case_id: str, query: dict[str, str], headers: dict[str, str]) -> None:
        con = self.console
        found = con.api.stream_case(case_id)
        if found is None:
            return self._err(404, "case not found")
        _case_dir, index = found
        after = max(_seq(headers.get("last-event-id")), _seq(query.get("after_seq")))
        self.close_connection = True
        self._head(200, {"Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache"}, None)
        try:
            self.wfile.write(f"retry: {SSE_RETRY_MS}\n\n".encode())
            self.wfile.flush()
            last_write = time.monotonic()
            while not con.stop_event.is_set():
                index.refresh()
                for rec in index.after(after):
                    seq = rec["seq"]
                    self.wfile.write(f"id: {seq}\ndata: {_json_bytes(rec).decode('utf-8')}\n\n".encode("utf-8"))
                    after = seq
                    last_write = time.monotonic()
                if time.monotonic() - last_write >= SSE_KEEPALIVE_S:
                    self.wfile.write(b": keep-alive\n\n")
                    last_write = time.monotonic()
                self.wfile.flush()
                con.stop_event.wait(SSE_POLL_S)
        except _DROPPED:
            pass


def _seq(value) -> int:
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return 0
    return n if n > 0 else 0


def serve(root: Path, *, port: int = 0, open_browser: bool = True, config: Path | None = None) -> None:
    from dfir.console.api import default_settings
    settings, problem = default_settings(config)
    server = ConsoleServer(Path(root), port=port, runs=RunManager(config=config), settings=settings,
                           settings_problem=problem)
    print(server.url, flush=True)
    if open_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
