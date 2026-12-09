"""Test builders for the tool registry installer: fake tool zips, a fake registry folder, a lockfile
writer, fake opener responses and fake `.cmd` tool launchers. Everything is synthetic; nothing here
touches a real tool."""
from __future__ import annotations

import hashlib
import io
import json
import ssl
import sys
import zipfile
from email.message import Message
from pathlib import Path
from urllib.error import HTTPError, URLError

import yaml

from dfir.settings import Settings
from dfir.toolreg import registry
from dfir.toolreg.registry import check_entry

EZ_SIGNERS = ["ZimTech LLC", "Eric R. Zimmerman"]


def spaced(tmp_path: Path) -> Path:
    """A sub-folder with a space in its name (every test path must survive spaces)."""
    d = tmp_path / "dfir tools"
    d.mkdir(exist_ok=True)
    return d


def make_zip(members: dict[str, bytes | str]) -> bytes:
    """Zip bytes holding `members` (name -> content); names are written verbatim."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data.encode("utf-8") if isinstance(data, str) else data)
    return buf.getvalue()


def write_zip(path: Path, members: dict[str, bytes | str]) -> bytes:
    data = make_zip(members)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return data


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def ez_entry(name: str = "PECmd", **install) -> registry.ToolEntry:
    raw = {"name": name, "kind": "cli",
           "source": {"url": f"https://download.ericzimmermanstools.com/net/{name}.zip"},
           "authenticode": list(EZ_SIGNERS),
           "install": {"dir": f"eztools/{name}", "exe": f"{name}.exe", **install}}
    return check_entry(raw, "builtin:test.yaml")


def pinned_entry(name: str, sha: str, *, exe: str | None = None, kind: str = "cli",
                 rules_glob: str | None = None, version: str = "1.0.0", optional: bool = False,
                 dir: str | None = None) -> registry.ToolEntry:
    install = {"dir": dir or name}
    if exe:
        install["exe"] = exe
    if rules_glob:
        install["rules_glob"] = rules_glob
    raw = {"name": name, "version": version, "kind": kind, "optional": optional,
           "source": {"github": {"repo": f"example/{name}", "tag": f"v{version}",
                                 "asset": f"{name}-v{version}-windows.zip"}, "sha256": sha},
           "install": install}
    return check_entry(raw, "builtin:test.yaml")


def fake_builtin_registry(monkeypatch, folder: Path, entries: list[dict]) -> Path:
    """Write `entries` as the only built-in registry file and point the loader at it."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tools.yaml").write_text(yaml.safe_dump({"tools": entries}, sort_keys=False),
                                       encoding="utf-8")
    monkeypatch.setattr(registry, "BUILTIN_DIR", folder)
    return folder


def settings_for(root: Path, *, user_tools_dir: Path | None = None, tools: dict | None = None) -> Settings:
    return Settings(workers=1, tools=dict(tools or {}), tools_dir=root, user_tools_dir=user_tools_dir)


def write_lock(root: Path, tools: dict[str, dict]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    p = root / "tools-lock.json"
    p.write_text(json.dumps({"schema": 1, "tools": tools}, indent=2), encoding="utf-8")
    return p


def read_lock(root: Path) -> dict:
    return json.loads((root / "tools-lock.json").read_text(encoding="utf-8"))


class FakeResponse:
    def __init__(self, data: bytes, *, status: int = 200, headers: dict | None = None):
        self._buf = io.BytesIO(data)
        self.status = status
        self.headers = Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def getcode(self) -> int:
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    """Records every request; `routes` maps a URL to bytes, a FakeResponse or a callable(req)."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.requests = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        route = self.routes.get(req.full_url)
        if route is None:
            raise HTTPError(req.full_url, 404, "not found", Message(), None)
        if callable(route):
            route = route(req)
        return route if isinstance(route, FakeResponse) else FakeResponse(route)


def not_modified(req):
    raise HTTPError(req.full_url, 304, "Not Modified", Message(), None)


SSL_TEXT = "certificate verify failed: unable to get issuer certificate"


def ssl_opener(wrapped: bool = True, *, ok_routes: dict | None = None):
    """An opener whose requests fail TLS verification the way OpenSSL does when an intermediate
    certificate is missing (a URLError wrapping SSLCertVerificationError, or the bare error).
    URLs in `ok_routes` are served normally."""
    calls = []
    ok = FakeOpener(ok_routes or {})

    def opener(req, timeout=None):
        calls.append(req)
        if req.full_url in ok.routes:
            return ok(req, timeout)
        err = ssl.SSLCertVerificationError(1, SSL_TEXT)
        raise URLError(err) if wrapped else err
    opener.calls = calls
    return opener


class CurlDone:
    def __init__(self, returncode=0, stdout="200", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


class FakeCurl:
    """A stand-in for subprocess.run of Windows curl: records argv, writes the body to `-o` and
    the header blocks to `-D`, prints the status code (--write-out)."""

    def __init__(self, body: bytes | None = b"PK zip bytes", code: str = "200", headers: str | None = None,
                 returncode: int = 0, stderr: str = ""):
        self.body, self.code, self.returncode, self.stderr = body, code, returncode, stderr
        self.headers = headers if headers is not None else (
            "HTTP/1.1 302 Found\r\nLocation: https://cdn.example/x\r\nETag: \"redirect\"\r\n\r\n"
            "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\netag: \"final-tag\"\r\n\r\n")
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), kw))
        if self.returncode == 0:
            if self.body is not None:
                Path(argv[argv.index("-o") + 1]).write_bytes(self.body)
            Path(argv[argv.index("-D") + 1]).write_text(self.headers, encoding="utf-8")
        return CurlDone(self.returncode, self.code if self.returncode == 0 else "000", self.stderr)


def fake_windows_curl(tmp_path: Path, monkeypatch) -> Path:
    """A fake %SystemRoot% (with a space) holding System32\\curl.exe, with Windows behaviour on."""
    from dfir.toolreg import fetch as fetch_mod
    sysroot = tmp_path / "Win Root"
    (sysroot / "System32").mkdir(parents=True, exist_ok=True)
    (sysroot / "System32" / "curl.exe").write_bytes(b"MZ fake curl")
    monkeypatch.setenv("SystemRoot", str(sysroot))
    monkeypatch.setattr(fetch_mod, "_on_windows", lambda: True)
    return sysroot / "System32" / "curl.exe"


def valid_verifier(signer: str = "ZimTech LLC", version: str = "2026.11.0.0"):
    calls = []

    def verify(path: Path):
        calls.append(Path(path))
        return ("Valid", signer, version)

    verify.calls = calls
    return verify


def runs_prober(runs: bool = True, detail: str = "help exit 0"):
    def probe(exe: Path):
        return runs, detail
    return probe


def write_py_tool(folder: Path, name: str, body: str) -> Path:
    """A python script `<name>.py` in `folder` (run it as [sys.executable, script, ...])."""
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / f"{name}.py"
    p.write_text(body, encoding="utf-8")
    return p


def write_cmd_tool(folder: Path, name: str, body: str) -> Path:
    """A fake tool launcher `<name>.cmd` that runs `<name>.py` (written next to it) with the
    current interpreter, forwarding its arguments."""
    write_py_tool(folder, name, body)
    p = folder / f"{name}.cmd"
    p.write_text(f'@"{sys.executable}" "%~dp0{name}.py" %*\r\n', encoding="utf-8")
    return p
