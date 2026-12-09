"""The one download path for tool archives and release metadata (installer and dfir.deps).

urllib first. Some Windows machines fail Python's OpenSSL verification for hosts whose chain needs
an intermediate certificate fetched on demand (GitHub's release-asset CDN): Windows' own TLS stack
(Schannel) fetches it, OpenSSL does not. On exactly that error (ssl.SSLCertVerificationError, bare
or inside a URLError), and only on Windows, the download is retried once with the built-in
``%SystemRoot%\\System32\\curl.exe`` (Schannel). Certificate verification is never disabled: curl
verifies against the Windows store, and the caller's pinned sha256 / Authenticode checks run on
the bytes whichever transport fetched them.

Standard library only, so dfir.deps can import it without an import cycle.
"""
from __future__ import annotations

import os
import secrets
import ssl
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError

USER_AGENT = "dfir-install"
DEFAULT_TIMEOUT_S = 60
OFFLINE_HINT = ("install offline instead (install.ps1 -Offline <folder> with a bundle from `dfir tools bundle` "
                "built on a machine that can download), or fix this machine's certificate store "
                "(the missing intermediate CA certificate)")
_CURL_TOO_LARGE = 63        # curl: maximum file size exceeded
_REPLACE_TRIES = 8
# curl's --max-time caps the WHOLE transfer, so the per-request `timeout` becomes the connect and
# stall limits (--connect-timeout, --speed-limit 1 --speed-time) and --max-time is only a generous
# ceiling: at least 60 minutes, more for a large max_bytes at a slow-but-alive rate
CURL_MIN_CEILING_S = 3600
CURL_MIN_RATE_BPS = 256 * 1024
CURL_RUN_MARGIN_S = 60      # subprocess timeout = ceiling + this, so curl reports its own timeout first


@dataclass
class FetchResult:
    status: int              # 200 (downloaded) or 304 (not modified)
    etag: str | None
    path: Path | None        # the downloaded file; None for 304
    transport: str           # urllib | curl
    note: str = ""           # why curl was used, when it was


class FetchError(RuntimeError):
    """A download that did not complete; the message is meant for the user."""

    def __init__(self, message: str, *, status: int | None = None, too_large: bool = False):
        super().__init__(message)
        self.status = status
        self.too_large = too_large


def _on_windows() -> bool:
    return os.name == "nt"


def _default_runner(argv, **kwargs):
    return subprocess.run(argv, **kwargs)


def curl_exe() -> Path | None:
    """Windows' built-in curl by absolute path (never a PATH search); None without SystemRoot."""
    system_root = os.environ.get("SystemRoot")
    return Path(system_root) / "System32" / "curl.exe" if system_root else None


def _token() -> str:
    return f"{os.getpid()}.{secrets.token_hex(4)}"


def _replace(src: Path, dst: Path) -> None:
    for i in range(_REPLACE_TRIES):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == _REPLACE_TRIES - 1:
                raise
            time.sleep(0.05 * (i + 1))


def _cert_error(e: BaseException) -> ssl.SSLCertVerificationError | None:
    if isinstance(e, ssl.SSLCertVerificationError):
        return e
    if isinstance(e, URLError) and not isinstance(e, HTTPError) and isinstance(e.reason, ssl.SSLCertVerificationError):
        return e.reason
    return None


def _describe(e: BaseException) -> str:
    if isinstance(e, URLError) and not isinstance(e, HTTPError):
        reason = e.reason
        return f"{type(reason).__name__}: {reason}" if isinstance(reason, BaseException) else str(reason)
    return f"{type(e).__name__}: {e}"


def _too_large(url: str, max_bytes: int) -> FetchError:
    return FetchError(f"download {url} is larger than {max_bytes} bytes", too_large=True)


def _urllib(url, dest, part, headers, opener, etag, timeout, max_bytes) -> FetchResult:
    req_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    if etag:
        req_headers["If-None-Match"] = etag
    try:
        with opener(urllib.request.Request(url, headers=req_headers), timeout=timeout) as resp:
            if getattr(resp, "status", 200) == 304:
                return FetchResult(304, etag, None, "urllib")
            hdrs = getattr(resp, "headers", None)
            new_etag = hdrs.get("ETag") if hdrs is not None else None
            size = 0
            with part.open("wb") as fh:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    size += len(chunk)
                    if max_bytes and size > max_bytes:
                        raise _too_large(url, max_bytes)
                    fh.write(chunk)
    except HTTPError as e:
        if e.code == 304:
            return FetchResult(304, etag, None, "urllib")
        raise FetchError(f"download {url}: HTTP {e.code} {e.reason}", status=e.code) from None
    _replace(part, dest)
    return FetchResult(200, new_etag, dest, "urllib")


def _last_etag(header_file: Path) -> str | None:
    """ETag of the final response in a curl -D dump (one header block per redirect hop)."""
    try:
        text = header_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    block: list[str] = []
    for line in text.splitlines():
        if line.startswith("HTTP/"):
            block = []
        block.append(line)
    for line in block:
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "etag":
            return value.strip() or None
    return None


def _curl_ceiling(max_bytes: int | None) -> int:
    if not max_bytes:
        return CURL_MIN_CEILING_S
    return max(CURL_MIN_CEILING_S, -(-int(max_bytes) // CURL_MIN_RATE_BPS))


def _safe_header_value(value: str) -> bool:
    return not any(c in value for c in "\r\n\0")


def _curl(url, dest, part, headers, etag, timeout, max_bytes, runner, first: str) -> FetchResult:
    lead = f"download {url}: TLS certificate verification failed in Python ({first})"
    exe = curl_exe()
    if exe is None or not exe.is_file():
        where = exe if exe is not None else "%SystemRoot%\\System32\\curl.exe (SystemRoot is not set)"
        raise FetchError(f"{lead}; the Windows curl fallback is unavailable (curl.exe not found at {where}); "
                         f"{OFFLINE_HINT}")
    header_file = dest.with_name(f"{dest.name}.{_token()}.headers")
    limit = str(max(1, int(timeout)))
    ceiling = _curl_ceiling(max_bytes)
    argv = [str(exe), "--silent", "--show-error", "--fail", "--location", "--proto", "=https",
            "--proto-redir", "=https", "--tlsv1.2", "--connect-timeout", limit,
            "--speed-limit", "1", "--speed-time", limit, "--max-time", str(ceiling),
            "-A", USER_AGENT]
    if max_bytes:
        argv += ["--max-filesize", str(int(max_bytes))]
    argv += ["-D", str(header_file), "-o", str(part), "--write-out", "%{http_code}"]
    for name, value in (headers or {}).items():
        if str(name).lower() in ("user-agent", "if-none-match"):
            continue
        if not _safe_header_value(f"{name}{value}"):
            raise FetchError(f"download {url}: header {name!r} contains a line break or NUL")
        argv += ["-H", f"{name}: {value}"]
    if etag:
        argv += ["-H", f"If-None-Match: {etag}"]
    argv += ["--url", url]
    try:
        try:
            r = runner(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=ceiling + CURL_RUN_MARGIN_S, stdin=subprocess.DEVNULL,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except Exception as e:  # noqa: BLE001 - cannot start, timed out: a FetchError like any other
            raise FetchError(f"{lead}; the Windows curl fallback could not run ({type(e).__name__}: {e}); "
                             f"{OFFLINE_HINT}") from None
        if r.returncode == _CURL_TOO_LARGE and max_bytes:
            raise _too_large(url, max_bytes)
        if r.returncode != 0:
            tail = " ".join((r.stderr or "").split())[-300:]
            raise FetchError(f"{lead}; the Windows curl fallback also failed (exit {r.returncode}"
                             f"{': ' + tail if tail else ''}); {OFFLINE_HINT}")
        code = (r.stdout or "").strip()[-3:]
        new_etag = _last_etag(header_file)
        note = f"Python TLS verification failed ({first}); downloaded with Windows curl (Schannel)"
        if code == "304":
            return FetchResult(304, new_etag or etag, None, "curl", note)
        if not (code.isdigit() and code.startswith("2")):
            raise FetchError(f"{lead}; Windows curl got HTTP {code or '?'}", status=int(code) if code.isdigit() else None)
        if not part.is_file():
            part.write_bytes(b"")   # curl writes no file for an empty body
        if max_bytes and part.stat().st_size > max_bytes:
            raise _too_large(url, max_bytes)
        _replace(part, dest)
        return FetchResult(int(code), new_etag, dest, "curl", note)
    finally:
        header_file.unlink(missing_ok=True)


def fetch(url: str, dest: Path, *, headers: dict | None = None, opener=urllib.request.urlopen,
          etag: str | None = None, timeout: float = DEFAULT_TIMEOUT_S, max_bytes: int | None = None,
          runner=None) -> FetchResult:
    """Download `url` to `dest` (through a unique .part file, then os.replace). Sends
    `User-Agent: dfir-install` and `If-None-Match: <etag>` when given; a 304 returns status 304 and
    no path. Raises FetchError (a RuntimeError) with a user-facing message on any failure."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if etag is not None and (not isinstance(etag, str) or not _safe_header_value(etag)):
        etag = None   # an ETag (from a hand-edited lockfile or a server) never becomes a header line;
                      # dropping If-None-Match only costs a full download
    part = dest.with_name(f"{dest.name}.{_token()}.part")
    try:
        try:
            return _urllib(url, dest, part, headers, opener, etag, timeout, max_bytes)
        except FetchError:
            raise
        except Exception as e:  # noqa: BLE001 - classified below
            if _cert_error(e) is None:
                raise FetchError(f"download {url}: {_describe(e)}") from None
            if not _on_windows():
                raise FetchError(f"download {url}: TLS certificate verification failed ({_describe(e)}); "
                                 f"{OFFLINE_HINT}") from None
            first = _describe(e)
        part.unlink(missing_ok=True)
        return _curl(url, dest, part, headers, etag, timeout, max_bytes, runner or _default_runner, first)
    finally:
        part.unlink(missing_ok=True)
