import ssl
from email.message import Message
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest

from dfir.toolreg import fetch as fetch_mod
from dfir.toolreg.fetch import FetchError, FetchResult, fetch

from .fakes import SSL_TEXT, FakeCurl, FakeOpener, FakeResponse, fake_windows_curl, spaced, ssl_opener

URL = "https://github.com/example/tool/releases/download/v1.0.0/tool-v1.0.0-windows.zip"


@pytest.fixture
def win(tmp_path, monkeypatch):
    return fake_windows_curl(tmp_path, monkeypatch)


def _no_leftovers(folder: Path):
    return [p.name for p in folder.iterdir() if p.name.endswith((".part", ".headers"))]


def test_urllib_download_and_etag(tmp_path):
    d = spaced(tmp_path)
    opener = FakeOpener({URL: FakeResponse(b"zip bytes", headers={"ETag": '"abc"'})})
    res = fetch(URL, d / "out" / "tool.zip", opener=opener, timeout=30)
    assert isinstance(res, FetchResult)
    assert (res.status, res.etag, res.transport) == (200, '"abc"', "urllib")
    assert res.path == d / "out" / "tool.zip" and res.path.read_bytes() == b"zip bytes"
    req = opener.requests[0]
    assert req.get_header("User-agent") == "dfir-install" and req.get_header("If-none-match") is None
    assert not _no_leftovers(d / "out")


def test_urllib_304_both_forms(tmp_path):
    d = spaced(tmp_path)

    def raise_304(req):
        raise HTTPError(req.full_url, 304, "Not Modified", Message(), None)

    for route in (raise_304, FakeResponse(b"", status=304)):
        opener = FakeOpener({URL: route})
        res = fetch(URL, d / "tool.zip", opener=opener, etag='"abc"')
        assert (res.status, res.path, res.etag, res.transport) == (304, None, '"abc"', "urllib")
        assert opener.requests[0].get_header("If-none-match") == '"abc"'
    assert not (d / "tool.zip").exists()


@pytest.mark.parametrize("wrapped", [True, False])
def test_ssl_error_falls_back_to_windows_curl_with_exact_argv(tmp_path, win, wrapped):
    d = spaced(tmp_path)
    curl = FakeCurl()
    dest = d / "cache dir" / "tool.zip"
    res = fetch(URL, dest, opener=ssl_opener(wrapped), etag='"old"', timeout=45, runner=curl)
    assert (res.status, res.transport, res.etag) == (200, "curl", '"final-tag"')
    assert res.path == dest and dest.read_bytes() == b"PK zip bytes"
    assert SSL_TEXT in res.note
    assert len(curl.calls) == 1
    argv, kw = curl.calls[0]
    part, hdr = Path(argv[argv.index("-o") + 1]), Path(argv[argv.index("-D") + 1])
    assert part.parent == dest.parent and part.name.startswith("tool.zip.") and part.name.endswith(".part")
    assert hdr.parent == dest.parent and hdr.name.endswith(".headers")
    # 45 s is a connect / stall limit, never a whole-transfer cap: --max-time is the generous ceiling
    assert argv == [str(win), "--silent", "--show-error", "--fail", "--location", "--proto", "=https",
                    "--proto-redir", "=https", "--tlsv1.2", "--connect-timeout", "45",
                    "--speed-limit", "1", "--speed-time", "45", "--max-time", "3600", "-A", "dfir-install",
                    "-D", str(hdr), "-o", str(part), "--write-out", "%{http_code}",
                    "-H", 'If-None-Match: "old"', "--url", URL]
    assert not {"-k", "--insecure", "--ssl-no-revoke"} & set(argv)
    assert kw.get("shell") in (None, False) and kw["timeout"] == 3600 + fetch_mod.CURL_RUN_MARGIN_S
    assert not _no_leftovers(dest.parent)


def test_curl_ceiling_scales_with_max_bytes(tmp_path, win):
    curl = FakeCurl()
    two_gib = 2 << 30
    fetch(URL, spaced(tmp_path) / "t.zip", opener=ssl_opener(), timeout=60, max_bytes=two_gib, runner=curl)
    argv, kw = curl.calls[0]
    ceiling = -(-two_gib // fetch_mod.CURL_MIN_RATE_BPS)
    assert ceiling > 3600
    assert argv[argv.index("--max-time") + 1] == str(ceiling)
    assert argv[argv.index("--connect-timeout") + 1] == "60" and argv[argv.index("--speed-time") + 1] == "60"
    assert kw["timeout"] == ceiling + fetch_mod.CURL_RUN_MARGIN_S


@pytest.mark.parametrize("bad", ['"a"\r\nX-Evil: 1', '"a"\nb', '"a\0"'])
def test_unsafe_etag_is_dropped(tmp_path, win, bad):
    d = spaced(tmp_path)
    curl = FakeCurl()
    fetch(URL, d / "t.zip", opener=ssl_opener(), etag=bad, runner=curl)
    argv = curl.calls[0][0]
    assert "If-None-Match" not in " ".join(argv) and not any("\n" in a or "\0" in a for a in argv)
    opener = FakeOpener({URL: b"zip"})
    res = fetch(URL, d / "u.zip", opener=opener, etag=bad)
    assert res.status == 200 and opener.requests[0].get_header("If-none-match") is None
    assert not _no_leftovers(d)


def test_curl_extra_headers_and_size_cap(tmp_path, win):
    d = spaced(tmp_path)
    curl = FakeCurl()
    fetch(URL, d / "t.zip", opener=ssl_opener(), headers={"Accept": "application/octet-stream"},
          timeout=10, max_bytes=1000, runner=curl)
    argv = curl.calls[0][0]
    assert argv[argv.index("--max-filesize") + 1] == "1000"
    assert argv[argv.index("--max-time") + 1] == "3600"  # small files still get the 60-minute floor
    assert argv[argv.index("-H") + 1] == "Accept: application/octet-stream"
    assert "If-None-Match" not in " ".join(argv)


def test_curl_304_maps_to_unchanged(tmp_path, win):
    d = spaced(tmp_path)
    curl = FakeCurl(body=None, code="304", headers='HTTP/1.1 304 Not Modified\r\nETag: "old"\r\n\r\n')
    res = fetch(URL, d / "tool.zip", opener=ssl_opener(), etag='"old"', runner=curl)
    assert (res.status, res.path, res.transport, res.etag) == (304, None, "curl", '"old"')
    assert not (d / "tool.zip").exists() and not _no_leftovers(d)


def test_curl_failure_gives_clear_error(tmp_path, win):
    d = spaced(tmp_path)
    curl = FakeCurl(returncode=35, stderr="curl: (35) schannel: next InitializeSecurityContext failed")
    with pytest.raises(FetchError) as ei:
        fetch(URL, d / "tool.zip", opener=ssl_opener(), runner=curl)
    msg = str(ei.value)
    assert SSL_TEXT in msg and "exit 35" in msg and "InitializeSecurityContext" in msg
    assert "-Offline" in msg and "certificate store" in msg
    assert not (d / "tool.zip").exists() and not _no_leftovers(d)


def test_curl_missing_gives_clear_error(tmp_path, monkeypatch):
    d = spaced(tmp_path)
    monkeypatch.setenv("SystemRoot", str(d / "no windows here"))
    monkeypatch.setattr(fetch_mod, "_on_windows", lambda: True)
    curl = FakeCurl()
    with pytest.raises(FetchError) as ei:
        fetch(URL, d / "tool.zip", opener=ssl_opener(), runner=curl)
    assert curl.calls == []
    assert SSL_TEXT in str(ei.value) and "curl.exe" in str(ei.value) and "-Offline" in str(ei.value)


def test_curl_runner_exception_is_a_fetch_error(tmp_path, win):
    def boom(argv, **kw):
        raise OSError("cannot start")

    with pytest.raises(FetchError, match="cannot start"):
        fetch(URL, spaced(tmp_path) / "t.zip", opener=ssl_opener(), runner=boom)


def test_no_fallback_off_windows(tmp_path, win, monkeypatch):
    monkeypatch.setattr(fetch_mod, "_on_windows", lambda: False)
    curl = FakeCurl()
    with pytest.raises(FetchError) as ei:
        fetch(URL, spaced(tmp_path) / "t.zip", opener=ssl_opener(), runner=curl)
    assert curl.calls == [] and SSL_TEXT in str(ei.value)


def test_no_fallback_on_404_or_other_network_errors(tmp_path, win):
    d = spaced(tmp_path)
    curl = FakeCurl()
    with pytest.raises(FetchError) as ei:
        fetch(URL, d / "t.zip", opener=FakeOpener({}), runner=curl)
    assert ei.value.status == 404 and "HTTP 404" in str(ei.value)

    def refused(req, timeout=None):
        raise URLError(ConnectionRefusedError(10061, "refused"))

    with pytest.raises(FetchError, match="refused"):
        fetch(URL, d / "t.zip", opener=refused, runner=curl)

    def other_ssl(req, timeout=None):
        raise URLError(ssl.SSLError(1, "wrong version number"))

    with pytest.raises(FetchError, match="wrong version number"):
        fetch(URL, d / "t.zip", opener=other_ssl, runner=curl)
    assert curl.calls == []


def test_urllib_size_cap(tmp_path):
    d = spaced(tmp_path)
    with pytest.raises(FetchError) as ei:
        fetch(URL, d / "t.zip", opener=FakeOpener({URL: b"x" * 50}), max_bytes=10)
    assert ei.value.too_large and not (d / "t.zip").exists() and not _no_leftovers(d)


def test_fetch_error_is_a_runtime_error():
    assert issubclass(FetchError, RuntimeError)
