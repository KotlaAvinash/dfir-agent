"""Benchmark 2, B1: a file antivirus blocked is the antivirus limitation, not a read error."""
import errno

from dfir.pipeline import avblock
from dfir.pipeline.avblock import AV_WINERRORS, av_blocked, is_removed, quarantine_note
from dfir.pipeline.runner import QUARANTINE_NOTE


def _win_err(code: int) -> OSError:
    """An OSError as Windows raises it for a Win32 error ``code`` (winerror set)."""
    e = OSError(errno.EINVAL, "Operation did not complete successfully")
    e.winerror = code
    return e


def test_winerror_225_and_226_are_antivirus():
    assert AV_WINERRORS == {225, 226}
    assert av_blocked(_win_err(225)) and av_blocked(_win_err(226))
    assert not av_blocked(_win_err(5))  # access denied is something else
    assert not av_blocked(FileNotFoundError(errno.ENOENT, "gone"))
    assert not av_blocked(None) and not av_blocked(ValueError("x"))


def test_bare_errno_22_is_probed_for_the_real_win32_code(monkeypatch, tmp_path):
    # open() goes through the C runtime: the block arrives as [Errno 22] with no winerror
    f = tmp_path / "hayabusa.csv"
    seen = []
    monkeypatch.setattr(avblock, "_probe_winerror", lambda p: seen.append(p) or 225)
    assert av_blocked(OSError(errno.EINVAL, "Invalid argument"), f) and seen == [f]
    monkeypatch.setattr(avblock, "_probe_winerror", lambda p: None)
    assert not av_blocked(OSError(errno.EINVAL, "Invalid argument"), f)
    # no path known: never guessed
    monkeypatch.setattr(avblock, "_probe_winerror", lambda p: 225)
    assert not av_blocked(OSError(errno.EINVAL, "Invalid argument"))


def test_wrapped_os_error_is_found():
    try:
        try:
            raise _win_err(226)
        except OSError as inner:
            raise RuntimeError("reader failed") from inner
    except RuntimeError as outer:
        assert av_blocked(outer)


def test_probe_of_a_readable_file_finds_nothing(tmp_path):
    f = tmp_path / "ok.csv"
    f.write_text("a\n", encoding="utf-8")
    assert avblock._probe_winerror(f) is None


def test_note_is_the_runner_limitation_text():
    assert quarantine_note("hayabusa.csv") == QUARANTINE_NOTE.format(file="hayabusa.csv")
    assert "antivirus quarantine likely" in quarantine_note("x")


def test_is_removed_counts_an_antivirus_block(monkeypatch, tmp_path):
    f = tmp_path / "tool.csv"
    f.write_bytes(b"abc")
    assert not is_removed(str(f), 3)
    real_open = open

    def blocked(path, *a, **kw):
        if str(path) == str(f):
            raise _win_err(225)
        return real_open(path, *a, **kw)
    monkeypatch.setattr("builtins.open", blocked)
    assert is_removed(str(f), 3)
