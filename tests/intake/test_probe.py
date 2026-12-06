import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))  # spawned child inherits sys.path

from dfir.intake.manifest import EvidenceItem
from dfir.intake.probe import ProbeResult, probe_disk


def _item(tmp_path):
    return EvidenceItem("E001", tmp_path / "d.dd", kind="raw_disk")


def test_failed_probe_counts_attempts_and_stops_after_two(tmp_path):
    from dfir.intake.manifest import build_manifest
    from dfir.intake.probe import needs_probe, record_probe
    f = tmp_path / "d.dd"
    f.write_bytes(b"\x00" * 510 + b"\x55\xaa" + b"\x00" * 512)
    m = build_manifest([f])
    it = m.items[0]
    assert needs_probe(it)
    record_probe(it, ProbeResult(None, None, [], "boom"))
    assert it.probe_attempts == 1 and needs_probe(it) and not any("probe failed" in n for n in it.notes)
    it = build_manifest([f], existing=m).items[0]  # the counter survives a re-intake
    assert it.probe_attempts == 1
    record_probe(it, ProbeResult(None, None, [], "boom"))
    assert not needs_probe(it) and it.notes[-1].startswith("identification probe failed 2 times")
    record_probe(it, ProbeResult("WS01", "windows", ["Ntfs"], None))  # a success still counts
    assert it.probed and it.host == "WS01"


def test_probe_returns_host_and_os(tmp_path):
    r = probe_disk(_item(tmp_path), 60, opener="probe_fakes:ok")
    assert r == ProbeResult("WS01", "windows", ["NtfsFilesystem"], None)


def test_probe_timeout_returns_error(tmp_path):
    r = probe_disk(_item(tmp_path), 1, opener="probe_fakes:slow")
    assert r.host is None and r.os is None and r.filesystems == []
    assert "timed out" in r.error


def test_probe_exception_returns_error(tmp_path):
    r = probe_disk(_item(tmp_path), 60, opener="probe_fakes:boom")
    assert r.host is None and "RuntimeError: cannot open" in r.error


def test_probe_real_opener_on_junk_image_never_raises(tmp_path):
    p = tmp_path / "d.dd"
    p.write_bytes(b"\x00" * 1024)
    r = probe_disk(EvidenceItem("E001", p, kind="raw_disk"), 120)
    # dissect opens junk as os='default' without error: no host, and either way no exception
    assert r.host is None and (r.error or r.os == "default")
