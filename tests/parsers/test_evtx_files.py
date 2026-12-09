"""Task 6: loose EVTX members parsed with dissect.eventlog into dissect_windows-shaped rows.

A real EVTX cannot be produced as a tiny synthetic fixture (the format needs an ElfFile header,
64 KiB ElfChnk chunks with binary-XML templates), so the success-path tests monkeypatch
``evtx_files.Evtx`` with a fake reader yielding the same dicts ``dissect.eventlog.evtx.Evtx``
yields.  The non-EVTX-bytes test runs the real reader (it must reject the file cleanly).
"""
import json
from datetime import datetime, timezone
from pathlib import Path

from dfir.intake.manifest import EvidenceItem
from dfir.parsers import evtx_files
from dfir.parsers.dissect_windows import record_to_row
from dfir.parsers.evtx_files import EvtxFiles
from dfir.pipeline.base import StepContext
from dfir.settings import Settings

EVENTS = [
    {"Provider_Name": "Microsoft-Windows-Security-Auditing", "EventID": 4624,
     "TimeCreated_SystemTime": datetime(2020, 9, 18, 4, 17, 0, tzinfo=timezone.utc),
     "EventRecordID": 77, "Channel": "Security", "Computer": "DC01.example.test",
     "EventData.TargetUserName": "alice", "EventData.LogonType": "3"},
    {"Provider_Name": "Service Control Manager", "EventID": 7045,
     "TimeCreated_SystemTime": datetime(2020, 9, 18, 4, 20, 0, tzinfo=timezone.utc),
     "EventRecordID": 78, "Channel": "System", "Computer": "DC01.example.test"},
]


class _FakeEvtx:
    def __init__(self, fh, path=None):
        data = fh.read(8)
        if data.startswith(b"BOOM"):
            raise ValueError("bad header")
        self.fh = fh

    def __iter__(self):
        yield from (dict(e) for e in EVENTS)


def _evtx(tmp_path, name, magic=b"ElfFile\x00"):
    p = tmp_path / "in" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(magic + bytes(100))
    return p


def _run(tmp_path, members, **kw):
    item = EvidenceItem("E003", Path(members[0]).parent, kind="log_source", members=list(members),
                        log_type="windows_evtx", playbook="evtx_logs", **kw)
    ctx = StepContext(tmp_path / "case", tmp_path / "work", Settings(workers=1, tools={}), {})
    out = EvtxFiles().run(item, ctx)
    rows = []
    if out.rows_file:
        rows = [json.loads(l) for l in Path(out.rows_file).read_text(encoding="utf-8").splitlines()]
    return out, rows


def test_evtx_files_rows_match_dissect_shape(tmp_path, monkeypatch):
    monkeypatch.setattr(evtx_files, "Evtx", _FakeEvtx)
    p = _evtx(tmp_path, "Security.evtx")
    out, rows = _run(tmp_path, [p])
    assert out.status == "done" and len(rows) == 2
    r = rows[0]
    assert r["artifact"] == "evtx" and r["event_type"] == "evtx" and r["kind"] == "event"
    assert r["ts_utc"] == "2020-09-18T04:17:00+00:00"
    assert r["host"] == "DC01.example.test"
    assert r["extra"]["Channel"] == "Security" and r["extra"]["EventID"] == 4624
    assert r["extra"]["EventData_TargetUserName"] == "alice"  # dissect's key sanitising
    assert r["message"].startswith("evtx: ")
    assert r["source_file"] == str(p)
    assert r["raw_ref"] == f"E003:evtx:{p}#77"
    # same keys as the shared converter produces
    ref = record_to_row({"ts": EVENTS[0]["TimeCreated_SystemTime"], "Provider_Name": "x"}, "evtx", "E003", "h")
    assert set(ref) == set(r)


def test_non_evtx_member_is_counted_not_a_crash(tmp_path):
    good = _evtx(tmp_path, "a.evtx")
    bad = tmp_path / "in" / "b.evtx"
    bad.write_bytes(b"this is not an evtx file at all" * 10)
    out, rows = _run(tmp_path, [bad])  # the real reader rejects it
    assert out.status == "failed" and "b.evtx" in " ".join(out.notes) and rows == []
    assert good.exists()


def test_partial_when_one_member_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(evtx_files, "Evtx", _FakeEvtx)
    a = _evtx(tmp_path, "a.evtx")
    b = _evtx(tmp_path, "b.evtx", magic=b"BOOMBOOM")
    out, rows = _run(tmp_path, [a, b])
    assert out.status == "partial" and len(rows) == 2 and "b.evtx" in " ".join(out.notes)


def test_member_blocked_by_antivirus_is_the_av_limitation(tmp_path, monkeypatch):
    # benchmark2 B1
    import builtins

    from dfir.pipeline.avblock import quarantine_note
    monkeypatch.setattr(evtx_files, "Evtx", _FakeEvtx)
    a = _evtx(tmp_path, "a.evtx")
    b = _evtx(tmp_path, "b.evtx")
    real_open = builtins.open

    def fake_open(path, *args, **kw):
        if Path(path) == b:
            e = OSError(22, "Operation did not complete successfully because the file contains a virus")
            e.winerror = 226
            raise e
        return real_open(path, *args, **kw)
    monkeypatch.setattr(builtins, "open", fake_open)
    out, rows = _run(tmp_path, [a, b])
    assert out.status == "partial" and len(rows) == 2 and out.blocked == ["b.evtx"]
    assert any(n.startswith("b.evtx:") and quarantine_note("b.evtx") in n for n in out.notes)


def test_duplicate_member_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(evtx_files, "Evtx", _FakeEvtx)
    a = _evtx(tmp_path, "a.evtx")
    b = _evtx(tmp_path, "b.evtx")
    out, rows = _run(tmp_path, [a, b], duplicates={str(b): str(a)})
    assert len(rows) == 2 and "duplicate" in " ".join(out.notes)


def test_empty_evtx_is_done_with_no_records_note(tmp_path, monkeypatch):
    class _Empty(_FakeEvtx):
        def __iter__(self):
            return iter(())
    monkeypatch.setattr(evtx_files, "Evtx", _Empty)
    out, rows = _run(tmp_path, [_evtx(tmp_path, "cleared.evtx")])
    assert out.status == "done" and rows == [] and "no records" in " ".join(out.notes)


def test_dropped_events_are_counted(tmp_path, monkeypatch):
    class _Bad(_FakeEvtx):
        def __iter__(self):
            yield dict(EVENTS[0])
            yield {"EventID": 1, "TimeCreated_SystemTime": "not a date", "Computer": object()}
            yield dict(EVENTS[1])
    monkeypatch.setattr(evtx_files, "Evtx", _Bad)
    monkeypatch.setattr(evtx_files, "record_to_row",
                        lambda rec, *a: (_ for _ in ()).throw(ValueError("boom"))
                        if rec.get("EventID") == 1 else record_to_row(rec, *a))
    out, rows = _run(tmp_path, [_evtx(tmp_path, "a.evtx")])
    assert out.status == "partial" and len(rows) == 2
    assert "1 event(s) dropped" in " ".join(out.notes)
