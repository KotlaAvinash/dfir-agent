"""Plan H2 task 2: content-based evidence identity (moved / missing) and OS routing."""
import os
from types import SimpleNamespace

from dfir.agents.loop import AgentResult
from dfir.intake.manifest import (EvidenceItem, Manifest, apply_os_routing, build_manifest,
                                  match_moved)
from dfir.report.markdown import _limitations

MBR = b"\x00" * 510 + b"\x55\xaa"


def _disk(path, extra=b"\x00" * 512):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(MBR + extra)
    return path


def test_drive_letter_move_keeps_id_label_and_state(tmp_path):
    old = _disk(tmp_path / "D" / "case" / "disk.dd")
    m = build_manifest([old.parent])
    it = m.items[0]
    it.label, it.host, it.os, it.probed = "D1_WS01", "WS01", "windows", True
    it.sha256, it.md5 = "a" * 64, "b" * 32
    new = tmp_path / "E" / "case" / "disk.dd"
    new.parent.mkdir(parents=True)
    old.rename(new)
    os.utime(new, ns=(it.mtime_ns + 10**9, it.mtime_ns + 10**9))  # a copy: new mtime
    m2 = build_manifest([new.parent], existing=m)
    assert len(m2.items) == 1
    j = m2.items[0]
    assert j.evidence_id == it.evidence_id and j.label == "D1_WS01"
    assert j.path == new.resolve() and j.moved_from == str(old.resolve())
    assert (j.sha256, j.md5, j.host, j.os, j.probed) == ("a" * 64, "b" * 32, "WS01", "windows", True)
    assert j.status == "pending" and j.playbook == "windows_disk"
    assert m2.changed == []  # not re-parsed: events are tied to the evidence id
    assert any("moved from" in n for n in j.notes)
    # round trip keeps moved_from
    m2.save(tmp_path / "m.json")
    assert Manifest.load(tmp_path / "m.json").items[0].moved_from == str(old.resolve())


def test_different_size_is_not_a_move(tmp_path):
    old = _disk(tmp_path / "a" / "disk.dd")
    m = build_manifest([old.parent])
    old.unlink()
    new = _disk(tmp_path / "b" / "disk.dd", b"\x00" * 2048)
    m2 = build_manifest([new.parent], existing=m)
    by = {i.path: i for i in m2.items}
    assert by[new.resolve()].evidence_id != m.items[0].evidence_id
    assert by[new.resolve()].moved_from is None
    assert by[old.resolve()].status == "missing"


def test_ambiguous_candidates_are_not_matched(tmp_path):
    a = _disk(tmp_path / "x" / "disk.dd")
    b = _disk(tmp_path / "y" / "disk.dd")
    m = build_manifest([a.parent, b.parent])
    a.unlink(), b.unlink()
    new = _disk(tmp_path / "z" / "other" / "disk.dd")
    m2 = build_manifest([new.parent], existing=m)
    fresh = next(i for i in m2.items if i.path == new.resolve())
    assert fresh.moved_from is None
    assert sum(1 for i in m2.items if i.status == "missing") == 2


def test_match_moved_uses_sha256_when_both_known(tmp_path):
    old = EvidenceItem("E001", tmp_path / "gone" / "disk.dd", kind="raw_disk", size=10, sha256="a" * 64)
    new_path = tmp_path / "new" / "disk.dd"
    assert match_moved([old], new_path, "raw_disk", 10, "b" * 64) is None
    assert match_moved([old], new_path, "raw_disk", 10, "a" * 64) is old
    # not hashed yet in this run: name + size (the end-of-run re-verification catches changes)
    assert match_moved([old], new_path, "raw_disk", 10, None) is old
    assert match_moved([old], new_path, "raw_disk", 11, None) is None
    assert match_moved([old], tmp_path / "new" / "other.dd", "raw_disk", 10, None) is None


def test_missing_item_is_kept_not_parsed_and_reported(tmp_path):
    a = _disk(tmp_path / "ev" / "a.dd")
    b = _disk(tmp_path / "ev" / "b.dd", b"\x00" * 4096)
    m = build_manifest([a.parent])
    m.items[0].label = "D1"
    gone = m.items[0]
    gone_path = gone.path
    gone.path.unlink()
    m2 = build_manifest([b.parent], existing=m)
    miss = m2.get(gone.evidence_id)
    assert miss.status == "missing" and miss.playbook is None and miss.label == "D1"
    assert miss.path == gone_path
    assert m2.changed == []
    m3 = build_manifest([b.parent], existing=m2)  # stays missing, notes not piled up
    assert m3.get(gone.evidence_id).status == "missing"
    assert sum("missing" in n for n in m3.get(gone.evidence_id).notes) == 1
    lead = AgentResult("done", "x", 1)
    lims = _limitations(m3, [], lead, 0, [])
    line = f"D1 {gone_path.name}: evidence missing at {gone_path} (not found on this run)"
    assert line in lims
    assert not any("unsupported" in l for l in lims)


def test_missing_stays_out_of_unsupported_rollup(tmp_path):
    items = [EvidenceItem(f"E00{i}", tmp_path / f"f{i}.bin", kind="raw_disk", status="missing",
                          label=f"D{i}") for i in (1, 2)]
    lims = _limitations(Manifest(items), [], AgentResult("done", "x", 1), 0, [])
    assert len([l for l in lims if "evidence missing at" in l]) == 2
    assert not any("unsupported" in l for l in lims)


def test_missing_item_reappears_at_same_path(tmp_path):
    a = _disk(tmp_path / "ev" / "a.dd")
    m = build_manifest([a.parent])
    eid = m.items[0].evidence_id
    data = a.read_bytes()
    a.unlink()
    miss = build_manifest([tmp_path / "ev" / "nothing"], existing=m)
    assert miss.get(eid).status == "missing"
    a.write_bytes(data)
    back = build_manifest([a.parent], existing=miss)
    assert back.get(eid).status == "pending" and back.get(eid).playbook == "windows_disk"


def test_os_routing_non_windows_is_unsupported():
    it = EvidenceItem("E001", None, kind="raw_disk", status="pending", playbook="windows_disk",
                      os="linux", probed=True)
    assert apply_os_routing(it) is True
    assert it.playbook is None and it.status == "unsupported"
    assert "OS linux: no playbook yet (Linux playbook planned)" in it.notes
    apply_os_routing(it)  # idempotent
    assert it.notes.count("OS linux: no playbook yet (Linux playbook planned)") == 1


def test_os_routing_keeps_windows_and_unknown():
    for os_ in ("windows", "Windows", None, ""):
        it = EvidenceItem("E001", None, kind="raw_disk", status="pending", playbook="windows_disk", os=os_)
        assert apply_os_routing(it) is False
        assert it.playbook == "windows_disk" and it.status == "pending"
    enc = EvidenceItem("E002", None, kind="raw_disk", status="encrypted", os="linux")
    assert apply_os_routing(enc) is False and enc.status == "encrypted"


def test_os_routing_reaches_the_report_as_a_limitation(tmp_path):
    it = EvidenceItem("E001", tmp_path / "l.dd", kind="raw_disk", status="pending", playbook="windows_disk",
                      os="linux")
    apply_os_routing(it)
    lims = _limitations(Manifest([it]), [], SimpleNamespace(status="done", error=None), 0, [])
    assert any("OS linux: no playbook yet (Linux playbook planned)" in l for l in lims)
