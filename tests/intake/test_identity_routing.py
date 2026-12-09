"""Plan H2 task 2: content-based evidence identity (moved / missing) and OS routing."""
import os
from types import SimpleNamespace

from dfir.agents.loop import AgentResult
from dfir.intake.manifest import (EvidenceItem, Manifest, apply_os_routing, build_manifest,
                                  match_moved)
from dfir.intake.hashing import hash_files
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
    it.sha256, it.md5 = hash_files([old])
    sha, md5 = it.sha256, it.md5
    new = tmp_path / "E" / "case" / "disk.dd"
    new.parent.mkdir(parents=True)
    old.rename(new)
    os.utime(new, ns=(it.mtime_ns + 10**9, it.mtime_ns + 10**9))  # a copy: new mtime
    m2 = build_manifest([new.parent], existing=m)
    assert len(m2.items) == 1
    j = m2.items[0]
    assert j.evidence_id == it.evidence_id and j.label == "D1_WS01"
    assert j.path == new.resolve() and j.moved_from == str(old.resolve())
    assert (j.sha256, j.md5, j.host, j.os, j.probed) == (sha, md5, "WS01", "windows", True)
    assert j.status == "pending" and j.playbook == "windows_disk"
    assert m2.changed == []  # not re-parsed: events are tied to the evidence id
    assert any("moved from" in n and "(same content, sha256 verified)" in n for n in j.notes)
    # round trip keeps moved_from
    m2.save(tmp_path / "m.json")
    assert Manifest.load(tmp_path / "m.json").items[0].moved_from == str(old.resolve())


def test_pcap_routed_to_pcap_playbook(tmp_path):
    from dfir.intake.labels import assign_labels
    p = tmp_path / "in" / "cap.pcap"
    p.parent.mkdir()
    p.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 60)
    m = build_manifest([p.parent])
    assign_labels(m)
    it = m.items[0]
    assert it.kind == "pcap" and it.status == "pending" and it.playbook == "pcap"
    assert not any("no M1 playbook" in n for n in it.notes)
    assert it.label.startswith("N001_")


def test_memory_routed_to_memory_playbook(tmp_path):
    import random
    from dfir.intake.labels import assign_labels
    d = tmp_path / "in"
    d.mkdir()
    (d / "a_ws.vmem").write_bytes(random.Random(11).randbytes(64 * 1024))
    (d / "b_lime.bin").write_bytes(b"EMiL" + b"\x01\x00\x00\x00" + b"\x00" * 4088)
    m = build_manifest([d])
    assign_labels(m)
    assert len(m.items) == 2
    for it in m.items:
        assert it.kind == "memory", (it.path.name, it.kind)
        assert it.status == "pending" and it.playbook == "memory"
        assert not any("no M1 playbook" in n for n in it.notes)
        assert it.label.startswith("M")


def test_encrypted_memory_or_pcap_stays_encrypted(tmp_path, monkeypatch):
    from dfir.intake import manifest as mf
    from dfir.intake.identify import Identification
    d = tmp_path / "in"
    d.mkdir()
    (d / "cap.pcap").write_bytes(b"\x00" * 64)
    (d / "ram.mem").write_bytes(b"\x00" * 64)
    kinds = {"cap.pcap": "pcap", "ram.mem": "memory"}
    monkeypatch.setattr(mf, "_safe_identify", lambda p: Identification(kinds[p.name], True, []))
    m = build_manifest([d])
    assert {(i.kind, i.status, i.playbook) for i in m.items} == {
        ("pcap", "encrypted", None), ("memory", "encrypted", None)}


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


def test_same_name_and_size_but_different_content_is_not_a_move(tmp_path):
    old = _disk(tmp_path / "a" / "disk.dd", b"\x01" * 512)
    m = build_manifest([old.parent])
    m.items[0].sha256, m.items[0].md5 = hash_files([old])
    eid = m.items[0].evidence_id
    old.unlink()
    new = _disk(tmp_path / "b" / "disk.dd", b"\x02" * 512)  # same name and size, other content
    m2 = build_manifest([new.parent], existing=m)
    fresh = next(i for i in m2.items if i.path == new.resolve())
    assert fresh.evidence_id != eid and fresh.moved_from is None and fresh.sha256 is None
    assert m2.get(eid).status == "missing"


def test_same_content_is_a_move_and_hash_is_reused(tmp_path):
    old = _disk(tmp_path / "a" / "disk.dd", b"\x01" * 512)
    m = build_manifest([old.parent])
    m.items[0].sha256, m.items[0].md5 = hash_files([old])
    eid, sha = m.items[0].evidence_id, m.items[0].sha256
    new = tmp_path / "b" / "disk.dd"
    new.parent.mkdir()
    old.rename(new)
    j = build_manifest([new.parent], existing=m).items[0]
    assert j.evidence_id == eid and j.sha256 == sha and j.md5 and j.moved_from


def test_unhashed_previous_item_matches_on_name_and_size(tmp_path):
    old = _disk(tmp_path / "a" / "disk.dd")
    m = build_manifest([old.parent])  # never hashed
    new = tmp_path / "b" / "disk.dd"
    new.parent.mkdir()
    old.rename(new)
    j = build_manifest([new.parent], existing=m).items[0]
    assert j.evidence_id == m.items[0].evidence_id and j.sha256 is None


def test_missing_linux_item_stays_missing_and_notes_do_not_grow(tmp_path):
    a = _disk(tmp_path / "ev" / "a.dd")
    m = build_manifest([a.parent])
    m.items[0].os, m.items[0].probed = "linux", True
    eid = m.items[0].evidence_id
    a.unlink()
    m2 = build_manifest([tmp_path / "ev"], existing=m)
    assert apply_os_routing(m2.get(eid)) is False
    m3 = build_manifest([tmp_path / "ev"], existing=m2)
    apply_os_routing(m3.get(eid))
    it = m3.get(eid)
    assert it.status == "missing" and it.playbook is None
    assert len(it.notes) == len(m2.get(eid).notes)
    assert sum("missing" in n for n in it.notes) == 1


def test_os_default_is_unknown_not_unsupported():
    it = EvidenceItem("E001", None, kind="raw_disk", status="pending", playbook="windows_disk", os="default")
    assert apply_os_routing(it) is False and it.playbook == "windows_disk" and it.status == "pending"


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
                      os="macos", probed=True)
    assert apply_os_routing(it) is True
    assert it.playbook is None and it.status == "unsupported"
    assert "OS macos: no playbook yet" in it.notes
    apply_os_routing(it)  # idempotent
    assert it.notes.count("OS macos: no playbook yet") == 1


def test_os_routing_linux_goes_to_linux_disk():
    for os_ in ("linux", "Linux", "unix", "proxmox", "vyos", " linux "):
        it = EvidenceItem("E001", None, kind="raw_disk", status="pending", playbook="windows_disk",
                          os=os_, probed=True)
        assert apply_os_routing(it) is True, os_
        assert it.playbook == "linux_disk" and it.status == "pending", os_
        assert not any("no playbook yet" in n for n in it.notes), os_
        assert apply_os_routing(it) is False, os_  # already routed: nothing changes
        assert it.playbook == "linux_disk" and it.status == "pending", os_


def test_os_routing_other_unix_unsupported():
    for os_ in ("macos", "android", "esxi"):
        it = EvidenceItem("E001", None, kind="raw_disk", status="pending", playbook="windows_disk",
                          os=os_, probed=True)
        assert apply_os_routing(it) is True, os_
        assert it.playbook is None and it.status == "unsupported", os_
        assert it.notes == [f"OS {os_}: no playbook yet"], os_
        assert apply_os_routing(it) is False, os_  # idempotent
        assert it.notes == [f"OS {os_}: no playbook yet"], os_
    # an older note with the "(Linux playbook planned)" suffix is replaced, not duplicated
    it = EvidenceItem("E001", None, kind="raw_disk", status="pending", playbook="windows_disk",
                      os="macos", notes=["OS macos: no playbook yet (Linux playbook planned)", "keep"])
    assert apply_os_routing(it) is True
    assert it.notes == ["keep", "OS macos: no playbook yet"]


def test_os_routing_linux_reroutes_old_unsupported_item():
    it = EvidenceItem("E001", None, kind="ewf", status="pending", playbook="windows_disk", os="linux",
                      probed=True, notes=["OS linux: no playbook yet (Linux playbook planned)", "keep"])
    assert apply_os_routing(it) is True
    assert it.playbook == "linux_disk" and it.status == "pending"
    assert it.notes == ["keep"]
    # an item still marked unsupported by the old routing (no playbook) is routed too
    old = EvidenceItem("E002", None, kind="raw_disk", status="unsupported", playbook=None, os="linux",
                       notes=["OS linux: no playbook yet (Linux playbook planned)"])
    assert apply_os_routing(old) is True
    assert old.playbook == "linux_disk" and old.status == "pending" and old.notes == []


def test_os_routing_keeps_windows_and_unknown():
    for os_ in ("windows", "Windows", None, ""):
        it = EvidenceItem("E001", None, kind="raw_disk", status="pending", playbook="windows_disk", os=os_)
        assert apply_os_routing(it) is False
        assert it.playbook == "windows_disk" and it.status == "pending"
    enc = EvidenceItem("E002", None, kind="raw_disk", status="encrypted", os="linux")
    assert apply_os_routing(enc) is False and enc.status == "encrypted"


def test_os_routing_reaches_the_report_as_a_limitation(tmp_path):
    it = EvidenceItem("E001", tmp_path / "l.dd", kind="raw_disk", status="pending", playbook="windows_disk",
                      os="macos")
    apply_os_routing(it)
    lims = _limitations(Manifest([it]), [], SimpleNamespace(status="done", error=None), 0, [])
    assert any("OS macos: no playbook yet" in l for l in lims)
    assert not any("Linux playbook planned" in l for l in lims)
    # a Linux disk is parsed, not a limitation
    lin = EvidenceItem("E002", tmp_path / "m.dd", kind="raw_disk", status="pending", playbook="windows_disk",
                       os="linux")
    apply_os_routing(lin)
    lims = _limitations(Manifest([lin]), [], SimpleNamespace(status="done", error=None), 0, [])
    assert not any("no playbook yet" in l or "unsupported" in l for l in lims)
