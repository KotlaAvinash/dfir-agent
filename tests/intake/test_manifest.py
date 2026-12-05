import hashlib
from pathlib import Path

from dfir.intake.hashing import hash_files
from dfir.intake.manifest import EvidenceItem, Manifest, build_manifest

EWF = b"EVF\x09\x0d\x0a\xff\x00" + bytes(64)


def test_ewf_segments_attached_and_ids_stable(tmp_path):
    ev = tmp_path / "ev dir"
    ev.mkdir()
    for s in ("E01", "E02", "E03"):
        (ev / f"disk.{s}").write_bytes(EWF)
    (ev / "notes.txt").write_text("hello analyst")
    m = build_manifest([ev])
    disk = [i for i in m.items if i.kind == "ewf"]
    assert len(disk) == 1 and [p.name for p in disk[0].segments] == ["disk.E02", "disk.E03"]
    assert disk[0].playbook == "windows_disk"
    assert disk[0].size == 3 * len(EWF)
    assert not any(i.kind == "ewf_segment" for i in m.items)
    m2 = build_manifest([ev], existing=m)
    assert [i.evidence_id for i in m2.items] == [i.evidence_id for i in m.items]


def test_hash_files_concatenates(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"ab")
    b.write_bytes(b"c")
    sha, md5 = hash_files([a, b], chunk=1)
    assert sha == hashlib.sha256(b"abc").hexdigest()
    assert md5 == hashlib.md5(b"abc").hexdigest()


def test_manifest_roundtrip(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "disk.E01").write_bytes(EWF)
    (ev / "disk.E02").write_bytes(EWF)
    (ev / "a.txt").write_text("log line\n")
    m = build_manifest([ev])
    m.items[0].sha256 = "ab" * 32
    out = tmp_path / "manifest.json"
    m.save(out)
    m2 = Manifest.load(out)
    assert m2.items == m.items
    for i in m2.items:
        assert isinstance(i.path, Path)
        assert all(isinstance(s, Path) for s in i.segments)
    assert m2.get(m.items[0].evidence_id) == m.items[0]


def test_unsupported_kind_and_empty_file(tmp_path):
    (tmp_path / "a.txt").write_text("plain text log\n")
    (tmp_path / "empty.bin").write_bytes(b"")
    m = build_manifest([tmp_path])
    assert len(m.items) == 2
    for i in m.items:
        assert i.playbook is None
        assert i.status == ("listed" if i.kind == "text_document" else "unsupported")
        if i.status == "unsupported":
            assert f"no M1 playbook for {i.kind}" in i.notes
    assert [i.evidence_id for i in m.items] == ["E001", "E002"]


def test_encrypted_item(tmp_path, monkeypatch):
    from dfir.intake import manifest as mf
    from dfir.intake.identify import Identification

    f = tmp_path / "vol.vhdx"
    f.write_bytes(b"x" * 10)
    monkeypatch.setattr(mf, "identify", lambda p: Identification("vhdx", True, ["bitlocker"]))
    m = build_manifest([f])
    it = m.items[0]
    assert it.encrypted and it.playbook is None and it.status == "encrypted"
    assert any("encrypt" in n.lower() for n in it.notes)


def test_orphan_segment_and_natural_order(tmp_path):
    (tmp_path / "orph.E02").write_bytes(EWF)
    for s in ("E01", "EAA", "E10", "E02"):
        (tmp_path / f"d.{s}").write_bytes(EWF)
    (tmp_path / "D.E03").write_bytes(EWF)  # case-insensitive stem
    m = build_manifest([tmp_path])
    orphan = [i for i in m.items if i.path.name == "orph.E02"][0]
    assert orphan.status == "unsupported" and "orphan EWF segment" in orphan.notes
    disk = [i for i in m.items if i.kind == "ewf"][0]
    assert [p.name for p in disk.segments] == ["d.E02", "D.E03", "d.E10", "d.EAA"]
    assert len(m.items) == 2


def test_new_item_gets_next_id(tmp_path):
    (tmp_path / "a.txt").write_text("one\n")
    m = build_manifest([tmp_path])
    (tmp_path / "b.txt").write_text("two\n")
    m2 = build_manifest([tmp_path], existing=m)
    assert [i.evidence_id for i in m2.items] == ["E001", "E002"]


def test_hostile_json_does_not_wipe_intake(tmp_path):
    # Regression (C2): one deeply nested JSON file made build_manifest raise -> empty manifest.
    d = tmp_path / "ev"
    d.mkdir()
    (d / "evil.json").write_bytes(b"[" * (1 << 20))
    (d / "notes.txt").write_text("hello\n", encoding="utf-8")
    m = build_manifest([d])
    assert sorted(i.path.name for i in m.items) == ["evil.json", "notes.txt"]


def test_identify_crash_becomes_unknown_item(tmp_path, monkeypatch):
    from dfir.intake import manifest as mf
    d = tmp_path / "ev"
    d.mkdir()
    (d / "a.bin").write_bytes(b"x")
    (d / "b.txt").write_text("2024-05-01 10:00:00 hello\n", encoding="utf-8")
    real = mf.identify

    def flaky(p):
        if p.name == "a.bin":
            raise MemoryError("boom")
        return real(p)
    monkeypatch.setattr(mf, "identify", flaky)
    m = build_manifest([d])
    a = next(i for i in m.items if i.path.name == "a.bin")
    assert a.kind == "unknown" and a.status == "unsupported"
    assert any("identification failed" in n and "MemoryError" in n for n in a.notes)
    assert next(i for i in m.items if i.path.name == "b.txt").kind == "text_log"


def test_changed_evidence_clears_hashes(tmp_path):
    # Regression (I1): hashes were carried forward even when the file changed.
    import os
    f = tmp_path / "notes.txt"
    f.write_bytes(b"hello\n")
    m = build_manifest([f])
    it = m.items[0]
    assert it.mtime_ns == f.stat().st_mtime_ns and it.size == 6
    it.sha256, it.md5 = "a" * 64, "b" * 32
    m2 = build_manifest([f], existing=m)  # unchanged -> carried forward
    assert m2.items[0].sha256 == "a" * 64 and m2.changed == []
    f.write_bytes(b"hello world\n")
    os.utime(f, ns=(it.mtime_ns + 10**9, it.mtime_ns + 10**9))
    m3 = build_manifest([f], existing=m2)
    c = m3.items[0]
    assert c.evidence_id == it.evidence_id and c.sha256 is None and c.md5 is None
    assert m3.changed == [it.evidence_id]
    assert any("evidence changed" in n for n in c.notes)


def test_same_size_mtime_change_is_detected(tmp_path):
    import os
    f = tmp_path / "notes.txt"
    f.write_bytes(b"hello\n")
    m = build_manifest([f])
    m.items[0].sha256 = "a" * 64
    st = f.stat().st_mtime_ns
    f.write_bytes(b"HELLO\n")
    os.utime(f, ns=(st + 5 * 10**9, st + 5 * 10**9))
    assert build_manifest([f], existing=m).items[0].sha256 is None


def test_old_manifest_without_mtime_loads(tmp_path):
    f = tmp_path / "notes.txt"
    f.write_bytes(b"hello\n")
    old = {"items": [{"evidence_id": "E001", "path": str(f.resolve()), "segments": [], "kind": "text_log",
                      "encrypted": False, "size": 6, "sha256": "a" * 64, "md5": "b" * 32,
                      "playbook": None, "status": "unsupported", "notes": []}]}
    (tmp_path / "m.json").write_text(__import__("json").dumps(old), encoding="utf-8")
    m = Manifest.load(tmp_path / "m.json")
    assert build_manifest([f], existing=m).items[0].sha256 == "a" * 64  # size same, mtime unknown


def test_reintake_keeps_label_host_and_probed(tmp_path):
    f = tmp_path / "d.dd"
    f.write_bytes(b"\x00" * 510 + b"\x55\xaa" + b"\x00" * 512)
    m = build_manifest([f])
    it = m.items[0]
    it.label, it.host, it.os, it.filesystems, it.probed = "E001_WS01", "WS01", "windows", ["Ntfs"], True
    m2 = build_manifest([f], existing=m)
    i2 = m2.items[0]
    assert (i2.label, i2.host, i2.os, i2.filesystems, i2.probed) == ("E001_WS01", "WS01", "windows", ["Ntfs"], True)
    f.write_bytes(b"\x00" * 510 + b"\x55\xaa" + b"\x00" * 2048)  # evidence changed
    i3 = build_manifest([f], existing=m2).items[0]
    assert i3.label == "E001_WS01" and i3.host is None and i3.probed is False


def test_log_source_fields_roundtrip_and_old_manifest_defaults(tmp_path):
    f = tmp_path / "a.log"
    f.write_text("x\n")
    src = EvidenceItem("E002", tmp_path, kind="log_source", members=[f], source_key="t|p",
                       log_type="p", log_status="tentative", log_score=0.61, log_runner_up="q",
                       log_tz="+01:00", log_year=2019, title="T", answered={"timezone": "UTC"},
                       duplicates={"x": "y"}, parent_evidence="E001")
    m = Manifest([src])
    m.save(tmp_path / "m.json")
    m2 = Manifest.load(tmp_path / "m.json")
    assert m2.items == [src] and isinstance(m2.items[0].members[0], Path)
    old = EvidenceItem.from_dict({"evidence_id": "E001", "path": str(f)})
    assert (old.members, old.source_key, old.answered, old.duplicates, old.log_year) == ([], None, {}, {}, None)


def test_source_items_carried_never_matched_by_path(tmp_path):
    """A per_file log source has the file as its path: re-intake must not turn it into a file item."""
    f = tmp_path / "autorunsc-WS01.csv"
    f.write_text("Time,Entry Location,Entry,Launch String\n1/1/2020 1:00 AM,a,b,c\n", encoding="utf-8")
    src = EvidenceItem("E001", f, kind="log_source", members=[f.resolve()], source_key="k|p",
                       playbook="log_source", label="L001_p", size=f.stat().st_size)
    m2 = build_manifest([f], existing=Manifest([src]))
    carried = [i for i in m2.items if i.source_key]
    files = [i for i in m2.items if not i.source_key]
    assert carried == [src]
    assert len(files) == 1 and files[0].evidence_id == "E002" and files[0].label is None


def test_raw_split_segments_grouped(tmp_path):
    ev = tmp_path / "raw"
    ev.mkdir()
    first = bytearray(1024)
    first[510:512] = bytes([0x55, 0xAA])
    (ev / "disk.001").write_bytes(bytes(first))
    (ev / "disk.002").write_bytes(bytes(1024))
    (ev / "disk.003").write_bytes(bytes(1024))
    m = build_manifest([ev])
    assert len(m.items) == 1
    it = m.items[0]
    assert it.kind == "raw_disk" and it.playbook == "windows_disk"
    assert [p.name for p in it.segments] == ["disk.002", "disk.003"]
    assert it.size == 3 * 1024


def test_text_document_is_listed_not_unsupported(tmp_path):
    p = tmp_path / "ev" / "README.txt"
    p.parent.mkdir()
    p.write_bytes(b"This package contains triage output.\nUse the tools folder.\n" * 20)
    (it,) = build_manifest([p.parent]).items
    assert it.kind == "text_document" and it.status == "listed" and it.playbook is None
