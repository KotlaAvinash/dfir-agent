import csv
import hashlib
import os
import stat
import zipfile
from pathlib import Path
from types import SimpleNamespace

from dfir.intake.archives import expand_archives, unpack_archive
from dfir.intake.labels import assign_labels
from dfir.intake.manifest import EvidenceItem, build_manifest
from dfir.settings import Settings

LOG = "2026-01-02 03:04:05 host sshd[1]: Accepted password for bob\n" * 5


def _settings(**kw) -> Settings:
    return Settings(workers=1, tools=kw.pop("tools", {}), **kw)


def _zip(path: Path, members: dict, compression=zipfile.ZIP_DEFLATED) -> Path:
    with zipfile.ZipFile(path, "w", compression) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return path


def _item(p: Path) -> EvidenceItem:
    return EvidenceItem(evidence_id="E001", path=p, kind="archive", label="X001_pkg")


def _case(tmp_path: Path):
    return SimpleNamespace(extracted_dir=tmp_path / "case" / "02_extracted")


def _intake(tmp_path, ev, settings=None, existing=None):
    m = build_manifest([ev], existing=existing)
    assign_labels(m)
    case = _case(tmp_path)
    limits: list[str] = []
    dropped = expand_archives(m, case, settings or _settings(), None, limits)
    assign_labels(m)
    return m, case, limits, dropped


def test_zip_unpacked_and_contents_identified(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    _zip(ev / "pkg.zip", {"C/Windows/System32/winevt/Logs/readme.txt": LOG,
                          "uploads/auto/C%3A/var/log/auth.log": LOG})
    m, case, limits, _ = _intake(tmp_path, ev)
    arch = next(i for i in m.items if i.kind == "archive")
    kids = [i for i in m.items if i.parent_evidence == arch.evidence_id]
    assert {k.path.name for k in kids} == {"readme.txt", "auth.log"}
    assert all(k.kind == "text_log" for k in kids)
    dest = case.extracted_dir / arch.label
    assert (dest / "uploads" / "auto" / "C%3A" / "var" / "log" / "auth.log").is_file()
    assert any(n == "path_in_archive:uploads/auto/C%3A/var/log/auth.log"
               for k in kids for n in k.notes)
    assert arch.status == "unpacked"  # unpacked fine: not an unsupported item / limitation
    assert not any(i.path.name == "_index.csv" for i in m.items)


def test_only_unknown_and_text_children_are_listed(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    ewf = b"EVF" + bytes([9, 13, 10, 255, 0]) + bytes(64)
    _zip(ev / "pkg.zip", {"x/blob.bin": bytes(range(1, 256)) * 4,
                          "x/readme.txt": b"Triage package notes.\nUse the tools folder.\n" * 20,
                          "x/ram.mem": bytes(range(1, 256)) * 8,
                          "x/img.E02": ewf})
    m, case, limits, _ = _intake(tmp_path, ev)
    st = {i.path.name: (i.kind, i.status) for i in m.items if i.parent_evidence}
    assert st["blob.bin"][1] == "listed" and st["readme.txt"][1] == "listed"
    assert st["ram.mem"] == ("memory", "pending")  # routed to the memory playbook
    assert next(i for i in m.items if i.path.name == "ram.mem").playbook == "memory"
    assert st["img.E02"][1] == "unsupported"
    arch = next(i for i in m.items if i.kind == "archive")
    assert arch.status == "unpacked" and not any("no M1 playbook" in n for n in arch.notes)
    from dfir.report.markdown import _limitations
    from dfir.agents.loop import AgentResult
    lims = _limitations(m, [], AgentResult("done", "x", 1), 0, [])
    assert not any("ram.mem" in l and "unsupported" in l for l in lims)
    assert any("img.E02" in l and "unsupported" in l for l in lims)
    assert not any("blob.bin" in l or "readme.txt" in l for l in lims)


def test_unparsed_zip_children_are_listed_not_unsupported(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    _zip(ev / "pkg.zip", {"tools/a.bin": bytes(range(256)) * 4, "tools/b.bin": bytes(range(255, -1, -1)) * 4,
                          "notes/readme.txt": b"Triage package notes.\nUse the tools folder.\n" * 20})
    m, case, limits, _ = _intake(tmp_path, ev)
    arch = next(i for i in m.items if i.kind == "archive")
    kids = [i for i in m.items if i.parent_evidence == arch.evidence_id]
    assert len(kids) == 3 and {k.status for k in kids} == {"listed"}
    assert not [x for x in limits if "unsupported" in x]


def test_zip_slip_blocked(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    _zip(ev / "evil.zip", {"../escape.txt": "x", "/abs.txt": "x", "C:/drive.txt": "x",
                           "a/../../up.txt": "x", "ok/fine.txt": "x", "CON.txt": "x",
                           "bad:name.txt": "x"})
    dest = tmp_path / "case" / "02_extracted" / "X001_evil"
    res = unpack_archive(_item(ev / "evil.zip"), dest, _settings())
    assert res.error is None
    assert [p.relative_to(dest).as_posix() for p in res.files] == ["ok/fine.txt"]
    assert {n for n, _ in res.skipped} == {"../escape.txt", "/abs.txt", "C:/drive.txt",
                                           "a/../../up.txt", "CON.txt", "bad:name.txt"}
    assert not (tmp_path / "escape.txt").exists() and not (tmp_path / "case" / "escape.txt").exists()


def test_zip_symlink_member_skipped(tmp_path):
    p = tmp_path / "l.zip"
    with zipfile.ZipFile(p, "w") as z:
        zi = zipfile.ZipInfo("link")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(zi, "/etc/passwd")
        z.writestr("real.txt", "x")
    res = unpack_archive(_item(p), tmp_path / "c" / "02_extracted" / "X", _settings())
    assert [f.name for f in res.files] == ["real.txt"]
    assert res.skipped and "link" in res.skipped[0][1]


def test_zip_bomb_ratio_stops(tmp_path):
    p = _zip(tmp_path / "bomb.zip", {"a/zeros.bin": bytes(8 * 1024 * 1024), "b/after.txt": "late"})
    dest = tmp_path / "c" / "02_extracted" / "X001_bomb"
    res = unpack_archive(_item(p), dest, _settings())
    assert res.limitation and "ratio" in res.limitation
    assert res.files == []
    assert not (dest / "a" / "zeros.bin").exists()  # no partial file
    assert not (dest / "b" / "after.txt").exists()  # stopped


def test_total_size_cap(tmp_path):
    p = _zip(tmp_path / "big.zip", {"a.txt": os.urandom(3000), "b.txt": os.urandom(3000)},
             zipfile.ZIP_STORED)
    res = unpack_archive(_item(p), tmp_path / "c" / "02_extracted" / "X", _settings(
        archive_max_total_bytes=4000))
    assert res.limitation and "size cap" in res.limitation
    assert [f.name for f in res.files] == ["a.txt"]


def test_file_count_cap(tmp_path):
    p = _zip(tmp_path / "many.zip", {f"d/f{i}.txt": "x" for i in range(10)})
    res = unpack_archive(_item(p), tmp_path / "c" / "02_extracted" / "X", _settings(
        archive_max_files=3))
    assert len(res.files) == 3
    assert res.limitation and "file count cap" in res.limitation


def test_password_zip_reported(tmp_path):
    p = _zip(tmp_path / "pw.zip", {"secret.txt": "x"})
    raw = bytearray(p.read_bytes())
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):  # set the "encrypted" flag bit
        raw[raw.index(sig) + off] |= 0x01
    p.write_bytes(bytes(raw))
    dest = tmp_path / "c" / "02_extracted" / "X"
    res = unpack_archive(_item(p), dest, _settings())
    assert res.error == "password required" and res.files == []
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "pw.zip").write_bytes(p.read_bytes())
    m, case, limits, _ = _intake(tmp_path, ev)
    arch = next(i for i in m.items if i.kind == "archive")
    assert arch.status == "unsupported"
    assert any("password required" in n for n in arch.notes)
    assert any("password required" in x for x in limits)
    assert len(m.items) == 1


def test_7z_missing_tool_reported(tmp_path):
    p = tmp_path / "a.7z"
    p.write_bytes(b"7z\xbc\xaf\x27\x1c" + bytes(64))
    res = unpack_archive(_item(p), tmp_path / "c" / "02_extracted" / "X", _settings())
    assert res.error == "7-Zip not installed"
    res = unpack_archive(_item(p), tmp_path / "c" / "02_extracted" / "X",
                         _settings(tools={"7z": tmp_path / "nope" / "7z.exe"}))
    assert res.error == "7-Zip not installed"
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "a.7z").write_bytes(p.read_bytes())
    m, case, limits, _ = _intake(tmp_path, ev)
    assert m.items[0].status == "unsupported"
    assert any("7-Zip not installed" in x for x in limits)


def test_tar_gz_unpacked_and_links_skipped(tmp_path):
    import io
    import tarfile
    p = tmp_path / "t.tar.gz"
    with tarfile.open(p, "w:gz") as tf:
        data = b"hello\n"
        ti = tarfile.TarInfo("dir/hello.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
        ln = tarfile.TarInfo("dir/ln")
        ln.type = tarfile.SYMTYPE
        ln.linkname = "/etc/passwd"
        tf.addfile(ln)
        ev = tarfile.TarInfo("../evil")
        ev.size = 1
        tf.addfile(ev, io.BytesIO(b"x"))
    dest = tmp_path / "c" / "02_extracted" / "X"
    res = unpack_archive(_item(p), dest, _settings())
    assert res.error is None
    assert [f.relative_to(dest).as_posix() for f in res.files] == ["dir/hello.txt"]
    assert {n for n, _ in res.skipped} == {"dir/ln", "../evil"}


def test_unpack_resume_skips_unchanged(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    _zip(ev / "pkg.zip", {"x/a.log": LOG})
    m, case, _, _ = _intake(tmp_path, ev)
    arch = next(i for i in m.items if i.kind == "archive")
    f = case.extracted_dir / arch.label / "x" / "a.log"
    mtime = f.stat().st_mtime_ns
    ids = {i.path: i.evidence_id for i in m.items}
    m2, _, _, dropped = _intake(tmp_path, ev, existing=m)
    assert dropped == []
    assert f.stat().st_mtime_ns == mtime  # not rewritten
    assert {i.path: i.evidence_id for i in m2.items} == ids  # stable ids, no second child
    assert len(m2.items) == 2
    assert next(i for i in m2.items if i.kind == "text_log").parent_evidence == arch.evidence_id


def test_changed_archive_is_unpacked_again(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    _zip(ev / "pkg.zip", {"x/a.log": LOG})
    m, case, _, _ = _intake(tmp_path, ev)
    arch = next(i for i in m.items if i.kind == "archive")
    import shutil
    shutil.rmtree(case.extracted_dir / arch.label, onexc=lambda fn, p, e: (os.chmod(p, 0o700), fn(p)))
    _zip(ev / "pkg.zip", {"y/b.log": LOG + LOG})
    m2 = build_manifest([ev], existing=m)
    assert m2.changed == [arch.evidence_id]
    assign_labels(m2)
    dropped = expand_archives(m2, case, _settings(), None, [])
    assert [d.path.name for d in dropped] == ["a.log"]
    assert {i.path.name for i in m2.items if i.parent_evidence} == {"b.log"}


def test_child_items_have_parent_evidence(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    _zip(ev / "pkg.zip", {"a.log": LOG, "b/c.log": LOG})
    (ev / "loose.log").write_text(LOG)
    m, _, _, _ = _intake(tmp_path, ev)
    arch = next(i for i in m.items if i.kind == "archive")
    loose = next(i for i in m.items if i.path.name == "loose.log")
    kids = [i for i in m.items if i.parent_evidence]
    assert len(kids) == 2 and all(k.parent_evidence == arch.evidence_id for k in kids)
    assert loose.parent_evidence is None
    assert len({i.evidence_id for i in m.items}) == len(m.items)
    assert all(k.label for k in kids)
    # round trip through the manifest file
    from dfir.intake.manifest import Manifest
    p = tmp_path / "m.json"
    m.save(p)
    assert [i.parent_evidence for i in Manifest.load(p).items] == [i.parent_evidence for i in m.items]


def test_unpacked_files_read_only_and_indexed(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    _zip(ev / "pkg.zip", {"x/a.log": LOG, "../bad": "no"})
    m, case, limits, _ = _intake(tmp_path, ev)
    arch = next(i for i in m.items if i.kind == "archive")
    dest = case.extracted_dir / arch.label
    f = dest / "x" / "a.log"
    assert not os.access(f, os.W_OK)
    rows = list(csv.DictReader((dest / "_index.csv").open(encoding="utf-8", newline="")))
    done = [r for r in rows if r["status"] == "done"]
    assert len(done) == 1 and done[0]["step"] == "unpack"
    assert done[0]["sha256"] == hashlib.sha256(LOG.encode()).hexdigest()
    assert done[0]["md5"] == hashlib.md5(f.read_bytes()).hexdigest()
    assert done[0]["path_in_image"] == "x/a.log"
    assert done[0]["extracted_path"].endswith("02_extracted/" + arch.label + "/x/a.log")
    assert any(r["status"] == "skipped" and r["path_in_image"] == "../bad" for r in rows)
    assert any("skipped" in x for x in limits)


def test_every_written_file_is_declared_in_activity(tmp_path):
    from dfir.activity import ActivityLog
    ev = tmp_path / "ev"
    ev.mkdir()
    _zip(ev / "pkg.zip", {"x/a.log": LOG, "x/b.log": LOG})
    m = build_manifest([ev])
    assign_labels(m)
    seen: list[dict] = []

    class Act:
        def event(self, phase, kind, actor, action, **kw):
            seen.append({"phase": phase, "actor": actor, **kw})
            return 1

    expand_archives(m, _case(tmp_path), _settings(), Act(), [])
    assert all(e["phase"] == "identification" and e["actor"] == "system:unpack" for e in seen)
    declared = {o.file for e in seen for o in e["outputs"]}
    assert {"a.log", "b.log", "_index.csv"} <= declared


# --- fix round 1 -----------------------------------------------------------------------

def test_truncated_tar_gz_keeps_and_indexes_written_files(tmp_path):
    import io
    import tarfile
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tf:
        for i in range(3):
            data = os.urandom(200_000)
            ti = tarfile.TarInfo(f"d/f{i}.bin")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    p = tmp_path / "cut.tar.gz"
    p.write_bytes(raw.getvalue()[:300_000])  # truncated mid-stream
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "cut.tar.gz").write_bytes(p.read_bytes())
    seen: list = []

    class Act:
        def event(self, phase, kind, actor, action, **kw):
            seen.append(kw)
            return 1

    m = build_manifest([ev])
    assign_labels(m)
    limits: list[str] = []
    expand_archives(m, _case(tmp_path), _settings(), Act(), limits)
    arch = next(i for i in m.items if i.kind == "archive")
    dest = _case(tmp_path).extracted_dir / arch.label
    on_disk = {f.name for f in dest.rglob("*") if f.is_file() and f.name != "_index.csv"}
    assert on_disk  # something was written before the cut
    rows = list(csv.DictReader((dest / "_index.csv").open(encoding="utf-8", newline="")))
    assert {Path(r["path_in_image"]).name for r in rows if r["status"] == "done"} == on_disk
    declared = {o.file for e in seen for o in e["outputs"]}
    assert on_disk <= declared
    assert any("stopped early" in x for x in limits)
    assert {i.path.name for i in m.items if i.parent_evidence} == on_disk


def test_corrupt_member_counted_not_silent(tmp_path):
    p = _zip(tmp_path / "crc.zip", {"good.txt": LOG, "bad.txt": "B" * 4000}, zipfile.ZIP_STORED)
    raw = bytearray(p.read_bytes())
    k = raw.index(b"B" * 4000)
    raw[k + 10] ^= 0xFF  # corrupt the stored data: CRC mismatch
    p.write_bytes(bytes(raw))
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "crc.zip").write_bytes(p.read_bytes())
    m, case, limits, _ = _intake(tmp_path, ev)
    arch = next(i for i in m.items if i.kind == "archive")
    assert any("could not be unpacked" in n for n in arch.notes)
    assert any("could not be unpacked" in x for x in limits)
    assert not any(i.path.name == "bad.txt" for i in m.items)


def test_forged_compress_size_does_not_defeat_ratio_guard(tmp_path):
    import io
    from dfir.intake.archives import _Sink, _Stop
    # unit level: a header claiming a 1 GiB compressed member in a 10 KiB archive
    sink = _Sink(tmp_path / "c" / "02_extracted" / "X", _settings(), 10_000)
    try:
        sink.add("z.bin", lambda: io.BytesIO(bytes(8 * 1024 * 1024)), packed=1 << 30)
        raised = False
    except _Stop:
        raised = True
    assert raised and "ratio" in sink.res.limitation and sink.res.files == []
    # a real zip with the forged central-directory size is refused (never written)
    import struct
    p = _zip(tmp_path / "forge.zip", {"z.bin": bytes(8 * 1024 * 1024)})
    raw = bytearray(p.read_bytes())
    k = raw.index(b"PK\x01\x02")
    raw[k + 20:k + 24] = struct.pack("<I", 1 << 30)
    p.write_bytes(bytes(raw))
    res = unpack_archive(_item(p), tmp_path / "c2" / "02_extracted" / "X", _settings())
    assert res.files == []


def test_member_named_index_does_not_overwrite_index(tmp_path):
    p = _zip(tmp_path / "i.zip", {"_index.csv": "evil", "a.txt": "x"})
    dest = tmp_path / "c" / "02_extracted" / "X"
    res = unpack_archive(_item(p), dest, _settings())
    assert [f.name for f in res.files] == ["a.txt"]
    assert res.skipped and res.skipped[0][0] == "_index.csv"


def test_conin_conout_reserved(tmp_path):
    from dfir.pathsafe import bad_path
    for n in ("CONIN$", "conout$.txt"):
        assert bad_path(tmp_path / n, [n]) is not None


# --- 7z with a stub executable ---------------------------------------------------------

_STUB = r'''
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
spec = json.load(open(os.path.join(here, "spec.json")))
a = sys.argv[1:]
if a[0] == "l":
    if spec.get("list_rc"):
        print(spec.get("list_msg", "")); sys.exit(spec["list_rc"])
    print("7-Zip stub\n\nListing archive\n\n----------")
    for e in spec["entries"]:
        print("\n".join(f"{k} = {v}" for k, v in e.items()) + "\n")
    sys.exit(0)
out = next(x for x in a if x.startswith("-o"))[2:]
for name, size in spec["files"].items():
    dst = os.path.join(out, *name.split("/"))
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, "wb") as f:
        f.write(b"x" * size)
if spec.get("hang"):
    time.sleep(60)
'''


def _stub7z(tmp_path, spec):
    import json
    import sys
    d = tmp_path / "stub"
    d.mkdir(exist_ok=True)
    (d / "stub.py").write_text(_STUB, encoding="utf-8")
    (d / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
    exe = d / "7z.cmd"
    exe.write_text(f'@"{sys.executable}" "{d / "stub.py"}" %*\r\n', encoding="utf-8")
    a = tmp_path / "pkg.7z"
    a.write_bytes(b"7z\xbc\xaf\x27\x1c" + bytes(2000))
    return exe, a


def _entry(path, size, **kw):
    return {"Path": path, "Size": str(size), "Attributes": "A", "Encrypted": "-", **kw}


def test_7z_stage_and_reingest(tmp_path):
    exe, a = _stub7z(tmp_path, {"entries": [_entry("C/x.log", 20), _entry("../evil", 1)],
                                "files": {"C/x.log": 20, "../evil": 1} if False else {"C/x.log": 20}})
    dest = tmp_path / "case" / "02_extracted" / "X001_pkg"
    res = unpack_archive(_item(a), dest, _settings(tools={"7z": exe}))
    assert res.error is None, res
    assert [f.relative_to(dest).as_posix() for f in res.files] == ["C/x.log"]
    assert not os.access(res.files[0], os.W_OK)
    work = tmp_path / "case" / "_system" / "work"
    assert not any(work.iterdir())  # staging removed


def test_7z_password_and_encrypted_entry(tmp_path):
    exe, a = _stub7z(tmp_path, {"list_rc": 2, "list_msg": "ERROR: Wrong password"})
    res = unpack_archive(_item(a), tmp_path / "case" / "02_extracted" / "X", _settings(tools={"7z": exe}))
    assert res.error == "password required"
    exe, a = _stub7z(tmp_path, {"entries": [_entry("a", 1, Encrypted="+")], "files": {}})
    res = unpack_archive(_item(a), tmp_path / "case" / "02_extracted" / "X", _settings(tools={"7z": exe}))
    assert res.error == "password required"


def test_7z_declared_caps(tmp_path):
    many = [_entry(f"f{i}", 1) for i in range(5)]
    exe, a = _stub7z(tmp_path, {"entries": many, "files": {}})
    res = unpack_archive(_item(a), tmp_path / "case" / "02_extracted" / "X",
                         _settings(tools={"7z": exe}, archive_max_files=3))
    assert res.files == [] and "file count" in res.limitation
    exe, a = _stub7z(tmp_path, {"entries": [_entry("big", 50_000_000)], "files": {}})
    res = unpack_archive(_item(a), tmp_path / "case" / "02_extracted" / "X", _settings(tools={"7z": exe}))
    assert res.files == [] and "declared unpacked size" in res.limitation


def test_7z_actual_bytes_watched_and_process_killed(tmp_path):
    import time
    # the listing lies (small), extraction writes far more than the ratio allows, then hangs
    exe, a = _stub7z(tmp_path, {"entries": [_entry("liar.bin", 10)],
                                "files": {"liar.bin": 5_000_000}, "hang": True})
    t0 = time.monotonic()
    res = unpack_archive(_item(a), tmp_path / "case" / "02_extracted" / "X", _settings(tools={"7z": exe}))
    assert time.monotonic() - t0 < 30  # killed, not waited out
    assert res.files == [] and "while extracting" in res.limitation
    assert not any((tmp_path / "case" / "_system" / "work").iterdir())


def test_7z_password_never_leaves_the_unpack(tmp_path, monkeypatch):
    import subprocess
    from dfir.intake import archives
    pw = "Sup3r-Secret-pw"

    def boom(exe, args, timeout=3600):
        raise subprocess.TimeoutExpired([str(exe), *args], timeout)  # its text holds the command line

    monkeypatch.setattr(archives, "_run7z", boom)
    a = tmp_path / "ev" / "pkg.7z"
    a.parent.mkdir()
    a.write_bytes(b"7z\xbc\xaf\x27\x1c" + bytes(64))
    exe = tmp_path / "7z.exe"
    exe.write_bytes(b"x")
    res = unpack_archive(_item(a), tmp_path / "c" / "02_extracted" / "X", _settings(tools={"7z": exe}), pw)
    assert res.error and pw not in res.error
    m = build_manifest([a.parent])
    assign_labels(m)
    limits: list[str] = []
    expand_archives(m, _case(tmp_path), _settings(tools={"7z": exe}), None, limits, passwords={"E001": pw})
    blob = " ".join(limits + [n for i in m.items for n in i.notes])
    assert "7-Zip failed" in blob and pw not in blob


def test_password_scrub_never_rewrites_member_paths(tmp_path):
    exe, a = _stub7z(tmp_path, {"entries": [_entry("data/a.log", 20, Encrypted="+")],
                                "files": {"data/a.log": 20}})
    dest = tmp_path / "case" / "02_extracted" / "X001_pkg"
    res = unpack_archive(_item(a), dest, _settings(tools={"7z": exe}), "a")  # a one-letter password
    assert res.error is None, res
    assert [r["path_in_image"] for r in res.rows if r.get("path_in_image")] == ["data/a.log"]
    assert [f.relative_to(dest).as_posix() for f in res.files] == ["data/a.log"]


def test_out_rehashes_row_without_md5(tmp_path):
    from dfir.intake.archives import _out
    f = tmp_path / "a.log"
    f.write_bytes(b"old index")
    o = _out(f, {"sha256": "x", "size_bytes": "9"})  # row from an index written before md5
    assert o.md5 == hashlib.md5(b"old index").hexdigest() and o.sha256 == hashlib.sha256(b"old index").hexdigest()
