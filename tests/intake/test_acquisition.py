"""Task 8: acquisition logs, FTK listings and the acquisition-vs-media comparison."""
import csv
import hashlib
import json
from pathlib import Path

from dfir.activity import ActivityLog
from dfir.case import Case
from dfir.intake import acquisition as acq
from dfir.intake.acquisition import (attach_acquisition, compare_hashes, compare_listing,
                                     copy_acquisition_files, parse_imaging_log)
from dfir.intake.log_sources import Hints, apply_log_sources
from dfir.intake.manifest import EvidenceItem, Manifest, build_manifest
from dfir.intake.register import write_register
from dfir.logs.profiles import load_profiles

PROFILES = load_profiles()
EWF_HEAD = b"EVF\x09\x0d\x0a\xff\x00" + bytes(64)
_SYNTH_MEDIA = b"synthetic media bytes for the acquisition tests"
MD5 = hashlib.md5(_SYNTH_MEDIA).hexdigest()
SHA1 = hashlib.sha1(_SYNTH_MEDIA).hexdigest()

FTK_LOG = f"""\ufeffCreated By AccessData\u00ae FTK\u00ae Imager 9.9.9.9

Case Information:
Acquired using: ADI9.9.9.9
Evidence Number: HOST1

--------------------------------------------------------------

Information for E:\\HOST1\\E01\\disk1:

Physical Evidentiary Item (Source) Information:
[Device Info]
 Source Type: Physical
[Computed Hashes]
 MD5 checksum:    {MD5}
 SHA1 checksum:   {SHA1}

Image Information:
 Acquisition started:   Thu Jan 02 03:04:05 2031
 Segment list:
  E:\\HOST1\\E01\\disk1.E01
  E:\\HOST1\\E01\\disk1.E02

Image Verification Results:
 Verification started:  Thu Jan 02 03:14:15 2031
 MD5 checksum:    {MD5} : verified
 SHA1 checksum:   {SHA1} : verified
"""

EWF_LOG = f"""ewfacquire 20171104

Acquiry completed at: Jan 02, 2031 03:14:15
Written: 2 MiB (2097152 bytes) in 1 minute(s) and 2 second(s)
MD5 hash calculated over data:\t\t{MD5}
SHA1 hash calculated over data:\t\t{SHA1}

ewfacquire: SUCCESS
"""


def _image(tmp, name="disk1.E01", seg="disk1.E02"):
    p = tmp / name
    p.write_bytes(EWF_HEAD)
    segs = []
    if seg:
        s = tmp / seg
        s.write_bytes(EWF_HEAD)
        segs = [s]
    return EvidenceItem("E001", p, segments=segs, kind="ewf", playbook="windows_disk", label="E001_HOST1")


def _log_item(p, eid, kind="imaging_log"):
    return EvidenceItem(eid, p, kind=kind, status="unsupported", notes=["no M1 playbook for imaging_log"])


def test_parse_ftk_log(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text(FTK_LOG, encoding="utf-8")
    log = parse_imaging_log(p)
    assert log.tool == "ftk"
    assert log.image_names == ["disk1.E01", "disk1.E02"]
    assert log.computed == {"md5": MD5, "sha1": SHA1}
    assert log.verified == {"md5": True, "sha1": True}
    p.write_text(FTK_LOG.replace(f"{SHA1} : verified", f"{SHA1} : MISMATCH"), encoding="utf-8")
    assert parse_imaging_log(p).verified == {"md5": True, "sha1": False}


def test_parse_ftk_log_utf16(tmp_path):
    p = tmp_path / "x.txt"
    p.write_bytes(b"\xff\xfe" + FTK_LOG.lstrip("\ufeff").encode("utf-16-le"))
    assert parse_imaging_log(p).computed["md5"] == MD5


def test_parse_ewfacquire_log(tmp_path):
    p = tmp_path / "e.log"
    p.write_text(EWF_LOG, encoding="utf-8")
    log = parse_imaging_log(p)
    assert log.tool == "ewfacquire"
    assert log.computed == {"md5": MD5, "sha1": SHA1}
    assert log.verified == {}
    p.write_text("just some text\n", encoding="utf-8")
    assert parse_imaging_log(p) is None
    assert parse_imaging_log(tmp_path / "missing.txt") is None


def test_attach_by_name_and_segment_list(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    one = _image(ev)
    two = _image(ev, "other.E01", "other.E02")
    two.evidence_id, two.label = "E002", "E002_HOST2"
    by_seglist = ev / "acquisition notes.txt"  # no relation by name: the segment list names the image
    by_seglist.write_text(FTK_LOG, encoding="utf-8")
    by_name = ev / "other.E01.txt"
    by_name.write_text(EWF_LOG.replace(MD5, "a" * 32), encoding="utf-8")
    m = Manifest([one, two, _log_item(by_seglist, "E003"), _log_item(by_name, "E004")])
    attach_acquisition(m)
    assert one.acquisition_log == str(by_seglist) and one.acquisition_hashes == {"md5": MD5, "sha1": SHA1}
    assert two.acquisition_log == str(by_name) and two.acquisition_hashes["md5"] == "a" * 32
    for lg, img in ((m.get("E003"), one), (m.get("E004"), two)):
        assert lg.status == "attached" and lg.playbook is None
        assert f"attached to {img.label}" in lg.notes
    assert one.acquisition_match == two.acquisition_match == "pending"


def test_attach_stem_name_forms(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    img = _image(ev, "case7.E01", None)
    log = ev / "case7.txt"
    log.write_text(EWF_LOG, encoding="utf-8")
    m = Manifest([img, _log_item(log, "E002")])
    attach_acquisition(m)
    assert img.acquisition_log == str(log)


def test_unmatched_acquisition_file_stays_item(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    img = _image(ev)
    stray = ev / "gone.E01.txt"
    stray.write_text(FTK_LOG.replace("disk1", "gone"), encoding="utf-8")
    m = Manifest([img, _log_item(stray, "E002")])
    attach_acquisition(m)
    lg = m.get("E002")
    assert lg.status == "unsupported" and "acquisition file for an image not in this case" in lg.notes
    assert img.acquisition_log is None and img.acquisition_match == "no log"
    assert lg in m.items


def test_attach_is_idempotent_and_resets(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    img = _image(ev)
    log = ev / "disk1.E01.txt"
    log.write_text(FTK_LOG, encoding="utf-8")
    m = Manifest([img, _log_item(log, "E002")])
    attach_acquisition(m)
    attach_acquisition(m)
    assert m.get("E002").notes.count(f"attached to {img.label}") == 1
    m2 = Manifest.load(_save(m, tmp_path))
    attach_acquisition(m2)
    assert m2.items[0].acquisition_log == str(log) and m2.get("E002").status == "attached"
    m2.items[0].acquisition_hashes = {}  # the log is gone from the folder: nothing stale stays
    log.unlink()
    m3 = Manifest([m2.items[0]])
    attach_acquisition(m3)
    assert m3.items[0].acquisition_log is None and m3.items[0].acquisition_match == "no log"


def _save(m, tmp_path):
    p = tmp_path / "manifest.json"
    m.save(p)
    return p


def test_ftk_listing_attached_and_parsed(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    _image(ev)
    (ev / "disk1.E01.txt").write_text(FTK_LOG, encoding="utf-8")
    fix = Path(__file__).parents[1] / "fixtures" / "logs" / "ftk_listing.csv"
    (ev / "disk1.E01.csv").write_text(fix.read_text(encoding="utf-8"), encoding="utf-8")
    m = build_manifest([ev])
    apply_log_sources(m, [ev], PROFILES, Hints(), None)
    attach_acquisition(m)
    img = next(i for i in m.items if i.kind == "ewf")
    listing = next(i for i in m.items if i.source_key)
    assert listing.log_type == "ftk_listing" and listing.playbook == "log_source"
    assert listing.parent_evidence == img.evidence_id
    assert img.acquisition_listing == str(listing.path)
    log = next(i for i in m.items if i.kind == "imaging_log")
    assert log.status == "attached" and log.playbook is None
    assert img.acquisition_hashes == {"md5": MD5, "sha1": SHA1}


def test_acquisition_files_copied_declared(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    img = _image(ev)
    log = ev / "disk1.E01.txt"
    log.write_text(FTK_LOG, encoding="utf-8")
    lst = ev / "disk1.E01.csv"
    lst.write_text("Filename,Full Path,Size,Modified\n", encoding="utf-8")
    li = EvidenceItem("E003", lst, kind="log_source", source_key="x|ftk_listing", log_type="ftk_listing",
                      members=[lst], playbook="log_source", label="L003_ftk-listing")
    m = Manifest([img, _log_item(log, "E002"), li])
    attach_acquisition(m)
    case = Case.at(tmp_path / "c")
    activity = ActivityLog(case.dir, "R1")
    outs = copy_acquisition_files(case, m, activity)
    dest = case.evidence_dir / "acquisition"
    names = sorted(p.name for p in dest.rglob("*") if p.is_file())
    assert names == ["disk1.E01.csv", "disk1.E01.txt"]
    assert (next(dest.rglob("disk1.E01.txt"))).read_bytes() == log.read_bytes()
    assert {Path(o.path).name for o in outs} == set(names)
    assert all(o.sha256 for o in outs)
    outs2 = copy_acquisition_files(case, m, activity)  # again: same files, nothing duplicated
    assert sorted(p.name for p in dest.rglob("*") if p.is_file()) == names and len(outs2) == 2
    assert log.read_text(encoding="utf-8") == FTK_LOG  # the original is untouched
    logged = case.activity_path.read_text(encoding="utf-8")
    assert "disk1.E01.txt" in logged and "disk1.E01.csv" in logged  # every written file is declared


# ---- listing comparison --------------------------------------------------------------------


def _extracted(tmp_path, files: dict, listing_rows: list[list], header=None):
    """A case with ``02_extracted/E001_HOST1`` (+ _index.csv) and the FTK listing; the item."""
    case = Case.at(tmp_path / "c")
    ex = case.extracted_dir / "E001_HOST1"
    rows = []
    for rel, data in files.items():
        dest = ex / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        rows.append({"path_in_image": "C:/" + rel.split("/", 1)[1] if rel.startswith("C/") else rel,
                     "extracted_path": str(dest.relative_to(case.dir)).replace("\\", "/"),
                     "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                     "status": "done", "step": "extract_triage", "reason": ""})
    with open(ex / "_index.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    lst = tmp_path / "list.csv"
    with open(lst, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header or ["Filename", "Full Path", "Size", "Modified", "MD5", "SHA1"])
        w.writerows(listing_rows)
    item = EvidenceItem("E001", tmp_path / "d.E01", kind="ewf", label="E001_HOST1",
                        acquisition_listing=str(lst))
    return case, item


def _root(p):
    return f"disk1.E01\\Partition 1 [100MB]\\NONAME [NTFS]\\[root]\\{p}"


def test_listing_compare_reports_mismatch(tmp_path):
    good, bad = b"hello hive", b"changed!"
    md5 = lambda b: hashlib.md5(b).hexdigest()  # noqa: E731
    sha1 = lambda b: hashlib.sha1(b).hexdigest()  # noqa: E731
    case, item = _extracted(
        tmp_path,
        {"C/Windows/System32/config/SYSTEM": good, "C/Users/a/NTUSER.DAT": bad},
        [["SYSTEM", _root("Windows\\System32\\config\\SYSTEM"), str(len(good)), "x", md5(good), sha1(good)],
         ["NTUSER.DAT", _root("Users\\a\\NTUSER.DAT"), str(len(bad) + 5), "x", md5(bad), sha1(bad)],
         ["notes.txt", _root("Users\\a\\notes.txt"), "10", "x", "", ""],
         ["Windows", _root("Windows"), "", "x", "", ""]])  # a directory row: not a file
    res = compare_listing(case, item)
    assert res.compared == 2 and res.mismatches == 1 and res.not_extracted == 1
    assert any("NTUSER.DAT" in x and "size" in x for x in res.details)
    assert any("not extracted" in n for n in res.notes) and any("mismatch" in n for n in res.notes)
    assert res.limitation and "1" in res.limitation


def test_listing_compare_hash_mismatch_and_clean(tmp_path):
    data = b"same size.."
    case, item = _extracted(
        tmp_path, {"C/a.bin": data},
        [["a.bin", _root("a.bin"), str(len(data)), "x", "0" * 32, ""]])
    res = compare_listing(case, item)
    assert res.mismatches == 1 and "md5" in res.details[0]
    case2, item2 = _extracted(
        tmp_path / "ok", {"C/a.bin": data},
        [["a.bin", _root("a.bin"), str(len(data)), "x", hashlib.md5(data).hexdigest(), ""]])
    ok = compare_listing(case2, item2)
    assert ok.mismatches == 0 and ok.compared == 1 and ok.limitation is None


def test_listing_compare_unreadable_listing_is_a_note(tmp_path):
    case, item = _extracted(tmp_path, {"C/a.bin": b"x"}, [["a.bin", _root("a.bin"), "1", "x", "", ""]])
    item.acquisition_listing = str(tmp_path / "gone.csv")
    res = compare_listing(case, item)
    assert res.mismatches == 0 and any("not compared" in n for n in res.notes)


# ---- hash comparison --------------------------------------------------------------------------


def test_compare_states():
    media = {"md5": MD5, "sha1": SHA1, "sha256": "c" * 64}
    assert compare_hashes({"md5": MD5, "sha1": SHA1}, media) == "match"
    assert compare_hashes({"md5": MD5.upper()}, media) == "match"
    assert compare_hashes({"md5": MD5, "sha1": "0" * 40}, media) == "mismatch"
    assert compare_hashes({"sha256": "d" * 64}, media) == "mismatch"
    assert compare_hashes({}, media) == "not comparable"
    assert compare_hashes({"sha512": "e" * 128}, media) == "not comparable"
    assert compare_hashes({"md5": MD5}, {}) == "pending"


def test_container_hash_is_never_compared(tmp_path):
    """The item's sha256/md5 (hash of the container file) are not media hashes."""
    it = EvidenceItem("E001", tmp_path / "d.E01", kind="ewf", sha256="f" * 64, md5=MD5,
                      acquisition_hashes={"md5": MD5}, acquisition_log="x.txt")
    assert acq.match_state(it) == "pending"  # only media_* count
    it.media_md5 = "9" * 32
    assert acq.match_state(it) == "mismatch"


def test_mismatch_limitations_text():
    it = EvidenceItem("E001", Path("d.E01"), kind="ewf", label="E001_HOST1",
                      acquisition_hashes={"md5": MD5}, media_md5="9" * 32, acquisition_match="mismatch")
    lims = acq.acquisition_limitations(Manifest([it]))
    assert len(lims) == 1 and MD5 in lims[0] and "9" * 32 in lims[0] and "E001_HOST1" in lims[0]
    it.acquisition_match = "match"
    assert acq.acquisition_limitations(Manifest([it])) == []
    it.acquisition_match = "pending"
    it.notes.append(acq.OFF_NOTE)
    assert "not verified" in acq.acquisition_limitations(Manifest([it]))[0]


def test_register_acquisition_columns(tmp_path):
    case = Case.at(tmp_path / "c")
    it = EvidenceItem("E001", Path("C:/ev/d.E01"), kind="ewf", label="E001_HOST1",
                      acquisition_hashes={"md5": MD5, "sha1": SHA1}, acquisition_match="match")
    other = EvidenceItem("E002", Path("C:/ev/e.E01"), kind="ewf", label="E002_X", acquisition_match="no log")
    log = EvidenceItem("E003", Path("C:/ev/e.txt"), kind="imaging_log", status="attached")
    write_register(case, Manifest([it, other, log]))
    rows = list(csv.DictReader(case.register_path.read_text(encoding="utf-8-sig").splitlines()))
    assert "acquisition_sha256" not in rows[0] and "acquisition_hashes" in rows[0]
    assert rows[0]["acquisition_hashes"] == f"md5:{MD5}; sha1:{SHA1}"
    assert [r["acquisition_match"] for r in rows] == ["match", "no log", ""]
    assert json.loads(json.dumps(it.to_dict()))["acquisition_hashes"]["md5"] == MD5


def test_second_log_for_an_image_is_a_duplicate_not_unmatched(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    img = _image(ev)
    a, b = ev / "disk1.E01.txt", ev / "disk1.txt"
    a.write_text(FTK_LOG, encoding="utf-8")
    b.write_text(FTK_LOG, encoding="utf-8")
    m = Manifest([img, _log_item(a, "E002"), _log_item(b, "E003")])
    attach_acquisition(m)
    assert m.get("E002").status == "attached"
    dup = m.get("E003")
    assert dup.status == "unsupported" and "duplicate acquisition log for E001_HOST1" in dup.notes
    assert acq.UNMATCHED_NOTE not in dup.notes
    attach_acquisition(m)  # repeated: no stacking of notes
    assert m.get("E003").notes.count("duplicate acquisition log for E001_HOST1") == 1


def test_ewfacquire_log_matched_by_image_stem(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    img = _image(ev, "evidence7.E01", None)
    log = ev / "console-output.txt"  # no relation by name
    log.write_text(EWF_LOG.replace("ewfacquire: SUCCESS",
                                   "Image path and filename without extension:\t/cases/evidence7"),
                   encoding="utf-8")
    assert parse_imaging_log(log).image_names == ["evidence7"]
    m = Manifest([img, _log_item(log, "E002")])
    attach_acquisition(m)
    assert img.acquisition_log == str(log)
