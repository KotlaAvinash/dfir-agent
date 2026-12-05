"""Task 5: stable log sources (grouping, migration, hints, duplicates, register)."""
import csv
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from dfir.case import Case
from dfir.intake.log_sources import (Hints, apply_log_sources, load_log_hints, parse_hint_flags)
from dfir.intake.manifest import EvidenceItem, Manifest, build_manifest
from dfir.intake.register import write_member_lists, write_register
from dfir.logs.profiles import load_profiles
from dfir.logs.score import identify_log
from dfir.parsers.hash_step import HashStep
from dfir.pathsafe import fs_key
from dfir.pipeline.base import StepContext
from dfir.pipeline.playbooks import load_playbook
from dfir.settings import Settings

FIX = Path(__file__).parents[1] / "fixtures" / "logs"
PROFILES = load_profiles()
ELF = b"ElfFile\x00" + bytes(4088)


def _text(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


def _put(root: Path, rel: str, text: str | None = None, data: bytes | None = None) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if data is not None:
        p.write_bytes(data)
    else:
        p.write_text(text, encoding="utf-8")
    return p


def _zs(day: int) -> str:
    """A synthetic Zscaler NSS web CSV whose rows differ per day (no accidental duplicates)."""
    lines = _text("zscaler_nss_web.csv").splitlines()
    return "\n".join([lines[0]] + [ln.replace("Sep 18", f"Sep {day:02d}") for ln in lines[1:]]) + "\n"


def _intake(inputs, previous=None, hints=None, profiles=PROFILES):
    m = build_manifest(list(inputs), existing=previous)
    res = apply_log_sources(m, list(inputs), profiles, hints or Hints(), previous)
    return m, res


def _sources(m):
    return [i for i in m.items if i.source_key]


def _roundtrip(m, tmp_path) -> Manifest:
    p = tmp_path / "manifest.json"
    m.save(p)
    return Manifest.load(p)


def test_rotated_files_one_source(tmp_path):
    ev = tmp_path / "ev"
    files = [_put(ev, f"zscaler/web-2020-09-{d}.csv", _zs(d)) for d in (16, 17, 18)]
    files.append(_put(ev, "zscaler/older/web-2020-09-15.csv", _zs(15)))
    m, res = _intake([ev])
    srcs = _sources(m)
    assert len(srcs) == 1 and len(m.items) == 1, [(i.evidence_id, i.path) for i in m.items]
    s = srcs[0]
    assert s.kind == "log_source" and s.playbook == "log_source" and s.status == "pending"
    assert s.log_type == "zscaler_nss_web_csv" and s.log_status == "identified" and s.log_score >= 0.8
    assert s.source_key == "ev/zscaler|zscaler_nss_web_csv"
    assert Path(s.path) == (ev / "zscaler").resolve()
    assert sorted(s.members) == sorted(f.resolve() for f in files) == s.members
    assert s.size == sum(f.stat().st_size for f in files)
    assert s.evidence_id == "E001" and s.label == "L001_zscaler-nss-web-csv"
    assert res.changed == [] and res.merged == []


def test_older_member_added_later_same_item_no_duplicates(tmp_path):
    ev = tmp_path / "ev"
    for d in (17, 18):
        _put(ev, f"zscaler/web-{d}.csv", _zs(d))
    m1, _ = _intake([ev])
    s1 = _sources(m1)[0]
    s1.sha256, s1.md5 = "a" * 64, "b" * 32
    prev = _roundtrip(m1, tmp_path)
    older = _put(ev, "zscaler/web-16.csv", _zs(16))  # an older rotated file arrives later
    m2, res2 = _intake([ev], previous=prev)
    srcs = _sources(m2)
    assert len(srcs) == 1 and len(m2.items) == 1
    s2 = srcs[0]
    assert (s2.evidence_id, s2.label, s2.source_key) == (s1.evidence_id, s1.label, s1.source_key)
    assert older.resolve() in s2.members and len(s2.members) == 3
    assert res2.changed == [s1.evidence_id] and s2.sha256 is None and s2.md5 is None
    assert any("changed since last intake" in n for n in s2.notes)
    s2.sha256, s2.md5 = "c" * 64, "d" * 32
    m3, res3 = _intake([ev], previous=_roundtrip(m2, tmp_path))
    s3 = _sources(m3)[0]
    assert res3.changed == [] and s3.sha256 == "c" * 64 and s3.evidence_id == s1.evidence_id
    assert len(m3.items) == 1


def test_profile_change_keeps_item_and_label(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "web/syslog-1.log", _text("syslog_3164.log"))
    m1, _ = _intake([ev])
    s1 = _sources(m1)[0]
    assert s1.log_type == "syslog_rfc3164"
    prev = _roundtrip(m1, tmp_path)
    # a user profile that now beats syslog_rfc3164 on these files
    pdir = tmp_path / "log_profiles"
    pdir.mkdir()
    (pdir / "custom.yaml").write_text(
        "name: custom_syslog\nformat: regex\n"
        "line_regex: '^(?P<ts>[A-Z][a-z]{2}\\s+\\d+\\s[\\d:]{8})\\s(?P<host>\\S+)\\s(?P<prog>[^:\\[]+)'\n"
        "required_keys: [ts, host, prog]\npath_hints: [web]\nts_spec: rfc3164\n"
        "fields:\n  ts: ts\n  host: host\n", encoding="utf-8")
    profiles2 = load_profiles(pdir)
    assert profiles2.errors == []
    new = _put(ev, "web/syslog-0.log", _text("syslog_3164.log").replace("Sep 18", "Sep 17"))
    assert identify_log(new, "utf-8", False, profiles2, "ev/web/syslog-0.log").profile == "custom_syslog"
    m2, res2 = _intake([ev], previous=prev, profiles=profiles2)
    srcs = _sources(m2)
    assert len(srcs) == 1, [(s.source_key, s.members) for s in srcs]
    s2 = srcs[0]
    assert (s2.evidence_id, s2.label, s2.log_type, s2.source_key) == (
        s1.evidence_id, s1.label, "syslog_rfc3164", s1.source_key)
    assert new.resolve() in s2.members and res2.changed == [s1.evidence_id]


def test_plan_d_per_file_items_merged(tmp_path):
    ev = tmp_path / "ev"
    a = _put(ev, "zs/a.csv", _zs(17))
    b = _put(ev, "zs/b.csv", _zs(18))
    disk = _put(ev, "disk.dd", data=b"\x00" * 510 + b"\x55\xaa" + b"\x00" * 512)

    def old(eid, p, kind, label, playbook=None, status="unsupported"):
        st = p.stat()
        return {"evidence_id": eid, "path": str(p.resolve()), "segments": [], "kind": kind,
                "encrypted": False, "size": st.st_size, "mtime_ns": st.st_mtime_ns,
                "sha256": None, "md5": None, "playbook": playbook, "status": status,
                "notes": [f"no M1 playbook for {kind}"], "label": label, "host": None, "os": None,
                "filesystems": [], "probed": False}
    plan_d = {"items": [old("E001", a, "text_log", "L001_a"), old("E002", b, "text_log", "L002_b"),
                        old("E003", disk, "raw_disk", "E003_WS01", "windows_disk", "pending")]}
    (tmp_path / "old.json").write_text(json.dumps(plan_d), encoding="utf-8")
    prev = Manifest.load(tmp_path / "old.json")
    m, res = _intake([ev], previous=prev)
    by = {i.evidence_id: i for i in m.items}
    assert sorted(by) == ["E001", "E002", "E003", "E004"]
    src = by["E004"]
    assert src.source_key == "ev/zs|zscaler_nss_web_csv" and src.label == "L004_zscaler-nss-web-csv"
    assert src.members == sorted([a.resolve(), b.resolve()])
    for eid, label in (("E001", "L001_a"), ("E002", "L002_b")):
        it = by[eid]
        assert it.status == "merged" and it.playbook is None and it.label == label
        assert f"merged into {src.label}" in it.notes
    assert sorted(i.evidence_id for i in res.merged) == ["E001", "E002"]
    assert by["E003"].kind == "raw_disk" and by["E003"].playbook == "windows_disk"
    # next run: still merged, rows are not deleted twice, no new item
    m2, res2 = _intake([ev], previous=_roundtrip(m, tmp_path))
    by2 = {i.evidence_id: i for i in m2.items}
    assert sorted(by2) == ["E001", "E002", "E003", "E004"] and res2.merged == []
    assert by2["E001"].status == "merged" and by2["E004"].members == src.members
    assert res2.changed == []


def test_mixed_folder_separate_sources(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "logs/web-18.csv", _zs(18))
    _put(ev, "logs/fdr.jsonl", _text("crowdstrike_fdr.jsonl"))
    _put(ev, "logs/messages.log", _text("syslog_3164.log"))
    m, _ = _intake([ev])
    srcs = _sources(m)
    assert sorted(s.log_type for s in srcs) == ["crowdstrike_fdr", "syslog_rfc3164", "zscaler_nss_web_csv"]
    assert len({s.source_key for s in srcs}) == 3 and len({s.label for s in srcs}) == 3
    assert all(Path(s.path) == (ev / "logs").resolve() and len(s.members) == 1 for s in srcs)


def test_unknown_grouped_by_real_folder_and_header(tmp_path):
    ev = tmp_path / "ev"
    hdr1 = "alpha,beta,gamma\n" + "".join(f"{i},x{i},y{i}\n" for i in range(5))
    hdr2 = "one,two\n" + "".join(f"{i},z{i}\n" for i in range(5))
    x1 = _put(ev, "misc/a/x1.csv", hdr1)
    x2 = _put(ev, "misc/a/x2.csv", hdr1.replace("x", "q"))
    y = _put(ev, "misc/a/y.csv", hdr2)
    x3 = _put(ev, "misc/b/x3.csv", hdr1)
    m, _ = _intake([ev])
    srcs = _sources(m)
    assert len(srcs) == 3
    assert all(s.log_status == "unknown" and s.log_type == "generic_csv" for s in srcs)
    groups = sorted(sorted(p.name for p in s.members) for s in srcs)
    assert groups == [["x1.csv", "x2.csv"], ["x3.csv"], ["y.csv"]]
    s12 = next(s for s in srcs if len(s.members) == 2)
    assert Path(s12.path) == (ev / "misc" / "a").resolve()
    assert s12.source_key.startswith("ev/misc/a|generic_csv")
    sb = next(s for s in srcs if s.members == [x3.resolve()])
    assert Path(sb.path) == (ev / "misc" / "b").resolve()
    labels = sorted(s.label.partition("_")[2] for s in srcs)
    assert labels == ["a", "a-2", "b"]  # unknown sources are named after their folder
    assert x1.resolve() in s12.members and x2.resolve() in s12.members
    assert next(s for s in srcs if s.members == [y.resolve()]).source_key != s12.source_key


def test_autoruns_two_hosts_two_sources_with_hosts(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "autoruns/autorunsc-WS01.csv", _text("autoruns.csv"))
    _put(ev, "autoruns/autorunsc-DC01.csv", _text("autoruns.csv").replace("OneDrive", "OneDrive2"))
    m, _ = _intake([ev])
    srcs = sorted(_sources(m), key=lambda s: s.host or "")
    assert [s.host for s in srcs] == ["DC01", "WS01"]
    assert all(s.log_type == "sysinternals_autoruns_csv" and len(s.members) == 1 for s in srcs)
    assert srcs[1].source_key == "ev/autoruns/autorunsc-WS01.csv|sysinternals_autoruns_csv"
    assert Path(srcs[1].path) == (ev / "autoruns" / "autorunsc-WS01.csv").resolve()


def test_ftk_listing_is_per_file_log_source(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "img/disk.E01.csv", _text("ftk_listing.csv"))
    m, _ = _intake([ev])
    (s,) = _sources(m)
    assert s.log_type == "ftk_listing" and s.playbook == "log_source"
    assert s.source_key == "ev/img/disk.E01.csv|ftk_listing"


def test_duplicate_members_detected(tmp_path):
    ev = tmp_path / "ev"
    a = _put(ev, "zs/a.csv", _zs(17))
    b = _put(ev, "zs/b.csv", _zs(18))
    c = _put(ev, "zs/c.csv", _zs(17))  # identical to a.csv
    m, _ = _intake([ev])
    (s,) = _sources(m)
    work = tmp_path / "work" / s.evidence_id / "hash"
    ctx = StepContext(tmp_path, work, Settings(workers=1, tools={}))
    out = HashStep().run(s, ctx)
    assert out.status == "done"
    members = sorted(p.resolve() for p in (a, b, c))
    whole = hashlib.sha256(b"".join(p.read_bytes() for p in members)).hexdigest()
    assert out.artifacts["sha256"] == whole
    assert out.artifacts["md5"] == hashlib.md5(b"".join(p.read_bytes() for p in members)).hexdigest()
    assert out.artifacts["duplicates"] == {str(c.resolve()): str(a.resolve())}
    rows = list(csv.DictReader((work / "member_hashes.csv").read_text(encoding="utf-8").splitlines()))
    assert [r["path"] for r in rows] == [str(p) for p in members]
    assert rows[2]["duplicate_of"] == str(a.resolve()) and rows[0]["duplicate_of"] == ""
    assert rows[0]["sha256"] == hashlib.sha256(a.read_bytes()).hexdigest()
    assert rows[0]["md5"] == hashlib.md5(a.read_bytes()).hexdigest()
    assert any(Path(o.path).name == "member_hashes.csv" for o in out.outputs)


def test_runner_records_duplicates_on_item(tmp_path, monkeypatch):
    from dfir.pipeline import runner
    from dfir.pipeline.playbooks import Playbook, PlaybookStep
    from dfir.store.schema import open_store
    ev = tmp_path / "ev"
    a = _put(ev, "zs/a.csv", _zs(17))
    c = _put(ev, "zs/c.csv", _zs(17))
    m, _ = _intake([ev])
    case = Case.at(tmp_path / "case")
    monkeypatch.setattr(runner, "load_playbook",
                        lambda name, **kw: Playbook(name, [PlaybookStep("hash", "hash", timeout_s=None)]))
    con = open_store(case.db_path)
    try:
        recs = runner.run_pipeline(case, m, Settings(workers=1, tools={}), con)
    finally:
        con.close()
    assert [r.status for r in recs] == ["done"]
    saved = Manifest.load(case.manifest_path)
    (s,) = _sources(saved)
    assert s.duplicates == {str(c.resolve()): str(a.resolve())} and s.sha256


def test_hints_profile_tz_year_matching_rules(tmp_path):
    ev = tmp_path / "ev"
    plain = "".join(f"hello world line {i}\n" for i in range(10))
    _put(ev, "Odd/y.log", plain)
    _put(ev, "Odd/Deeper/x.log", plain)
    _put(ev, "zs/web-18.csv", _zs(18))
    hints = Hints(profiles={"EV\\odd": "syslog_rfc3164", "ev/ODD/deeper": "linux_auth"},
                  timezones={"ev": "+01:00", "EV\\Odd": "Europe/Berlin"},
                  years={"odd": 2019})
    m, _ = _intake([ev], hints=hints)
    by = {s.log_type: s for s in _sources(m)}
    assert set(by) == {"syslog_rfc3164", "linux_auth", "zscaler_nss_web_csv"}
    assert by["syslog_rfc3164"].log_status == "identified"  # forced by the hint
    assert [p.name for p in by["linux_auth"].members] == ["x.log"]  # longest hint wins
    assert by["syslog_rfc3164"].log_tz == "Europe/Berlin" and by["linux_auth"].log_tz == "Europe/Berlin"
    assert by["zscaler_nss_web_csv"].log_tz == "+01:00"
    assert by["syslog_rfc3164"].log_year == 2019 and by["zscaler_nss_web_csv"].log_year is None
    # an analyst answer beats a hint
    by["syslog_rfc3164"].answered = {"timezone": "UTC"}
    m2, _ = _intake([ev], previous=_roundtrip(m, tmp_path), hints=hints)
    s = next(x for x in _sources(m2) if x.log_type == "syslog_rfc3164")
    assert s.log_tz == "UTC" and s.answered == {"timezone": "UTC"}


def test_hint_flags_and_hints_file(tmp_path):
    assert parse_hint_flags(["a\\b=syslog_rfc3164", "x=y=z"]) == {"a\\b": "syslog_rfc3164", "x=y": "z"}
    for bad in (["noequals"], ["=value"], ["key="]):
        with pytest.raises(ValueError):
            parse_hint_flags(bad)
    f = tmp_path / "log_hints.yaml"
    f.write_text("profiles:\n  zscaler: zscaler_nss_web_csv\ntimezones:\n  web: '+05:30'\n"
                 "years:\n  old: 2019\n", encoding="utf-8")
    h, errors = load_log_hints(f)
    assert errors == []
    assert h.profiles == {"zscaler": "zscaler_nss_web_csv"} and h.timezones == {"web": "+05:30"}
    assert h.years == {"old": 2019}
    assert load_log_hints(tmp_path / "missing.yaml") == (Hints(), [])
    f.write_text("years:\n  old: soon\ntimezones: [1]\n", encoding="utf-8")
    h, errors = load_log_hints(f)
    assert len(errors) == 2 and h.years == {} and h.timezones == {}


def test_register_log_type_and_member_list(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "zs/a.csv", _zs(17))
    _put(ev, "zs/b.csv", _zs(18))
    _put(ev, "zs/c.csv", _zs(17))
    case = Case.at(tmp_path / "case")
    m, _ = _intake([ev])
    (s,) = _sources(m)
    out = HashStep().run(s, StepContext(case.dir, case.work_dir / s.evidence_id / "hash",
                                        Settings(workers=1, tools={})))
    s.sha256, s.md5, s.duplicates = out.artifacts["sha256"], out.artifacts["md5"], out.artifacts["duplicates"]
    write_register(case, m)
    rows = list(csv.DictReader(case.register_path.read_text(encoding="utf-8-sig").splitlines()))
    assert rows[0]["log_type"] == f"zscaler_nss_web_csv (identified, {s.log_score:.2f})"
    assert rows[0]["kind"] == "log_source" and rows[0]["original_path"] == str(s.path)
    assert "tz: assumed UTC" in rows[0]["notes"].split("; ")  # zscaler NSS times are naive
    outs = write_member_lists(case, m)
    lst = case.evidence_dir / "log_sources" / f"{s.label}_files.csv"
    assert [Path(o.path) for o in outs] == [lst.resolve()]
    mem = list(csv.DictReader(lst.read_text(encoding="utf-8-sig").splitlines()))
    assert list(mem[0].keys()) == ["path", "size", "sha256", "md5", "duplicate_of"]
    assert [r["path"] for r in mem] == [str(p) for p in s.members]
    assert all(r["sha256"] and r["md5"] for r in mem)
    assert mem[2]["duplicate_of"] == str(s.members[0])
    assert mem[0]["size"] == str(s.members[0].stat().st_size)


def test_register_no_stale_member_hashes_after_change(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "zs/a.csv", _zs(17))
    case = Case.at(tmp_path / "case")
    m, _ = _intake([ev])
    (s,) = _sources(m)
    HashStep().run(s, StepContext(case.dir, case.work_dir / s.evidence_id / "hash",
                                  Settings(workers=1, tools={})))
    s.sha256 = None  # changed source: not hashed yet in this run
    write_member_lists(case, m)
    lst = case.evidence_dir / "log_sources" / f"{s.label}_files.csv"
    mem = list(csv.DictReader(lst.read_text(encoding="utf-8-sig").splitlines()))
    assert mem[0]["sha256"] == "" and mem[0]["md5"] == ""


def test_loose_evtx_source_hayabusa_on_folder(tmp_path, monkeypatch):
    from dfir.parsers import hayabusa as hb
    from dfir.parsers.evtx_source import EvtxSource
    ev = tmp_path / "ev"
    sec = _put(ev, "winlogs/Security.evtx", data=ELF)
    _put(ev, "winlogs/old/System.evtx", data=ELF + b"1")
    root_evtx = _put(ev, "Application.evtx", data=ELF + b"2")
    m, _ = _intake([ev])
    srcs = {s.source_key: s for s in _sources(m)}
    assert set(srcs) == {"ev/winlogs|windows_evtx", "ev|windows_evtx"}
    s = srcs["ev/winlogs|windows_evtx"]
    assert s.playbook == "evtx_logs" and s.log_type == "windows_evtx" and s.log_status == "identified"
    assert Path(s.path) == (ev / "winlogs").resolve() and len(s.members) == 2

    pb = load_playbook("evtx_logs")
    steps = {st.id: st for st in pb.steps}
    assert steps["hash"].timeout_s is None and steps["hayabusa"].needs == ["evtx_source"]
    assert steps["evtx_source"].needs == ["hash"] and steps["evtx_parse"].needs == ["hash"]
    lp = {st.id: st for st in load_playbook("log_source").steps}
    assert lp["hash"].timeout_s is None and lp["log_parse"].needs == ["hash"]

    st = Settings(workers=1, tools={"hayabusa": tmp_path / "h" / "hayabusa.exe"})
    out = EvtxSource().run(s, StepContext(tmp_path, tmp_path / "w1", st))
    assert out.status == "done"
    assert out.artifacts["evtx_dir"] == str((ev / "winlogs").resolve())
    assert sorted(out.artifacts["include"]) == sorted(fs_key(m) for m in s.members)
    # the root group's folder holds other sources' EVTX: only its own members' detections are kept
    r = srcs["ev|windows_evtx"]
    assert r.members == [root_evtx.resolve()]
    out_r = EvtxSource().run(r, StepContext(tmp_path, tmp_path / "w2", st))
    assert out_r.artifacts["include"] == [fs_key(root_evtx)]

    exe = tmp_path / "h" / "hayabusa.exe"
    exe.parent.mkdir()
    exe.write_bytes(b"")
    calls = []
    header = "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,EvtxFile\n"
    body = (f"2020-09-18 04:17:00.000 +00:00,R1,high,H,Security,4624,1,d,{root_evtx.resolve()}\n"
            f"2020-09-18 04:17:01.000 +00:00,R2,high,H,Security,4624,2,d,{sec.resolve()}\n"
            "2020-09-18 04:17:02.000 +00:00,R3,high,H,Security,4624,3,d,\n")

    def fake_run(argv, **kw):
        calls.append(argv)
        if argv[1] == "help":
            return subprocess.CompletedProcess(argv, 0, stdout="Hayabusa v3.0.0\n", stderr="")
        Path(argv[argv.index("-o") + 1]).write_text(header + body, encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0)
    monkeypatch.setattr(hb.subprocess, "run", fake_run)
    hctx = StepContext(tmp_path, tmp_path / "hw", st, {"evtx_source": out_r.artifacts})
    hout = hb.Hayabusa().run(r, hctx)
    argv = [c for c in calls if c[1] == hb.SUBCOMMAND][0]
    assert argv[argv.index("-d") + 1] == str(ev.resolve())  # the folder itself: no copy
    rows = [json.loads(x) for x in hout.rows_file.read_text(encoding="utf-8").splitlines()]
    assert [x["rule_name"] for x in rows] == ["R1"]  # only this source's own members are kept
    assert any("1 detection(s) dropped: their EVTX file is not a member" in n for n in hout.notes)
    assert any("1 detection(s) dropped: no EvtxFile" in n for n in hout.notes)


def test_evtx_source_covers_every_member_folder(tmp_path):
    from dfir.parsers.evtx_source import EvtxSource
    a = _put(tmp_path / "x", "A/Security.evtx", data=ELF)
    b = _put(tmp_path / "x", "B/System.evtx", data=ELF + b"1")
    dup = _put(tmp_path / "x", "A/Copy.evtx", data=ELF)
    item = EvidenceItem("E001", (tmp_path / "x" / "A").resolve(), kind="log_source",
                        members=sorted([a.resolve(), b.resolve(), dup.resolve()], key=str),
                        source_key="x/A|windows_evtx", log_type="windows_evtx")
    ctx = StepContext(tmp_path, tmp_path / "w", Settings(workers=1, tools={}),
                      {"hash": {"duplicates": {str(dup.resolve()): str(a.resolve())}}})
    out = EvtxSource().run(item, ctx)
    assert out.artifacts["evtx_dir"] == str((tmp_path / "x").resolve())  # covers A and B
    assert sorted(out.artifacts["include"]) == sorted([fs_key(a), fs_key(b)])  # no duplicate


def test_same_named_inputs_get_distinct_sources(tmp_path):
    ws = tmp_path / "WS01" / "Logs"
    dc = tmp_path / "DC01" / "Logs"
    _put(ws, "Security.evtx", data=ELF)
    _put(ws, "web.csv", _zs(17))
    m1, _ = _intake([ws])
    (e1,) = [s for s in _sources(m1) if s.log_type == "windows_evtx"]
    assert e1.source_key == "Logs|windows_evtx"
    _put(dc, "Security.evtx", data=ELF + b"dc")
    _put(dc, "web.csv", _zs(18))
    # a later run adds the second input (case.json evidence_inputs only grows, in order)
    m2, res = _intake([ws, dc], previous=_roundtrip(m1, tmp_path))
    srcs = _sources(m2)
    keys = sorted(s.source_key for s in srcs)
    assert keys == ["Logs-2|windows_evtx", "Logs-2|zscaler_nss_web_csv",
                    "Logs|windows_evtx", "Logs|zscaler_nss_web_csv"]
    e1b = next(s for s in srcs if s.source_key == "Logs|windows_evtx")
    e2 = next(s for s in srcs if s.source_key == "Logs-2|windows_evtx")
    assert (e1b.evidence_id, e1b.label) == (e1.evidence_id, e1.label) and res.changed == []
    assert Path(e2.path) == dc.resolve() and e2.members == [(dc / "Security.evtx").resolve()]
    # two file inputs with the same name
    f1 = _put(tmp_path / "h1", "Security.evtx", data=ELF + b"1")
    f2 = _put(tmp_path / "h2", "Security.evtx", data=ELF + b"2")
    m3, _ = _intake([f1, f2])
    assert sorted(s.source_key for s in _sources(m3)) == [
        "Security.evtx-2|windows_evtx", "Security.evtx|windows_evtx"]


def test_unknown_headerless_rotated_logs_one_source(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "app/app.log.1", "[2024-05-01 10:00:00.123] INFO started worker 7\n"
                              "[2024-05-01 10:00:05.001] WARN queue long\n")
    _put(ev, "app/app.log.2", "[2024-04-30 23:59:58.950] ERROR disk full on /var\n"
                              "[2024-04-30 23:59:59.002] INFO retry\n")
    m1, _ = _intake([ev])
    (s,) = _sources(m1)
    assert s.log_status == "unknown" and len(s.members) == 2
    _put(ev, "app/app.log.3", "[2024-04-29 08:01:02.777] DEBUG tick 99 of 100\n")
    m2, res = _intake([ev], previous=_roundtrip(m1, tmp_path))
    (s2,) = _sources(m2)
    assert s2.evidence_id == s.evidence_id and len(s2.members) == 3 and res.changed == [s.evidence_id]


def test_tz_year_hint_change_marks_changed(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "zs/web.csv", _zs(17))
    m1, _ = _intake([ev], hints=Hints(timezones={"zs": "+01:00"}))
    (s1,) = _sources(m1)
    s1.sha256 = "a" * 64
    m2, res2 = _intake([ev], previous=_roundtrip(m1, tmp_path), hints=Hints(timezones={"zs": "+01:00"}))
    assert res2.changed == []
    m3, res3 = _intake([ev], previous=_roundtrip(m2, tmp_path),
                       hints=Hints(timezones={"zs": "+02:00"}, years={"zs": 2019}))
    (s3,) = _sources(m3)
    assert res3.changed == [s1.evidence_id] and (s3.log_tz, s3.log_year) == ("+02:00", 2019)
    assert any("timezone/year changed" in n for n in s3.notes)
    m4, res4 = _intake([ev], previous=_roundtrip(m3, tmp_path),
                       hints=Hints(timezones={"zs": "+02:00"}, years={"zs": 2019}))
    assert res4.changed == []  # once


def test_same_size_in_place_replacement_detected(tmp_path):
    ev = tmp_path / "ev"
    old = _put(ev, "zs/a.csv", _zs(17))
    new = _put(ev, "zs/b.csv", _zs(18))
    os.utime(new, ns=(old.stat().st_mtime_ns + 10**10,) * 2)
    m1, _ = _intake([ev])
    (s1,) = _sources(m1)
    before = old.stat().st_mtime_ns
    old.write_text(_zs(17).replace("alice", "malic"), encoding="utf-8")  # same size
    os.utime(old, ns=(before + 10**9,) * 2)  # still older than b.csv: newest mtime unchanged
    m2, res = _intake([ev], previous=_roundtrip(m1, tmp_path))
    assert _sources(m2)[0].size == s1.size and res.changed == [s1.evidence_id]


def test_new_ids_never_reuse_a_previous_id(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "zs/a.csv", _zs(17))
    gone = EvidenceItem("E005", tmp_path / "gone" / "x.csv", kind="text_log", label="L005_x",
                        status="unsupported")
    prev = Manifest([gone])
    m = build_manifest([ev], existing=prev)
    m.items = [i for i in m.items if i.evidence_id != "E005"]  # e.g. dropped with its archive
    apply_log_sources(m, [ev], PROFILES, Hints(), prev)
    assert [i.evidence_id for i in m.items] == ["E006"]


def test_register_tz_note_only_for_naive_profiles(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "fdr/fdr.jsonl", _text("crowdstrike_fdr.jsonl"))
    _put(ev, "zs/web.csv", _zs(17))
    case = Case.at(tmp_path / "case")
    m, _ = _intake([ev], hints=Hints(timezones={"zs": "+05:30"}))
    write_register(case, m)
    rows = {r["log_type"].split(" ")[0]: r["notes"].split("; ")
            for r in csv.DictReader(case.register_path.read_text(encoding="utf-8-sig").splitlines())}
    assert not any(n.startswith("tz:") for n in rows["crowdstrike_fdr"])
    assert "tz: +05:30" in rows["zscaler_nss_web_csv"]


def test_tz_change_ignored_for_offset_carrying_sources_and_year_for_yearful(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "web/access.log", _text("access.log"))  # apache: timestamps carry an offset
    _put(ev, "zs/data.csv", _zs(17))  # naive but has a year
    m1, _ = _intake([ev])
    for s in _sources(m1):
        s.sha256 = "a" * 64
    h = Hints(timezones={"web": "+02:00"}, years={"zs": 2019, "web": 2019})
    m2, res = _intake([ev], previous=_roundtrip(m1, tmp_path), hints=h)
    assert res.changed == []  # tz is irrelevant to apache; year is irrelevant to both
    m3, res3 = _intake([ev], previous=_roundtrip(m2, tmp_path),
                       hints=Hints(timezones={"zs": "+02:00"}))
    (zs,) = [s for s in _sources(m3) if s.log_type == "zscaler_nss_web_csv"]
    assert res3.changed == [zs.evidence_id]


def test_year_change_reparses_only_yearless_profiles(tmp_path):
    ev = tmp_path / "ev"
    _put(ev, "sys/messages", _text("syslog_3164.log"))
    m1, _ = _intake([ev], hints=Hints(years={"sys": 2019}))
    (s1,) = _sources(m1)
    assert s1.log_type == "syslog_rfc3164"
    m2, res = _intake([ev], previous=_roundtrip(m1, tmp_path), hints=Hints(years={"sys": 2021}))
    assert res.changed == [s1.evidence_id]
