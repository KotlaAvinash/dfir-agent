"""Task 6: profile-driven log parsing into standard event rows."""
import json
from pathlib import Path

import pytest

from dfir.export.parsed import categorise
from dfir.intake.manifest import EvidenceItem
from dfir.logs.profiles import load_profiles
from dfir.parsers.log_parse import LogParse
from dfir.pipeline.base import StepContext
from dfir.settings import Settings

FIX = Path(__file__).parents[1] / "fixtures" / "logs"


def _item(members, log_type, **kw) -> EvidenceItem:
    members = [Path(m) for m in members]
    return EvidenceItem("E001", members[0].parent, kind="log_source", members=members,
                        log_type=log_type, log_status="identified", playbook="log_source", **kw)


def _run(tmp_path, item, deps=None):
    ctx = StepContext(tmp_path / "case", tmp_path / "work", Settings(workers=1, tools={}),
                      deps or {})
    out = LogParse().run(item, ctx)
    rows = []
    if out.rows_file:
        rows = [json.loads(l) for l in Path(out.rows_file).read_text(encoding="utf-8").splitlines()]
    return out, rows


def _put(tmp_path, name, text):
    p = tmp_path / "in" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def test_fdr_rows_mapped_extra_kept(tmp_path):
    out, rows = _run(tmp_path, _item([FIX / "crowdstrike_fdr.jsonl"], "crowdstrike_fdr"))
    assert out.status == "done" and len(rows) >= 3
    r = rows[0]
    assert r["kind"] == "event" and r["artifact"] == "crowdstrike_fdr"
    assert r["ts_utc"] == "2020-09-18T04:17:00.123000+00:00"
    assert r["host"] == "DESKTOP-TEST01" and r["user"] == "alice"
    assert r["process"].endswith("cmd.exe") and r["pid"] == 4321
    assert r["parent_process"] == "explorer.exe"
    assert r["action"] == "ProcessRollup2" and r["event_type"] == "ProcessRollup2"
    assert r["message"] == "cmd.exe /c whoami"
    # every original field is kept
    assert r["extra"]["cid"] == "0123456789abcdef0123456789abcdef"
    assert r["extra"]["ParentProcessId"] == "1200"
    assert rows[1]["dst_ip"] == "203.0.113.9"


def test_garbage_lines_skipped_counted(tmp_path):
    good = (FIX / "crowdstrike_fdr.jsonl").read_text(encoding="utf-8").splitlines()
    p = tmp_path / "in" / "fdr.jsonl"
    p.parent.mkdir()
    p.write_bytes(("\n".join([good[0], "{broken json", "\x00\x01\x02 binary", good[1], "[1,2]"]) + "\n")
                  .encode("utf-8") + b"\xff\xfe\xfd not utf8\n")
    out, rows = _run(tmp_path, _item([p], "crowdstrike_fdr"))
    assert out.status in ("done", "partial") and len(rows) == 2
    note = " ".join(out.notes)
    assert "skipped 4" in note and "invalid json" in note
    assert out.status == "partial"


def test_garbage_csv_wrong_column_count_never_crashes(tmp_path):
    lines = (FIX / "zscaler_nss_web.csv").read_text(encoding="utf-8").splitlines()
    p = _put(tmp_path, "z.csv", "\n".join([lines[0], lines[1], "a,b", "\x00\x00", lines[2]]) + "\n")
    out, rows = _run(tmp_path, _item([p], "zscaler_nss_web_csv"))
    assert len(rows) == 2 and out.status == "partial" and "skipped" in " ".join(out.notes)


def test_naive_ts_assumed_utc(tmp_path):
    out, rows = _run(tmp_path, _item([FIX / "zscaler_nss_web.csv"], "zscaler_nss_web_csv"))
    assert rows[0]["ts_utc"] == "2020-09-18T04:17:00+00:00"
    assert rows[0]["ts_source_tz"] == "assumed UTC"
    assert rows[0]["host"] == "DESKTOP-TEST01" and rows[0]["user"] == "alice@example.test"


def test_tz_applied(tmp_path):
    out, rows = _run(tmp_path, _item([FIX / "zscaler_nss_web.csv"], "zscaler_nss_web_csv",
                                     log_tz="America/Chicago"))
    assert rows[0]["ts_utc"] == "2020-09-18T09:17:00+00:00"  # CDT = UTC-5
    assert rows[0]["ts_source_tz"] == "America/Chicago"


def test_bad_tz_fails_cleanly(tmp_path):
    out, rows = _run(tmp_path, _item([FIX / "zscaler_nss_web.csv"], "zscaler_nss_web_csv",
                                     log_tz="Mars/Base"))
    assert out.status == "failed" and "timezone" in " ".join(out.notes)


def test_year_applied_and_inferred_note(tmp_path):
    out, rows = _run(tmp_path, _item([FIX / "syslog_3164.log"], "syslog_rfc3164", log_year=2019))
    assert rows[0]["ts_utc"].startswith("2019-09-18T04:17:00")
    assert "year_inferred" not in " ".join(out.notes) or "year_inferred 0" in " ".join(out.notes)
    out2, rows2 = _run(tmp_path, _item([FIX / "syslog_3164.log"], "syslog_rfc3164"))
    assert out2.status == "done" and rows2[0]["ts_utc"] is not None
    assert "year_inferred" in " ".join(out2.notes) and "year_inferred 0" not in " ".join(out2.notes)
    assert rows2[0]["process"] == "kernel" and rows2[0]["host"] == "web01"
    assert rows2[1]["pid"] == 2201


def test_raw_ref_source_file(tmp_path):
    out, rows = _run(tmp_path, _item([FIX / "zscaler_nss_web.csv"], "zscaler_nss_web_csv"))
    assert rows[0]["raw_ref"] == "E001:zscaler_nss_web_csv:zscaler_nss_web.csv#2"
    assert rows[0]["source_file"] == str(FIX / "zscaler_nss_web.csv")
    assert rows[1]["raw_ref"].endswith("#3")


def test_host_falls_back_to_item_host(tmp_path):
    out, rows = _run(tmp_path, _item([FIX / "autoruns.csv"], "sysinternals_autoruns_csv",
                                     host="WS-AUTO"))
    assert {r["host"] for r in rows} == {"WS-AUTO"}
    assert rows[0]["object_path"].startswith("HKLM")


def test_duplicate_member_skipped(tmp_path):
    a = _put(tmp_path, "a.csv", (FIX / "zscaler_nss_web.csv").read_text(encoding="utf-8"))
    b = _put(tmp_path, "b.csv", (FIX / "zscaler_nss_web.csv").read_text(encoding="utf-8"))
    item = _item([a, b], "zscaler_nss_web_csv", duplicates={str(b): str(a)})
    out, rows = _run(tmp_path, item)
    single, srows = _run(tmp_path, _item([a], "zscaler_nss_web_csv"))
    assert len(rows) == len(srows) and "duplicate" in " ".join(out.notes)
    # also honoured when only the hash step's artifacts know the duplicate
    out3, rows3 = _run(tmp_path, _item([a, b], "zscaler_nss_web_csv"),
                       {"hash": {"duplicates": {str(b): str(a)}}})
    assert len(rows3) == len(srows)


def test_unknown_profile_fails(tmp_path):
    out, rows = _run(tmp_path, _item([FIX / "zscaler_nss_web.csv"], "no_such_profile"))
    assert out.status == "failed" and "no_such_profile" in " ".join(out.notes)


def test_unreadable_member_makes_partial(tmp_path):
    out, rows = _run(tmp_path, _item([FIX / "zscaler_nss_web.csv", tmp_path / "gone.csv"],
                                     "zscaler_nss_web_csv"))
    assert out.status == "partial" and len(rows) > 0 and "gone.csv" in " ".join(out.notes)


def test_member_blocked_by_antivirus_is_the_av_limitation(tmp_path, monkeypatch):
    # benchmark2 B1: a read blocked by antivirus (winerror 225) is the antivirus limitation and
    # the member is listed for a re-run, not a plain "read failed" error
    import builtins

    from dfir.pipeline.avblock import quarantine_note
    blocked = _put(tmp_path, "z.csv", (FIX / "zscaler_nss_web.csv").read_text(encoding="utf-8"))
    real_open = builtins.open

    def fake_open(path, *a, **kw):
        if Path(path) == blocked:
            e = OSError(22, "Operation did not complete successfully because the file contains a virus")
            e.winerror = 225
            raise e
        return real_open(path, *a, **kw)
    monkeypatch.setattr(builtins, "open", fake_open)
    out, rows = _run(tmp_path, _item([FIX / "zscaler_nss_web.csv", blocked], "zscaler_nss_web_csv"))
    assert out.status == "partial" and len(rows) > 0
    assert out.blocked == ["z.csv"]
    assert any(n.startswith("z.csv:") and quarantine_note("z.csv") in n for n in out.notes), out.notes


def test_ts_unparsed_counted_and_rows_kept(tmp_path):
    lines = (FIX / "zscaler_nss_web.csv").read_text(encoding="utf-8").splitlines()
    bad = lines[1].replace("Fri Sep 18 04:17:00 2020", "not a time")
    p = _put(tmp_path, "z.csv", "\n".join([lines[0], bad, lines[2]]) + "\n")
    out, rows = _run(tmp_path, _item([p], "zscaler_nss_web_csv"))
    assert len(rows) == 2 and rows[0]["ts_utc"] is None and rows[0]["ts_source_tz"] is None
    assert "ts_unparsed 1" in " ".join(out.notes)


@pytest.mark.parametrize("profile,category,family", [
    ("crowdstrike_fdr", "edr", "edr"),
    ("zscaler_nss_web_csv", "proxy", "proxy"),
    ("sysinternals_autoruns_csv", "persistence", "execution_persistence"),
    ("ftk_listing", "filesystem", "filesystem"),
    ("windows_firewall", "network", "network"),
    ("generic_csv", "other", "other"),
])
def test_category_from_profile(profile, category, family):
    assert categorise(profile, Settings(workers=1, tools={})) == (category, family)
    assert categorise(profile) == (category, family)


def test_user_profile_category(tmp_path):
    d = tmp_path / "profiles"
    d.mkdir()
    (d / "mine.yaml").write_text(
        "name: my_proxy\ncategory: proxy\nformat: jsonl\nrequired_keys: [x]\n", encoding="utf-8")
    st = Settings(workers=1, tools={}, log_profiles_dir=d)
    assert categorise("my_proxy", st) == ("proxy", "proxy")
    assert categorise("my_proxy") == ("other", "other")


def test_settings_map_beats_profile_category():
    st = Settings(workers=1, tools={})
    st.artifact_categories = {"ftk_listing": "browser"}
    assert categorise("ftk_listing", st) == ("browser", "browser")


def test_ts_source_tz_reflects_explicit_offset(tmp_path):
    # the value's own offset wins; item.log_tz is only for naive values
    line = '1.2.3.4 - - [18/Sep/2020:04:17:00 {}] "GET / HTTP/1.1" 200 1 "-" "x"\n'
    p = _put(tmp_path, "a.log", line.format("+0200") + line.format("+0000"))
    out, rows = _run(tmp_path, _item([p], "apache_combined", log_tz="America/Chicago"))
    assert [r["ts_source_tz"] for r in rows] == ["+02:00", "UTC"]
    assert rows[0]["ts_utc"] == "2020-09-18T02:17:00+00:00"
    out, rows = _run(tmp_path, _item([FIX / "crowdstrike_fdr.jsonl"], "crowdstrike_fdr"))
    assert rows[0]["ts_source_tz"] == "UTC"


def test_empty_log_is_done_with_no_records_note(tmp_path):
    p = _put(tmp_path, "empty.csv", "")
    out, rows = _run(tmp_path, _item([p], "zscaler_nss_web_csv"))
    assert out.status == "done" and rows == [] and "no records" in " ".join(out.notes)


def test_short_rows_padding_is_noted(tmp_path):
    p = _put(tmp_path, "s.csv", "a,b,c,d\n1,2,3,4\n5,6,7\n")
    prof = load_profiles().by_name  # any csv-like profile is enough: use the generic csv one if present
    name = next((n for n, pr in prof.items() if pr.format == "csv" and n != "ftk_listing"), None)
    assert name
    out, _rows = _run(tmp_path, _item([p], name))
    assert any("padded 1 short row" in n for n in out.notes)


def test_gzip_member_without_gz_name_is_decompressed(tmp_path):
    import gzip

    good = (FIX / "crowdstrike_fdr.jsonl").read_bytes()
    p = tmp_path / "in" / "fdr.dat"
    p.parent.mkdir()
    p.write_bytes(gzip.compress(good))
    out, rows = _run(tmp_path, _item([p], "crowdstrike_fdr"))
    assert out.status == "done" and len(rows) >= 3
