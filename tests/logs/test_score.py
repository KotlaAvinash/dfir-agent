import json
import os
import shutil
import time
from pathlib import Path

import pytest

from dfir.logs import score as score_mod
from dfir.logs.profiles import load_profiles, map_value
from dfir.logs.reader import read_sample
from dfir.logs.score import LogId, identify_log, match_hint, score_file
from dfir.logs.timeparse import parse_ts

FIX = Path(__file__).parents[1] / "fixtures" / "logs"
PROFILES = load_profiles()
NEUTRAL = "evidence/sample.dat"  # no path hint: the content alone must identify the file

FIXTURES = {
    "crowdstrike_fdr": "crowdstrike_fdr.jsonl",
    "crowdstrike_event_search_csv": "crowdstrike_event_search.csv",
    "crowdstrike_detections_json": "crowdstrike_detections.json",
    "zscaler_nss_web_csv": "zscaler_nss_web.csv",
    "zscaler_nss_web_json": "zscaler_nss_web.jsonl",
    "zscaler_zia_export_csv": "zscaler_zia_export.csv",
    "syslog_rfc3164": "syslog_3164.log",
    "syslog_rfc5424": "syslog_5424.log",
    "linux_auth": "auth.log",
    "windows_firewall": "pfirewall.log",
    "iis_w3c": "iis_u_ex.log",
    "apache_combined": "access.log",
    "aws_cloudtrail": "cloudtrail.json",
    "sysinternals_autoruns_csv": "autoruns.csv",
    "ftk_listing": "ftk_listing.csv",
    "cef": "cef.log",
    "leef": "leef.log",
}


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_builtin_fixture_identified(name):
    path = FIX / FIXTURES[name]
    lid = identify_log(path, None, False, PROFILES, NEUTRAL)
    assert (lid.profile, lid.status) == (name, "identified"), lid
    assert lid.score >= 0.80 and not lid.from_hint


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_fixture_timestamps_resolve_through_field_map(name):
    """Each profile's ts field map + ts_spec must parse the first sampled record."""
    p = PROFILES.by_name[name]
    path = FIX / FIXTURES[name]
    fmt = "text" if p.format == "regex" else p.format
    rec = read_sample(path, fmt, max_json_array_bytes=1 << 20)[0]
    fields = rec.fields
    if p.format == "regex":
        import re
        fields = re.match(p.line_regex, rec.fields["message"]).groupdict()
    v = map_value(p.fields["ts"], fields)
    assert v
    assert parse_ts(v, p.ts_spec, year_hint=2020).iso_utc is not None


def test_plain_csv_not_zscaler(tmp_path):
    f = tmp_path / "plain.csv"
    f.write_text("timestamp,user,url,status\n2020-09-18 04:17:00,alice,http://a.test/,200\n"
                 "2020-09-18 04:17:05,bob,http://b.test/,404\n", encoding="utf-8")
    lid = identify_log(f, None, False, PROFILES, "evidence/web/plain.csv")
    assert lid.status == "unknown"
    assert lid.profile == "generic_csv"
    assert not lid.profile.startswith("zscaler")


def test_unknown_jsonl_and_text_fall_back_to_generics(tmp_path):
    j = tmp_path / "x.jsonl"
    j.write_text('{"foo": 1, "bar": "a"}\n{"foo": 2, "bar": "b"}\n', encoding="utf-8")
    t = tmp_path / "x.txt"
    t.write_text("hello there\nthis is not a log we know\nnothing structured\n", encoding="utf-8")
    assert identify_log(j, None, False, PROFILES, "a/x.jsonl").profile == "generic_jsonl"
    lt = identify_log(t, None, False, PROFILES, "a/x.txt")
    assert (lt.profile, lt.status) == ("generic_text", "unknown")


def test_auth_log_prefers_linux_auth():
    res = score_file(FIX / "auth.log", None, False, PROFILES, NEUTRAL)
    top = {r.profile.name: r for r in res}
    assert top["syslog_rfc3164"].score == pytest.approx(top["linux_auth"].score)
    assert res[0].profile.name == "linux_auth"  # tie broken by specificity
    # and the plain syslog fixture is not claimed by linux_auth
    res2 = score_file(FIX / "syslog_3164.log", None, False, PROFILES, NEUTRAL)
    assert res2[0].profile.name == "syslog_rfc3164"
    assert {r.profile.name: r for r in res2}["linux_auth"].score < 0.8


def test_autoruns_utf16_identified_with_sparse_times(tmp_path):
    rows = ["Time,Entry Location,Entry,Enabled,Category,Profile,Description,Company,Image Path,Version,Launch String"]
    for i in range(60):
        t = f"9/18/2020 {1 + i % 11}:{i % 60:02d} AM" if i % 6 == 0 else ""
        rows.append(f"{t},HKLM\\Run,Entry{i},enabled,Logon,System-wide,d,c,c:\\x{i}.exe,1.0,c:\\x{i}.exe")
    f = tmp_path / "autorunsc-host1.csv"
    f.write_bytes(b"\xff\xfe" + ("\r\n".join(rows) + "\r\n").encode("utf-16-le"))
    res = score_file(f, "utf-16-le", False, PROFILES, "evidence/autorunsc-host1.csv")
    assert res[0].profile.name == "sysinternals_autoruns_csv"
    assert res[0].structure == 1.0 and res[0].ts == 1.0
    assert res[0].score >= 0.80
    lid = identify_log(f, "utf-16-le", False, PROFILES, "evidence/autorunsc-host1.csv")
    assert lid.status == "identified"


def test_path_hint_point_one():
    path = FIX / "access.log"
    base = score_file(path, None, False, PROFILES, NEUTRAL)[0]
    hinted = score_file(path, None, False, PROFILES, "Evidence\\NGINX\\site1\\access.log")[0]
    assert base.profile.name == hinted.profile.name == "apache_combined"
    assert (base.hint, hinted.hint) == (0, 1)
    assert hinted.score - base.score == pytest.approx(0.1)


def test_tentative_band(tmp_path):
    # structure matches but no timestamp parses: 0.7 * 1 + 0.2 * 0 = 0.70
    f = tmp_path / "x.csv"
    f.write_text("Transaction Time,User,Department,URL,Policy Action,Client IP\n"
                 "yesterday-ish,alice,Fin,http://a.test/,Allowed,10.0.0.5\n"
                 "tomorrow-ish,bob,IT,http://b.test/,Blocked,10.0.0.6\n", encoding="utf-8")
    lid = identify_log(f, None, False, PROFILES, NEUTRAL)
    assert (lid.profile, lid.status) == ("zscaler_zia_export_csv", "tentative")
    assert lid.score == pytest.approx(0.7)


def test_score_formula_exact(tmp_path):
    # 10 well-formed ZIA rows, 4 with unparseable times, path hint set
    rows = ["Transaction Time,User,Department,URL,Policy Action,Client IP"]
    for i in range(10):
        t = f"2020-09-18 04:17:{i:02d}" if i < 6 else "n/a"
        rows.append(f"{t},u{i},D,http://a.test/{i},Allowed,10.0.0.{i}")
    f = tmp_path / "zia.csv"
    f.write_text("\n".join(rows) + "\n", encoding="utf-8")
    r = {x.profile.name: x for x in score_file(f, None, False, PROFILES, "evidence/ZIA/zia.csv")}
    z = r["zscaler_zia_export_csv"]
    assert z.structure == 1.0
    assert z.ts == pytest.approx(0.6)
    assert z.hint == 1
    assert z.score == pytest.approx(0.7 * 1.0 + 0.2 * 0.6 + 0.1 * 1)


def test_structure_rate_counts_only_matching_lines(tmp_path):
    f = tmp_path / "access.log"
    good = '203.0.113.9 - - [18/Sep/2020:04:17:00 +0000] "GET / HTTP/1.1" 200 12 "-" "ua"'
    f.write_text("\n".join([good, "garbage line", good, "more garbage"]) + "\n", encoding="utf-8")
    z = {x.profile.name: x for x in score_file(f, None, False, PROFILES, NEUTRAL)}["apache_combined"]
    assert z.structure == pytest.approx(0.5)
    assert z.score == pytest.approx(0.7 * 0.5 + 0.2 * 1.0)


def test_hint_forces_profile(tmp_path):
    f = tmp_path / "weird.csv"
    f.write_text("a,b\n1,2\n", encoding="utf-8")
    hints = {"VENDOR\\weird": "zscaler_zia_export_csv", "weird": "cef"}
    lid = identify_log(f, None, False, PROFILES, "vendor/Weird/weird.csv", hints)
    assert (lid.profile, lid.score, lid.status, lid.from_hint) == ("zscaler_zia_export_csv", 1.0,
                                                                   "identified", True)
    # unknown profile name in a hint is ignored
    lid2 = identify_log(f, None, False, PROFILES, "weird.csv", {"weird": "no_such_profile"})
    assert not lid2.from_hint


def test_match_hint_rules():
    hints = {"Logs": "a", "logs/web": "b", "WEB": "c"}
    assert match_hint(hints, "Evidence\\LOGS\\Web\\x.log") == "b"  # longest, case/sep-insensitive
    assert match_hint(hints, "other/y.log") is None


def test_one_sample_read_per_format(monkeypatch):
    calls = []
    real = score_mod.read_sample

    def spy(path, fmt, **kw):
        calls.append(fmt)
        return real(path, fmt, **kw)

    monkeypatch.setattr(score_mod, "read_sample", spy)
    score_file(FIX / "zscaler_nss_web.csv", None, False, PROFILES, NEUTRAL)
    assert "csv" in calls and len(calls) == len(set(calls))  # many csv profiles, one csv read
    calls.clear()
    score_file(FIX / "auth.log", None, False, PROFILES, NEUTRAL)
    # regex profiles share the text sample; syslog is its own format
    assert calls.count("text") == 1 and calls.count("syslog") == 1 and len(calls) == len(set(calls))
    assert "regex" not in calls


def test_cache_reuses_and_invalidates(tmp_path, monkeypatch):
    f = tmp_path / "a.csv"
    shutil.copy(FIX / "zscaler_zia_export.csv", f)
    cache: dict = {}
    first = identify_log(f, None, False, PROFILES, "x/a.csv", cache=cache)
    assert cache and first.profile == "zscaler_zia_export_csv"
    monkeypatch.setattr(score_mod, "score_file", lambda *a, **k: pytest.fail("rescored"))
    assert identify_log(f, None, False, PROFILES, "x/a.csv", cache=cache) == first
    monkeypatch.undo()
    # JSON round trip (as stored on the manifest)
    cache2 = json.loads(json.dumps(cache))
    assert identify_log(f, None, False, PROFILES, "x/a.csv", cache=cache2) == first
    # changed content, changed profiles, changed path text all re-score
    calls = []
    real = score_mod.score_file
    monkeypatch.setattr(score_mod, "score_file", lambda *a, **k: (calls.append(1), real(*a, **k))[1])
    f.write_text("a,b\n1,2\n", encoding="utf-8")
    assert identify_log(f, None, False, PROFILES, "x/a.csv", cache=cache).status == "unknown"
    assert len(calls) == 1
    other = load_profiles()
    other.by_name["cef"].content_hash = "changed"
    other._fp = None
    identify_log(f, None, False, other, "x/a.csv", cache=cache)
    assert len(calls) == 2
    identify_log(f, None, False, other, "x/other/a.csv", cache=cache)
    assert len(calls) == 3


def test_manifest_persists_score_cache(tmp_path):
    from dfir.intake.manifest import Manifest
    m = Manifest([])
    identify_log(FIX / "cef.log", None, False, PROFILES, NEUTRAL, cache=m.log_ids)
    m.save(tmp_path / "m.json")
    assert Manifest.load(tmp_path / "m.json").log_ids == m.log_ids != {}


def _write_many(root: Path, n: int) -> None:
    kinds = ["crowdstrike_fdr.jsonl", "zscaler_nss_web.csv", "auth.log", "access.log",
             "pfirewall.log", "syslog_3164.log", "cef.log", "plain"]
    texts = {k: (FIX / k).read_text("utf-8") for k in kinds if k != "plain"}
    texts["plain"] = "just some notes\nnothing to see here\n"
    for i in range(n):
        k = kinds[i % len(kinds)]
        d = root / f"d{i % 50}"
        d.mkdir(exist_ok=True)
        (d / f"f{i}_{k}").write_text(texts[k], encoding="utf-8")


def test_5000_files_within_budget(tmp_path):
    _write_many(tmp_path, 5000)
    files = sorted(p for p in tmp_path.rglob("*") if p.is_file())
    assert len(files) == 5000
    cache: dict = {}
    t0 = time.perf_counter()
    first = {p: identify_log(p, None, False, PROFILES, str(p.relative_to(tmp_path)), cache=cache)
             for p in files}
    d1 = time.perf_counter() - t0
    assert d1 < 60, d1
    t0 = time.perf_counter()
    for p in files:
        assert identify_log(p, None, False, PROFILES, str(p.relative_to(tmp_path)), cache=cache) == first[p]
    d2 = time.perf_counter() - t0
    assert d2 < 5, d2
    by_suffix = {}
    for p, lid in first.items():
        by_suffix.setdefault(p.name.split("_", 1)[1], set()).add(lid.profile)
    assert by_suffix["crowdstrike_fdr.jsonl"] == {"crowdstrike_fdr"}
    assert by_suffix["plain"] == {"generic_text"}
    assert by_suffix["auth.log"] == {"linux_auth"}


def test_cache_key_includes_json_array_cap(tmp_path, monkeypatch):
    f = tmp_path / "ct.json"
    shutil.copy(FIX / "cloudtrail.json", f)
    cache: dict = {}
    big = identify_log(f, None, False, PROFILES, "x/ct.json", cache=cache)
    assert big.profile == "aws_cloudtrail"
    small = identify_log(f, None, False, PROFILES, "x/ct.json", cache=cache, max_json_array_bytes=10)
    assert small.profile != "aws_cloudtrail"  # too large for the cap: not served from the cache
