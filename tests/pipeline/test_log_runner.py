"""Task 6: log_parse / evtx_parse through the real runner and playbooks."""
import json
import shutil
from pathlib import Path

import pytest

from dfir.case import Case
from dfir.export.parsed import export_parsed, export_timeline
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.pipeline.runner import run_pipeline
from dfir.settings import Settings
from dfir.store.schema import open_store

FIX = Path(__file__).parents[1] / "fixtures" / "logs"
_PROFILE_DATA = Path(__file__).parents[2] / "src" / "dfir" / "logs" / "profile_data"


@pytest.fixture
def env(tmp_path):
    case = Case.open(tmp_path / "case", "C1")
    folder = tmp_path / "logs" / "zscaler"
    folder.mkdir(parents=True)
    f = folder / "web.csv"
    shutil.copy(FIX / "zscaler_nss_web.csv", f)
    item = EvidenceItem("E001", folder, kind="log_source", members=[f], playbook="log_source",
                        log_type="zscaler_nss_web_csv", log_status="identified", label="L001_zs",
                        source_key="zscaler|zscaler_nss_web_csv")
    manifest = Manifest([item])
    manifest.save(case.manifest_path)
    settings = Settings(workers=1, tools={}, step_timeout_s=60, log_profiles_dir=tmp_path / "profiles")
    con = open_store(case.db_path)
    yield case, manifest, item, settings, con, tmp_path
    con.close()


def _rows(con):
    return con.execute("SELECT host, ts_utc, ts_source_tz, artifact, category, family, raw_ref "
                       "FROM events ORDER BY id").fetchall()


def _steps(recs):
    return {r.step_id: r.status for r in recs}


def test_log_source_end_to_end_into_events(env):
    case, manifest, item, settings, con, tmp_path = env
    recs = run_pipeline(case, manifest, settings, con)
    assert _steps(recs) == {"hash": "done", "log_parse": "done"}
    rows = _rows(con)
    assert len(rows) == 3
    host, ts, tz, art, cat, fam, ref = rows[0]
    assert host == "DESKTOP-TEST01" and art == "zscaler_nss_web_csv"
    assert (cat, fam) == ("proxy", "proxy") and tz == "assumed UTC"
    assert str(ts).startswith("2020-09-18 04:17:00")
    assert ref == "E001:zscaler_nss_web_csv:web.csv#2"
    # a second run reuses both steps and adds no rows
    recs2 = run_pipeline(case, manifest, settings, con)
    assert _steps(recs2) == {"hash": "done", "log_parse": "done"}
    assert len(_rows(con)) == 3


def _log_parse_ran(case) -> str:
    return json.loads((case.state_dir / "steps.json").read_text(encoding="utf-8"))["E001"]["log_parse"]["key"]


def test_tz_change_reparses(env):
    case, manifest, item, settings, con, tmp_path = env
    run_pipeline(case, manifest, settings, con)
    k1 = _log_parse_ran(case)
    item.log_tz = "Asia/Kolkata"  # UTC+5:30
    manifest.save(case.manifest_path)
    run_pipeline(case, manifest, settings, con)
    rows = _rows(con)
    assert len(rows) == 3 and rows[0][2] == "Asia/Kolkata"
    assert str(rows[0][1]).startswith("2020-09-17 22:47:00")
    assert _log_parse_ran(case) != k1


def test_year_change_reparses_syslog(tmp_path):
    case = Case.open(tmp_path / "case", "C1")
    f = tmp_path / "logs" / "sys" / "messages"
    f.parent.mkdir(parents=True)
    shutil.copy(FIX / "syslog_3164.log", f)
    item = EvidenceItem("E001", f.parent, kind="log_source", members=[f], playbook="log_source",
                        log_type="syslog_rfc3164", log_year=2019, label="L001_sys")
    manifest = Manifest([item])
    manifest.save(case.manifest_path)
    settings = Settings(workers=1, tools={}, step_timeout_s=60)
    con = open_store(case.db_path)
    try:
        run_pipeline(case, manifest, settings, con)
        assert str(_rows(con)[0][1]).startswith("2019-09-18")
        item.log_year = 2021
        run_pipeline(case, manifest, settings, con)
        assert str(_rows(con)[0][1]).startswith("2021-09-18")
        n = len([l for l in (FIX / "syslog_3164.log").read_text(encoding="utf-8").splitlines() if l.strip()])
        assert len(_rows(con)) == n  # re-parsed, not appended
    finally:
        con.close()


def test_profile_edit_reparses(env):
    case, manifest, item, settings, con, tmp_path = env
    prof_dir = tmp_path / "profiles"
    prof_dir.mkdir()
    text = (_PROFILE_DATA / "zscaler_nss_web_csv.yaml").read_text(encoding="utf-8")
    (prof_dir / "zs.yaml").write_text(text, encoding="utf-8")
    run_pipeline(case, manifest, settings, con)
    assert _rows(con)[0][0] == "DESKTOP-TEST01"
    k1 = _log_parse_ran(case)
    # unchanged profile: step reused
    run_pipeline(case, manifest, settings, con)
    assert _log_parse_ran(case) == k1
    # edit the profile (content_hash changes): the step re-runs and the new mapping applies
    (prof_dir / "zs.yaml").write_text(text.replace("host: devicehostname", "host: dept"), encoding="utf-8")
    recs = run_pipeline(case, manifest, settings, con)
    assert _steps(recs)["log_parse"] == "done"
    assert _rows(con)[0][0] == "FINANCE"  # hosts are stored upper case (Plan H2 M1)
    assert _log_parse_ran(case) != k1 and len(_rows(con)) == 3


def test_null_ts_rows_in_parsed_not_timeline(env):
    case, manifest, item, settings, con, tmp_path = env
    f = item.members[0]
    lines = f.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace("Fri Sep 18 04:17:00 2020", "garbled")
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    run_pipeline(case, manifest, settings, con)
    assert con.execute("SELECT count(*) FROM events WHERE ts_utc IS NULL").fetchone()[0] == 1
    export_parsed(con, case, manifest, settings)
    export_timeline(con, case, manifest)
    parsed = list((case.parsed_dir / "L001_zs" / "proxy").glob("*.csv"))
    assert len(parsed) == 1
    assert len(parsed[0].read_text(encoding="utf-8-sig").splitlines()) == 1 + 3  # header + all rows
    tl = (case.timeline_dir / "super-timeline.csv").read_text(encoding="utf-8-sig").splitlines()
    assert len(tl) == 1 + 2  # the unparsed-time row is not in the timeline


def test_null_ts_note_in_case_readme():
    from dfir.export.readme import _WHERE
    text = " ".join(f"{a} {b}" for a, b in _WHERE)
    assert "without a timestamp" in text


def test_parsers_registered():
    from dfir.pipeline.base import get_parser
    import dfir.parsers  # noqa: F401
    assert get_parser("evtx_parse").name == "evtx_parse" and get_parser("log_parse").name == "log_parse"


def test_resume_key_ignores_irrelevant_tz_and_year(env):
    case, manifest, item, settings, con, tmp_path = env
    run_pipeline(case, manifest, settings, con)
    k1 = _log_parse_ran(case)
    item.log_year = 2021  # zscaler timestamps carry a year: irrelevant
    run_pipeline(case, manifest, settings, con)
    assert _log_parse_ran(case) == k1
    item.log_tz = "+02:00"  # naive timestamps: relevant
    run_pipeline(case, manifest, settings, con)
    assert _log_parse_ran(case) != k1
