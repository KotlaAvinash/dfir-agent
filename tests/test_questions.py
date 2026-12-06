"""Task 7: analyst questions (raise rules, caps, QUESTIONS.md, answers, live pickup)."""
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "pipeline"))  # spawned workers inherit sys.path
import fake_parsers  # noqa: E402,F401  (registers answer_hook)

from dfir import questions as Q  # noqa: E402
from dfir.case import Case  # noqa: E402
from dfir.export.readme import write_case_readme  # noqa: E402
from dfir.intake.log_sources import Hints, apply_log_sources  # noqa: E402
from dfir.intake.manifest import EvidenceItem, Manifest, build_manifest  # noqa: E402
from dfir.logs.profiles import load_profiles  # noqa: E402
from dfir.pipeline import runner  # noqa: E402
from dfir.pipeline.playbooks import Playbook, PlaybookStep  # noqa: E402
from dfir.pipeline.runner import run_pipeline  # noqa: E402
from dfir.settings import Settings  # noqa: E402
from dfir.store.schema import open_store  # noqa: E402

FIX = Path(__file__).parent / "fixtures" / "logs"
PROFILES = load_profiles()


def _settings(**kw) -> Settings:
    return Settings(workers=1, tools={}, step_timeout_s=60, **kw)


def _case(tmp_path) -> Case:
    return Case.open(tmp_path / "cases", "C1")


def _src(eid="E001", label="L001_x", folder: Path | None = None, **kw) -> EvidenceItem:
    folder = folder or Path("C:/nowhere")
    d = dict(evidence_id=eid, path=folder, kind="log_source", label=label, log_type="zscaler_nss_web_csv",
             log_status="identified", log_score=0.95, playbook="log_source", host="WS01", log_tz="UTC",
             source_key=f"{label}|x", members=[])
    d.update(kw)
    return EvidenceItem(**d)


def _raise(tmp_path, items, **skw):
    case = _case(tmp_path)
    m = Manifest(list(items))
    new = Q.raise_questions(case, m, _settings(**skw), PROFILES)
    return case, m, new


def _kinds(qs):
    return sorted((q["evidence_id"], q["kind"]) for q in qs if q["kind"] != "summary")


def test_unknown_source_raises_log_type(tmp_path):
    f = tmp_path / "ev" / "odd.log"
    f.parent.mkdir()
    f.write_text("hello world 1\nsecond line\nthird\nfourth\nfifth\nsixth\n", encoding="utf-8")
    it = _src(log_type="generic_text", log_status="unknown", log_score=0.61, folder=f.parent,
              members=[f], log_runner_up="zscaler_nss_web_csv", log_runner_up_score=0.42)
    case, m, new = _raise(tmp_path, [it])
    q = next(x for x in new if x["kind"] == "log_type")
    assert q["id"] == "Q1" and q["evidence_id"] == "E001" and q["label"] == "L001_x"
    assert q["status"] == "open" and q["applied"] is False and q["answer"] is None
    assert len(q["samples"]) == 5 and all(len(s) <= 200 for s in q["samples"])
    assert q["samples"][0] == "hello world 1"
    assert q["guesses"] == [{"profile": "zscaler_nss_web_csv", "score": 0.42}]
    assert "could not be identified" in q["text"] and "L001_x" in q["text"]
    state = json.loads((case.state_dir / "questions.json").read_text(encoding="utf-8"))
    assert state["questions"][0]["id"] == "Q1"


def test_tentative_source_raises_confirm_log_type(tmp_path):
    it = _src(log_status="tentative", log_score=0.7, log_runner_up="generic_csv", log_runner_up_score=0.5)
    case, m, new = _raise(tmp_path, [it])
    assert _kinds(new) == [("E001", "confirm_log_type")]
    assert new[0]["guesses"][0] == {"profile": "zscaler_nss_web_csv", "score": 0.7}


def test_naive_ts_without_tz_raises_timezone(tmp_path):
    it = _src(log_tz=None)
    case, m, new = _raise(tmp_path, [it])
    assert _kinds(new) == [("E001", "timezone")]
    it2 = _src(eid="E002", label="L002_y", log_naive_ts=True, log_tz="+01:00")
    case, m, new = _raise(tmp_path / "b", [it2])  # a tz from an answer or hint: no question
    assert new == []


def test_yearless_profile_raises_year(tmp_path):
    it = _src(log_type="syslog_rfc3164")
    case, m, new = _raise(tmp_path, [it])
    assert _kinds(new) == [("E001", "year")]
    it2 = _src(log_type="syslog_rfc3164", log_year=2019, log_tz="UTC")
    case, m, new = _raise(tmp_path / "b", [it2])
    assert new == []


def test_hostless_source_raises_host(tmp_path):
    it = _src(host=None, log_type="generic_text", log_status="identified")
    case, m, new = _raise(tmp_path, [it])
    assert _kinds(new) == [("E001", "host")]
    # profiles whose rows carry the host (zscaler maps devicehostname) are not asked
    case, m, new = _raise(tmp_path / "b", [_src(host=None)])
    assert new == []


def test_failed_archive_raises_archive(tmp_path):
    a = EvidenceItem("E005", tmp_path / "pkg.zip", kind="archive", label="X005_pkg", status="unsupported",
                     notes=["archive not unpacked: password required"])
    case, m, new = _raise(tmp_path, [a])
    assert _kinds(new) == [("E005", "archive")]
    assert "password required" in new[0]["text"]
    ok = EvidenceItem("E006", tmp_path / "ok.zip", kind="archive", label="X006_ok", status="unsupported",
                      notes=["unpacked 3 file(s) to 02_extracted/X006_ok"])
    case, m, new = _raise(tmp_path / "b", [ok])
    assert new == []


def test_no_duplicate_questions_on_rerun(tmp_path):
    it = _src(host=None, log_type="generic_text", log_status="unknown", log_naive_ts=True)
    case, m, new = _raise(tmp_path, [it])
    assert len(new) >= 2
    again = Q.raise_questions(case, m, _settings(), PROFILES)
    assert again == []
    ids = [q["id"] for q in Q.load_state(case)["questions"]]
    assert len(ids) == len(set(ids))


def test_ids_stable_and_never_reused(tmp_path):
    case, m, new = _raise(tmp_path, [_src(host=None, log_type="generic_text", log_status="identified")])
    assert [q["id"] for q in new] == ["Q1"]
    state = Q.load_state(case)
    state["questions"][0]["status"] = "answered"
    Q._save(case, state)
    m.items.append(_src(eid="E002", label="L002_y", host=None, log_type="generic_text",
                        log_status="identified"))
    new2 = Q.raise_questions(case, m, _settings(), PROFILES)
    assert [q["id"] for q in new2] == ["Q2"]


def test_question_cap_rolls_up(tmp_path):
    items = [_src(eid=f"E{i:03d}", label=f"L{i:03d}_s", host=None, log_type="generic_text",
                  log_status="identified") for i in range(1, 8)]
    case, m, new = _raise(tmp_path, items, max_open_questions=3)
    qs = Q.load_state(case)["questions"]
    real = [q for q in qs if q["kind"] != "summary"]
    assert len(real) == 7  # every one stays answerable by id
    shown = [q for q in real if not q.get("rolled_up")]
    assert len(shown) == 3
    (summary,) = [q for q in qs if q["kind"] == "summary"]
    assert summary["status"] == "open"
    assert all(q["id"] in summary["text"] for q in real if q.get("rolled_up"))
    md = case.questions_path.read_text(encoding="utf-8")
    assert md.count("\n## ") <= 4 and "Q7" in md


def test_questions_md_written_and_removed(tmp_path):
    it = _src(host=None, log_type="generic_text", log_status="unknown", log_naive_ts=True)
    case, m, new = _raise(tmp_path, [it])
    md = case.questions_path.read_text(encoding="utf-8")
    assert "Q1" in md and "L001_x" in md and "dfir answer" in md
    state = Q.load_state(case)
    for q in state["questions"]:
        q["status"] = "answered"
    Q._save(case, state)
    assert Q.write_questions_md(case) is None
    assert not case.questions_path.exists()


def test_readme_lists_open_questions(tmp_path):
    it = _src(host=None, log_type="generic_text", log_status="identified")
    case, m, new = _raise(tmp_path, [it])
    write_case_readme(case, m, {})
    text = case.readme_path.read_text(encoding="utf-8")
    assert "Q1" in text and "L001_x" in text and "QUESTIONS.md" in text
    state = Q.load_state(case)
    state["questions"][0]["status"] = "answered"
    Q._save(case, state)
    write_case_readme(case, m, {})
    assert "None" in case.readme_path.read_text(encoding="utf-8").split("## Open questions")[1]


# ---- answers ----------------------------------------------------------------------------------


def _intake(ev: Path, tmp_path, hints=None):
    m = build_manifest([ev])
    apply_log_sources(m, [ev], PROFILES, hints or Hints(), None)
    for i, it in enumerate(m.items, 1):
        it.label = it.label or f"L{i:03d}_x"
    return m


def _qid(case, kind):
    return next(q["id"] for q in Q.load_state(case)["questions"] if q["kind"] == kind)


def test_answer_free_text_rescored_as_path_hint(tmp_path):
    # apache structure matches but no timestamp parses: 0.70, tentative; "nginx" adds the path hint
    ev = tmp_path / "ev"
    (ev / "web").mkdir(parents=True)
    line = '203.0.113.9 - - [18/Foo/2020:04:17:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "ua"\n'
    (ev / "web" / "x.dat").write_text(line * 12, encoding="utf-8")
    m = _intake(ev, tmp_path)
    (it,) = [i for i in m.items if i.source_key]
    assert it.log_type == "apache_combined" and it.log_status == "tentative"
    case = _case(tmp_path)
    Q.raise_questions(case, m, _settings(), PROFILES)
    qid = _qid(case, "confirm_log_type")
    Q.record_answer(case, qid, "/var/log/nginx", PROFILES)
    applied = Q.apply_answers(case, m, _settings(), PROFILES)
    assert it.log_status == "identified" and it.log_type == "apache_combined"
    assert it.answered["log_type"] == "apache_combined" and it.answered["log_type_text"] == "/var/log/nginx"
    assert applied == []  # same profile as the tentative winner: nothing to re-parse
    Q.mark_applied(case, m)
    q = next(x for x in Q.load_state(case)["questions"] if x["id"] == qid)
    assert q["status"] == "answered" and q["applied"] is True and q["answered_utc"]


def test_answer_free_text_not_identified_sets_title(tmp_path):
    f = tmp_path / "ev" / "x" / "odd.log"
    f.parent.mkdir(parents=True)
    f.write_text("".join(f"free text {i}\n" for i in range(8)), encoding="utf-8")
    m = _intake(f.parent.parent, tmp_path)
    (it,) = [i for i in m.items if i.source_key]
    assert it.log_status == "unknown"
    case = _case(tmp_path)
    Q.raise_questions(case, m, _settings(), PROFILES)
    Q.record_answer(case, _qid(case, "log_type"), "Palo Alto traffic log", PROFILES)
    Q.apply_answers(case, m, _settings(), PROFILES)
    assert it.log_type == "generic_text" and it.answered["title"] == "Palo Alto traffic log"
    assert it.title == "Palo Alto traffic log"
    kinds = [q["kind"] for q in Q.load_state(case)["questions"] if q["status"] == "open"]
    assert "log_type" not in kinds  # answered: not asked again


def test_confirm_yes_keeps_profile(tmp_path):
    it = _src(log_status="tentative", log_score=0.7)
    case, m, new = _raise(tmp_path, [it])
    Q.record_answer(case, "Q1", "yes", PROFILES)
    assert Q.apply_answers(case, m, _settings(), PROFILES) == []  # nothing to re-parse
    assert it.log_status == "identified" and it.answered["confirm_log_type"] == "yes"


def _two(tmp_path):
    a = _src(log_type="syslog_rfc3164", log_tz=None)  # naive, year-less
    b = _src(eid="E002", label="L002_y", host=None, log_type="generic_text", log_status="identified")
    return _raise(tmp_path, [a, b]) + (a, b)


def test_answer_values_validated(tmp_path):
    case, m, new, a, b = _two(tmp_path)
    by = {(q["evidence_id"], q["kind"]): q["id"] for q in new}
    for key, bad in ((("E001", "timezone"), "Mars/Base"), (("E001", "year"), "1800"),
                     (("E001", "year"), "soon"), (("E002", "host"), "  ")):
        with pytest.raises(Q.AnswerError):
            Q.record_answer(case, by[key], bad, PROFILES)
    with pytest.raises(Q.AnswerError):
        Q.record_answer(case, "Q99", "x", PROFILES)
    Q.record_answer(case, by[("E001", "timezone")], "+05:30", PROFILES)
    Q.record_answer(case, by[("E001", "year")], "2019", PROFILES)
    Q.record_answer(case, by[("E002", "host")], "WS01", PROFILES)
    with pytest.raises(Q.AnswerError):  # --tz on a non-timezone question
        Q.record_answer(case, by[("E002", "host")], "+01:00", PROFILES, tz_alias=True)


def test_apply_tz_year_host_marks_changed_once(tmp_path):
    case, m, new, a, b = _two(tmp_path)
    by = {(q["evidence_id"], q["kind"]): q["id"] for q in new}
    Q.record_answer(case, by[("E001", "timezone")], "+05:30", PROFILES)
    Q.record_answer(case, by[("E001", "year")], "2019", PROFILES)
    Q.record_answer(case, by[("E002", "host")], "WS01", PROFILES)
    applied = Q.apply_answers(case, m, _settings(), PROFILES)
    assert sorted(x.evidence_id for x in applied) == ["E001", "E002"]  # each item once
    assert (a.log_tz, a.log_year, b.host) == ("+05:30", 2019, "WS01")
    assert a.answered == {"timezone": "+05:30", "year": "2019"} and b.answered == {"host": "WS01"}
    assert Q.apply_answers(case, m, _settings(), PROFILES) == []
    Q.mark_applied(case, m)
    assert all(q["applied"] for q in Q.load_state(case)["questions"])


def test_archive_password_never_in_state(tmp_path):
    a = EvidenceItem("E005", tmp_path / "pkg.zip", kind="archive", label="X005_pkg", status="unsupported",
                     notes=["archive not unpacked: password required"])
    case, m, new = _raise(tmp_path, [a])
    Q.record_answer(case, "Q1", "s3cr3t-PW", PROFILES)
    state_text = (case.state_dir / "questions.json").read_text(encoding="utf-8")
    assert "s3cr3t-PW" not in state_text
    assert Q.load_secrets(case) == {"E005": "s3cr3t-PW"}
    Q.consume_secrets(case)
    assert Q.load_secrets(case) == {} and not any((case.state_dir / "secrets").glob("*"))
    q = Q.load_state(case)["questions"][0]
    assert q["status"] == "answered" and q["applied"] is True and "s3cr3t-PW" not in json.dumps(q)
    # the archive fails again (wrong password): the same question reopens, id unchanged
    a.notes = ["archive not unpacked: password not accepted"]
    again = Q.raise_questions(case, m, _settings(), PROFILES)
    q = Q.load_state(case)["questions"][0]
    assert q["id"] == "Q1" and q["status"] == "open" and "not accepted" in q["text"] and again == []


def test_redact():
    assert Q.redact("failed with s3cr3t here", ["s3cr3t"]) == "failed with [redacted] here"
    assert Q.redact("nothing", []) == "nothing"


# ---- live pickup ------------------------------------------------------------------------------


def test_live_answer_picked_up_mid_run(tmp_path, monkeypatch):
    case = _case(tmp_path)
    folder = tmp_path / "logs" / "zs"
    folder.mkdir(parents=True)
    f = folder / "web.csv"
    shutil.copy(FIX / "zscaler_nss_web.csv", f)
    item = EvidenceItem("E001", folder, kind="log_source", members=[f], playbook="log_source",
                        log_type="zscaler_nss_web_csv", log_status="identified", label="L001_zs",
                        source_key="zs|zscaler_nss_web_csv", host="WS01", log_naive_ts=True)
    manifest = Manifest([item])
    manifest.save(case.manifest_path)
    settings = _settings(log_profiles_dir=tmp_path / "profiles")
    Q.raise_questions(case, manifest, settings, PROFILES)
    assert _qid(case, "timezone") == "Q1"
    monkeypatch.setattr(runner, "load_playbook", lambda name, **kw: Playbook(name, [
        PlaybookStep("hash", "hash", timeout_s=None),
        PlaybookStep("log_parse", "log_parse", ["hash"]),
        PlaybookStep("hook", "answer_hook", ["log_parse"])]))
    monkeypatch.setenv("DFIR_TEST_ANSWER", "Q1=+05:30")  # the hook step answers while the run is on
    con = open_store(case.db_path)
    try:
        watcher = Q.AnswerWatcher(case, manifest, settings)
        recs = run_pipeline(case, manifest, settings, con, answers=watcher)
        assert {r.step_id: r.status for r in recs} == {"hash": "done", "log_parse": "done", "hook": "done"}
        assert all("antivirus" not in n for r in recs for n in r.notes)  # requeued step: no false removal
        assert runner.recheck_outputs(recs) == []
        rows = con.execute("SELECT ts_utc, ts_source_tz FROM events ORDER BY id").fetchall()
    finally:
        con.close()
    assert len(rows) == 3  # re-parsed in the same run, not appended
    assert {r[1] for r in rows} == {"+05:30"} and str(rows[0][0]).startswith("2020-09-17 22:47")
    assert item.log_tz == "+05:30" and item.answered["timezone"] == "+05:30"
    q = Q.load_state(case)["questions"][0]
    assert q["status"] == "answered" and q["applied"] is True
    saved = json.loads(case.manifest_path.read_text(encoding="utf-8"))["items"][0]
    assert saved["log_tz"] == "+05:30"


def test_no_answers_changes_nothing_in_runner(tmp_path, monkeypatch):
    case = _case(tmp_path)
    folder = tmp_path / "logs" / "zs"
    folder.mkdir(parents=True)
    f = folder / "web.csv"
    shutil.copy(FIX / "zscaler_nss_web.csv", f)
    item = EvidenceItem("E001", folder, kind="log_source", members=[f], playbook="log_source",
                        log_type="zscaler_nss_web_csv", log_status="identified", label="L001_zs",
                        source_key="zs|zscaler_nss_web_csv", host="WS01")
    manifest = Manifest([item])
    con = open_store(case.db_path)
    try:
        recs = run_pipeline(case, manifest, _settings(), con,
                            answers=Q.AnswerWatcher(case, manifest, _settings()))
        assert {r.step_id: r.status for r in recs} == {"hash": "done", "log_parse": "done"}
        assert con.execute("SELECT count(*) FROM events").fetchone()[0] == 3
    finally:
        con.close()


def test_answer_before_run_picked_up_by_first_poll(tmp_path):
    case, m, new = _raise(tmp_path, [_src(log_tz=None)])
    Q.record_answer(case, "Q1", "+05:30", PROFILES)  # answered during the hash stage
    watcher = Q.AnswerWatcher(case, m, _settings())  # created after the answer
    assert watcher.poll() == ["E001"]
    assert m.items[0].log_tz == "+05:30"
    assert Q.load_state(case)["questions"][0]["applied"] is True


def test_crash_between_apply_and_manifest_save_reapplies(tmp_path):
    case, m, new = _raise(tmp_path, [_src(log_tz=None)])
    Q.record_answer(case, "Q1", "+05:30", PROFILES)
    Q.apply_answers(case, m, _settings(), PROFILES)  # then the process dies: no save, no mark
    assert Q.load_state(case)["questions"][0]["applied"] is False
    fresh = Manifest([_src(log_tz=None)])  # the manifest as it is on disk: without the answer
    again = Q.apply_answers(case, fresh, _settings(), PROFILES)
    assert [a.evidence_id for a in again] == ["E001"] and fresh.items[0].log_tz == "+05:30"
    # applied: true written by an older run but the answer missing from the item: re-applied too
    state = Q.load_state(case)
    state["questions"][0]["applied"] = True
    Q._save(case, state)
    fresh2 = Manifest([_src(log_tz=None)])
    assert Q.apply_answers(case, fresh2, _settings(), PROFILES) and fresh2.items[0].log_tz == "+05:30"


def test_failed_manifest_save_keeps_answer_unapplied(tmp_path):
    case, m, new = _raise(tmp_path, [_src(log_tz=None)])
    Q.record_answer(case, "Q1", "+05:30", PROFILES)
    errs = []
    w = Q.AnswerWatcher(case, m, _settings(), on_error=errs.append)
    m.save = lambda p: (_ for _ in ()).throw(OSError("disk full"))
    w.poll()
    assert errs and "disk full" in errs[0]
    assert Q.load_state(case)["questions"][0]["applied"] is False


def test_orphan_secret_files_deleted(tmp_path):
    a = EvidenceItem("E005", tmp_path / "pkg.zip", kind="archive", label="X005_pkg", status="unsupported",
                     notes=["archive not unpacked: password required"])
    case, m, new = _raise(tmp_path, [a])
    sd = case.state_dir / "secrets"
    sd.mkdir()
    (sd / "Q99").write_text("old", encoding="utf-8")  # unknown question
    Q.record_answer(case, "Q1", "pw1", PROFILES)
    assert Q.load_secrets(case) == {"E005": "pw1"} and not (sd / "Q99").exists()


def test_failed_manifest_save_is_retried_before_marking_applied(tmp_path):
    case, m, new = _raise(tmp_path, [_src(log_tz=None)])
    Q.record_answer(case, "Q1", "+05:30", PROFILES)
    errs = []
    w = Q.AnswerWatcher(case, m, _settings(), on_error=errs.append)
    real = m.save
    saves = []

    def flaky(p):
        saves.append(p)
        if len(saves) == 1:
            raise OSError("disk full")
        real(p)

    m.save = flaky
    assert w.poll() == ["E001"]  # applied in memory, save failed
    assert Q.load_state(case)["questions"][0]["applied"] is False
    w.poll()  # nothing new in questions.json, but the save is retried
    assert len(saves) == 2
    assert Q.load_state(case)["questions"][0]["applied"] is True
    assert Manifest.load(case.manifest_path).items[0].log_tz == "+05:30"
    w.poll()
    assert len(saves) == 2  # saved: no more retries
