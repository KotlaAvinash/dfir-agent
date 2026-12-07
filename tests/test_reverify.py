"""Plan H2 task 1: end-of-run evidence re-verification, step input binding, custody anchor."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent / "pipeline"))
import fake_parsers  # noqa: E402,F401

from dfir import cli  # noqa: E402
from dfir.activity_export import read_activity  # noqa: E402
from dfir.cli import app  # noqa: E402
from dfir.custody import Custody, anchor, anchor_state, check_anchor  # noqa: E402
from dfir.intake.hashing import hash_files  # noqa: E402
from dfir.intake.manifest import EvidenceItem, Manifest  # noqa: E402
from dfir.reverify import bind_step_inputs, reverify_manifest  # noqa: E402
from test_cli_e2e import env, _router, _good_model, _run  # noqa: E402,F401


def _records(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def _item(tmp_path, name="a.bin", data=b"abc", **kw) -> EvidenceItem:
    p = tmp_path / name
    p.write_bytes(data)
    sha, md5 = hash_files([p])
    return EvidenceItem(evidence_id="E001", path=p, sha256=sha, md5=md5, **kw)


# ---- reverify_manifest ------------------------------------------------------------------
def test_reverify_match_and_mismatch(tmp_path):
    it = _item(tmp_path)
    assert [r.result for r in reverify_manifest(Manifest([it]))] == ["match"]
    it.path.write_bytes(b"changed")
    res = reverify_manifest(Manifest([it]))
    assert res[0].result == "mismatch" and res[0].found_sha256 != it.sha256


def test_reverify_segments_and_members_hashed_as_at_intake(tmp_path):
    a = tmp_path / "x.E01"
    b = tmp_path / "x.E02"
    a.write_bytes(b"AAA")
    b.write_bytes(b"BBB")
    sha, md5 = hash_files([a, b])
    seg = EvidenceItem(evidence_id="E001", path=a, segments=[b], sha256=sha, md5=md5)
    m2, m1 = tmp_path / "m2.log", tmp_path / "m1.log"
    m1.write_bytes(b"one")
    m2.write_bytes(b"two")
    msha, mmd5 = hash_files(sorted([m1, m2], key=str))  # the hash step hashes members in sorted order
    src = EvidenceItem(evidence_id="E002", path=tmp_path, members=[m2, m1], kind="log_source",
                       sha256=msha, md5=mmd5)
    assert [r.result for r in reverify_manifest(Manifest([seg, src]))] == ["match", "match"]
    b.write_bytes(b"BBX")
    m1.write_bytes(b"uno")
    assert [r.result for r in reverify_manifest(Manifest([seg, src]))] == ["mismatch", "mismatch"]


def test_reverify_skips_unhashed_and_merged_and_reports_unreadable(tmp_path):
    unhashed = EvidenceItem(evidence_id="E001", path=tmp_path / "n.bin")
    merged = _item(tmp_path, status="merged")
    gone = _item(tmp_path, name="gone.bin")
    gone.evidence_id = "E003"
    gone.path.unlink()
    res = {r.evidence_id: r.result for r in reverify_manifest(Manifest([unhashed, merged, gone]))}
    assert res == {"E001": "not hashed at intake", "E003": "unreadable"}


# ---- step_input_bound -------------------------------------------------------------------
def test_bind_step_inputs_appends_once(tmp_path):
    cp = tmp_path / "custody.log"
    c = Custody(cp)
    it = _item(tmp_path)
    c.record("parse", args=["s1", "p"], input_sha256="", evidence_id="E001", step="s1",
             started_utc="t0", finished_utc="t1")
    c.record("parse", args=["s2", "p"], input_sha256="", evidence_id="E009", step="s2")  # unknown item
    c.record("parse", args=["s3", "p"], input_sha256=it.sha256, evidence_id="E001", step="s3")
    before = cp.read_bytes()
    assert bind_step_inputs(c, Manifest([it])) == 1
    assert cp.read_bytes().startswith(before)  # append-only: nothing existing edited
    bound = [r for r in _records(cp) if r["action"] == "step_input_bound"]
    assert len(bound) == 1
    b = bound[0]
    assert b["step"] == "s1" and b["evidence_id"] == "E001"
    assert b["input_sha256"] == it.sha256 and b["md5"] == it.md5
    assert bind_step_inputs(c, Manifest([it])) == 0  # idempotent


def test_bind_skips_parse_records_from_before_the_evidence_changed(tmp_path):
    """An interrupted earlier run left a hash-less parse record; the evidence then changed and was
    hashed again. That record parsed the OLD content: it is never bound to the new hash."""
    cp = tmp_path / "custody.log"
    c = Custody(cp)
    it = _item(tmp_path)
    c.record("parse", args=["old", "p"], input_sha256="", evidence_id="E001", step="old",
             started_utc="t0", finished_utc="t1")  # run 1, interrupted before its hash
    c.record("evidence_changed", args=["E001", "a.bin"], evidence_id="E001")
    c.record("parse", args=["new", "p"], input_sha256="", evidence_id="E001", step="new",
             started_utc="t2", finished_utc="t3")  # run 2, finished before its hash step
    c.record("hash", args=["a.bin"], input_sha256=it.sha256, evidence_id="E001", sha256=it.sha256)
    assert bind_step_inputs(c, Manifest([it])) == 1
    assert [r["step"] for r in _records(cp) if r["action"] == "step_input_bound"] == ["new"]


def test_bind_skips_parse_records_hashed_under_an_older_hash(tmp_path):
    cp = tmp_path / "custody.log"
    c = Custody(cp)
    it = _item(tmp_path)
    c.record("parse", args=["old", "p"], input_sha256="", evidence_id="E001", step="old")
    c.record("hash", args=["a.bin"], input_sha256="f" * 64, evidence_id="E001", sha256="f" * 64)
    c.record("parse", args=["new", "p"], input_sha256="", evidence_id="E001", step="new")
    c.record("hash", args=["a.bin"], input_sha256=it.sha256, evidence_id="E001", sha256=it.sha256)
    assert bind_step_inputs(c, Manifest([it])) == 1
    assert [r["step"] for r in _records(cp) if r["action"] == "step_input_bound"] == ["new"]


def test_bind_only_reverified_items_and_says_what_it_bound_from(tmp_path):
    cp = tmp_path / "custody.log"
    c = Custody(cp)
    a = _item(tmp_path)
    b = _item(tmp_path, name="b.bin", data=b"xyz")
    b.evidence_id = "E002"
    for eid in ("E001", "E002"):
        c.record("parse", args=["s", "p"], input_sha256="", evidence_id=eid, step="s")
    # E002 changed during the run: its re-hash did not match, so nothing is bound to its hash
    assert bind_step_inputs(c, Manifest([a, b]), verified={"E001": "match", "E002": "mismatch"}) == 1
    bound = [r for r in _records(cp) if r["action"] == "step_input_bound"]
    assert [(r["evidence_id"], r["bound_from"]) for r in bound] == [("E001", "end-of-run re-hash match")]
    cp.unlink()
    c = Custody(cp)
    c.record("parse", args=["s", "p"], input_sha256="", evidence_id="E001", step="s")
    assert bind_step_inputs(c, Manifest([a])) == 1  # re-verification off: the manifest hash, said so
    assert [r["bound_from"] for r in _records(cp) if r["action"] == "step_input_bound"] == [
        "manifest hash (not re-verified)"]


# ---- anchor -----------------------------------------------------------------------------
def test_anchor_is_sha256_of_whole_file(tmp_path):
    cp = tmp_path / "custody.log"
    c = Custody(cp)
    c.record("a")
    c.record("b")
    assert anchor(cp) == hashlib.sha256(cp.read_bytes()).hexdigest()
    assert anchor_state(cp) == (anchor(cp), len(cp.read_bytes()))


def test_check_anchor_states(tmp_path):
    cp = tmp_path / "custody.log"
    c = Custody(cp)
    c.record("a")
    c.record("b")
    sha, n = anchor_state(cp)
    assert check_anchor(cp, sha, n).status == "match"
    c.record("c")
    grown = check_anchor(cp, sha, n)
    assert grown.status == "match" and grown.lines_after == 1


def test_anchor_catches_last_line_tamper(tmp_path):
    from dfir.custody import verify_custody
    cp = tmp_path / "custody.log"
    c = Custody(cp)
    c.record("a")
    c.record("report", outputs=["x"])
    sha, n = anchor_state(cp)
    raw = cp.read_bytes()
    cp.write_bytes(raw.replace(b'"x"', b'"y"'))  # tamper with the LAST line only
    assert verify_custody(cp).ok  # the chain alone cannot see it
    assert check_anchor(cp, sha, n).status == "mismatch"


def test_anchor_catches_truncation(tmp_path):
    cp = tmp_path / "custody.log"
    c = Custody(cp)
    c.record("a")
    c.record("b")
    sha, n = anchor_state(cp)
    cp.write_bytes(cp.read_bytes().split(b"\n")[0] + b"\n")
    assert check_anchor(cp, sha, n).status == "truncated"


# ---- end to end -------------------------------------------------------------------------
def _case(tmp_path):
    return tmp_path / "cases" / "t 1"


def _run_case(env, monkeypatch, *extra):
    tmp_path, ev, brief, cfg = env
    from dfir.pipeline import runner
    from dfir.pipeline.playbooks import Playbook, PlaybookStep
    monkeypatch.setattr(runner, "load_playbook", lambda name, **kw: Playbook(
        name, [PlaybookStep("ok", "ok_parser"), PlaybookStep("hash", "hash")]))  # hashed at the end of the pipeline
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    res = _run(cfg, "--case-dir", "cases/t 1", "--brief", str(brief), *extra, str(ev))
    assert res.exit_code == 0, res.output
    return res


def test_clean_run_reverifies_anchors_and_cli_passes(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _run_case(env, monkeypatch)
    case_dir = _case(tmp_path)
    cp = case_dir / "01_evidence" / "custody.log"
    recs = _records(cp)
    rv = [r for r in recs if r["action"] == "evidence_reverified"]
    assert rv and all(r["result"] == "match" for r in rv)
    acts = [r for r in read_activity(case_dir) if r.get("action") == "custody_anchor"]
    assert len(acts) == 1
    d = acts[0]["details"]
    assert d["sha256"] == anchor(cp) and d["bytes"] == cp.stat().st_size
    md = (case_dir / "07_reports" / "final" / "report.md").read_text(encoding="utf-8")
    assert "## Integrity" in md and "match" in md.split("## Integrity")[1]
    before = {p: p.read_bytes() for p in case_dir.rglob("*") if p.is_file()}
    res = CliRunner().invoke(app, ["verify-custody", "--case-dir", str(case_dir)])
    assert res.exit_code == 0, res.output
    assert "ok: True" in res.output and "chained: True" in res.output and "first_bad_line: None" in res.output
    assert "anchor: match" in res.output
    after = {p: p.read_bytes() for p in case_dir.rglob("*") if p.is_file()}
    assert before == after  # read-only


def test_cli_fails_on_last_line_tamper(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _run_case(env, monkeypatch)
    case_dir = _case(tmp_path)
    cp = case_dir / "01_evidence" / "custody.log"
    lines = cp.read_bytes().split(b"\n")
    last = lines[-2]
    lines[-2] = last.replace(b'"tool": "dfir"', b'"tool": "evil"') if b'"tool": "dfir"' in last else last + b" "
    cp.write_bytes(b"\n".join(lines))
    res = CliRunner().invoke(app, ["verify-custody", "--case-dir", str(case_dir)])
    assert res.exit_code == 1 and "anchor: MISMATCH" in res.output


def test_cli_reports_lines_after_anchor(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _run_case(env, monkeypatch)
    case_dir = _case(tmp_path)
    Custody(case_dir / "01_evidence" / "custody.log").record("later")
    res = CliRunner().invoke(app, ["verify-custody", "--case-dir", str(case_dir)])
    assert res.exit_code == 0 and "1 line(s) after last anchor" in res.output


def test_cli_chain_break_exit_1(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _run_case(env, monkeypatch)
    case_dir = _case(tmp_path)
    cp = case_dir / "01_evidence" / "custody.log"
    lines = cp.read_bytes().split(b"\n")
    lines[1] = lines[1].replace(b"intake", b"intakX")
    cp.write_bytes(b"\n".join(lines))
    res = CliRunner().invoke(app, ["verify-custody", "--case-dir", str(case_dir)])
    assert res.exit_code == 1 and "first_bad_line: " in res.output


def test_cli_no_anchor_is_reported_not_failed(tmp_path):
    case_dir = tmp_path / "old case"
    (case_dir / "01_evidence").mkdir(parents=True)
    (case_dir / "case.json").write_text("{}", encoding="utf-8")
    c = Custody(case_dir / "01_evidence" / "custody.log")
    c.record("a")
    c.record("b")
    res = CliRunner().invoke(app, ["verify-custody", "--case-dir", str(case_dir)])
    assert res.exit_code == 0 and "no anchor recorded" in res.output


def test_mismatch_when_evidence_changes_mid_run(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    real = cli.run_pipeline

    def tamper(*a, **k):
        out = real(*a, **k)
        ev.write_bytes(ev.read_bytes() + b"X")  # evidence changes after it was hashed
        return out

    monkeypatch.setattr(cli, "run_pipeline", tamper)
    _run_case(env, monkeypatch)
    case_dir = _case(tmp_path)
    rv = [r for r in _records(case_dir / "01_evidence" / "custody.log") if r["action"] == "evidence_reverified"]
    assert [r["result"] for r in rv] == ["mismatch"]
    assert rv[0]["expected_sha256"] != rv[0]["found_sha256"]
    md = (case_dir / "07_reports" / "final" / "report.md").read_text(encoding="utf-8")
    lim = md.split("## Limitations")[1].split("## Integrity")[0]
    assert "changed" in lim and "E001" in lim


def test_reverify_off_skips_and_says_why(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    with open(cfg / "settings.yaml", "a", encoding="utf-8") as fh:
        fh.write("reverify_evidence: off\n")
    _run_case(env, monkeypatch)
    case_dir = _case(tmp_path)
    recs = _records(case_dir / "01_evidence" / "custody.log")
    assert not [r for r in recs if r["action"] == "evidence_reverified"]
    ev_recs = [r for r in read_activity(case_dir) if r.get("action") == "verify_evidence"]
    assert ev_recs and "reverify_evidence: off" in json.dumps(ev_recs)


def test_every_step_input_bound_after_run(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    _run_case(env, monkeypatch)
    recs = _records(_case(tmp_path) / "01_evidence" / "custody.log")
    bound = {(r["evidence_id"], r["step"]) for r in recs if r["action"] == "step_input_bound"}
    # Whether a parse record lacks the input hash depends on timing (since plan H2 task 5 a step
    # with rows is recorded after its load, which in step-key order may follow the hash step):
    # every parse record either names its input hash or has been bound to it afterwards.
    assert [r for r in recs if r["action"] == "parse"]
    for r in recs:
        if r["action"] == "parse" and not r["input_sha256"]:
            assert (r["evidence_id"], r["step"]) in bound


def _anchors(case_dir):
    return [r for r in read_activity(case_dir) if r.get("action") == "custody_anchor"]


def test_aborted_run_still_records_one_anchor(env, monkeypatch):
    """Ctrl-C mid-run: the anchor is written on the way out (once), so verify-custody can check it."""
    tmp_path, ev, brief, cfg = env

    def ctrl_c(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "run_lead", ctrl_c)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code != 0
    case_dir = _case(tmp_path)
    cp = case_dir / "01_evidence" / "custody.log"
    acts = _anchors(case_dir)
    assert len(acts) == 1 and acts[0]["details"]["sha256"] == anchor(cp)
    assert acts[0]["phase"] == "system"  # reporting never began: no orphan reporting record
    res = CliRunner().invoke(app, ["verify-custody", "--case-dir", str(case_dir)])
    assert res.exit_code == 0 and "anchor: match" in res.output, res.output


def test_report_failure_anchors_once(env, monkeypatch):
    tmp_path, ev, brief, cfg = env

    def boom(*a, **k):
        raise RuntimeError("report broke")
    monkeypatch.setattr(cli, "write_report", boom)
    _router(monkeypatch, {"fake": lambda c: _good_model()})
    assert _run(cfg, "--case-dir", "cases/t 1", str(ev)).exit_code == 1
    assert len(_anchors(_case(tmp_path))) == 1


def test_log_anchor_never_raises_and_never_doubles(tmp_path):
    from dfir.activity import ActivityLog
    c = Custody(tmp_path / "custody.log")
    c.record("a")
    act = ActivityLog(tmp_path, "r1")
    cli._log_anchor(c, act)
    cli._log_anchor(c, act)  # same custody state: not written again
    assert len(_anchors(tmp_path)) == 1
    c.record("b")
    cli._log_anchor(c, act)  # custody grew: a new anchor
    assert len(_anchors(tmp_path)) == 2
    cli._log_anchor(Custody(tmp_path / "missing" / "x.log"), None)  # never raises


def test_custody_only_events_use_the_custody_event_kind(env, monkeypatch):
    tmp_path, ev, brief, cfg = env
    monkeypatch.setattr(cli, "bind_step_inputs", lambda *a, **k: 2)
    _run_case(env, monkeypatch)
    recs = [r for r in read_activity(_case(tmp_path)) if r.get("action") == "step_input_bound"]
    assert recs and all(r["kind"] == "custody_event" and not r.get("outputs") for r in recs)


def test_reverify_setting_validated(tmp_path):
    from dfir.settings import load_settings
    (tmp_path / "config").mkdir()
    f = tmp_path / "config/settings.yaml"
    f.write_text("workers: 1\n")
    assert load_settings(f).reverify_evidence == "auto"
    f.write_text("workers: 1\nreverify_evidence: off\n")
    assert load_settings(f).reverify_evidence == "off"
    f.write_text("workers: 1\nreverify_evidence: maybe\n")
    with pytest.raises(ValueError, match="reverify_evidence"):
        load_settings(f)
