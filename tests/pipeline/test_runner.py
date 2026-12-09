import hashlib
import json
import time

import pytest

import fake_parsers  # noqa: F401  (registers test parsers)
from dfir.case import Case
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.pipeline import runner
from dfir.pipeline.base import get_parser
from dfir.pipeline.playbooks import load_playbook
from dfir.pipeline.runner import run_pipeline
from dfir.settings import Settings
from dfir.store.schema import open_store


def _write_pb(d, name, steps):
    lines = [f"name: {name}", "steps:"]
    for sid, parser, needs in steps:
        lines += [f"  - id: {sid}", f"    parser: {parser}", f"    needs: [{', '.join(needs)}]"]
    (d / f"{name}.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture
def env(tmp_path, monkeypatch):
    pbdir = tmp_path / "pb"
    pbdir.mkdir()
    real = load_playbook
    monkeypatch.setattr(runner, "load_playbook", lambda n, **kw: real(n, dirs=[pbdir], **kw))
    case = Case.open(tmp_path / "cases with space", "C1")
    ev = tmp_path / "ev dir" / "disk.dd"
    ev.parent.mkdir()
    ev.write_bytes(b"hello evidence")
    item = EvidenceItem("E001", ev, playbook="t", size=ev.stat().st_size)
    manifest = Manifest([item])
    manifest.save(case.manifest_path)
    settings = Settings(workers=2, tools={}, step_timeout_s=60)
    con = open_store(case.db_path)
    return case, manifest, settings, con, pbdir, ev


def _count(con):
    return con.execute("select count(*) from events").fetchone()[0]


def test_failed_step_does_not_stop_others(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("ok", "ok_parser", []), ("boom", "boom_parser", []),
                           ("after_boom", "after_parser", ["boom"])])
    recs = run_pipeline(case, manifest, settings, con)
    assert {r.step_id: r.status for r in recs} == {"ok": "done", "boom": "failed", "after_boom": "skipped"}
    assert "boom" in next(r for r in recs if r.step_id == "after_boom").notes[0]
    assert _count(con) == 3


def test_failed_step_never_ends_without_a_note(env):
    """B3: a parser that returns 'failed' with no note is a bug; the runner says so."""
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("s", "silent_fail_parser", [])])
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["s"].status == "failed"
    assert len(recs["s"].notes) == 1
    assert recs["s"].notes[0].startswith("step failed without a reason (bug): parser silent_fail_parser")
    assert case.load_state("steps")["E001"]["s"]["notes"] == recs["s"].notes


def test_failed_step_with_blank_notes_gets_the_reason_note(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("s", "blank_fail_parser", [])])
    act = ActivityLog(case.dir, "r1")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con, activity=act)}
    assert recs["s"].status == "failed"
    assert any(n.startswith("step failed without a reason (bug):") for n in recs["s"].notes)
    fin = _fin(load_activity(case.dir), "s")[0]  # the activity log's error says it too
    assert "step failed without a reason (bug)" in (fin.get("error") or "")


def test_rerun_skips_done_and_no_duplicates(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("ok", "ok_parser", []), ("boom", "boom_parser", [])])
    run_pipeline(case, manifest, settings, con)
    recs = run_pipeline(case, manifest, settings, con)
    assert {r.step_id: r.status for r in recs} == {"ok": "done", "boom": "failed"}
    assert _count(con) == 3
    lines = [json.loads(l) for l in case.custody_path.read_text(encoding="utf-8").splitlines()]
    assert sum(1 for l in lines if l["args"][0] == "ok") == 1
    assert sum(1 for l in lines if l["args"][0] == "boom") == 2  # failed step retried


def test_dep_artifacts_restored_on_rerun(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("ok", "ok_parser", []), ("after", "after_parser", ["ok"])])
    run_pipeline(case, manifest, settings, con)
    assert case.load_state("artifacts")["E001"]["after"] == {"dep": {"ok": {"n": 3}}}


def test_hash_step_updates_manifest(env):
    case, manifest, settings, con, pbdir, ev = env
    _write_pb(pbdir, "t", [("hash", "hash", [])])
    recs = run_pipeline(case, manifest, settings, con)
    assert recs[0].status == "done"
    loaded = Manifest.load(case.manifest_path)
    assert loaded.get("E001").sha256 == hashlib.sha256(ev.read_bytes()).hexdigest()
    assert loaded.get("E001").md5 == hashlib.md5(ev.read_bytes()).hexdigest()


def test_unknown_parser_fails_step_not_run(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("ok", "ok_parser", []), ("x", "nope_parser", []), ("y", "ok_parser", ["x"])])
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["ok"].status == "done"
    assert recs["x"].status == "failed" and recs["x"].notes == ["unknown parser nope_parser"]
    assert recs["y"].status == "skipped"


def test_timeout_marks_failed_and_continues(env):
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 1
    _write_pb(pbdir, "t", [("slow", "sleep_parser", []), ("ok", "ok_parser", [])])
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["slow"].status == "failed" and recs["slow"].notes == ["timeout after 1s"]
    assert recs["ok"].status == "done"


def test_item_without_playbook_has_no_steps(env):
    case, manifest, settings, con, pbdir, _ = env
    manifest.items[0].playbook = None
    assert run_pipeline(case, manifest, settings, con) == []


_GROUP_STEPS = ["dissect_evtx", "dissect_execution", "dissect_persistence", "dissect_accounts",
                "dissect_filesystem", "dissect_browser", "dissect_mft", "dissect_usnjrnl",
                "dissect_registry_activity", "dissect_defender", "dissect_sru"]


def test_default_playbook_loads():
    pb = load_playbook("windows_disk")
    assert [s.id for s in pb.steps] == ["hash", "dissect_evtx_extract", "extract_triage", *_GROUP_STEPS,
                                       "ez_pecmd", "ez_evtxecmd", "ez_mftecmd", "ez_amcacheparser",
                                       "ez_appcompatcacheparser", "ez_recmd", "ez_lecmd", "ez_jlecmd",
                                       "ez_sbecmd", "ez_rbcmd", "ez_srumecmd", "ez_sqlecmd", "ez_wxtcmd",
                                       "ez_recentfilecacheparser", "yara_scan", "hayabusa", "media_hash",
                                       "listing_check"]  # no pipeline: true registry entry -> no tool_ steps
    steps = {s.id: s for s in pb.steps}
    assert steps["hayabusa"].needs == ["dissect_evtx_extract"]
    ez = steps["ez_pecmd"]  # ordering only: a failed extraction still lets it fall back to Dissect
    assert (ez.parser, ez.needs, ez.after) == ("ez_pecmd", [], ["extract_triage"])
    mh = steps["media_hash"]  # verified after parsing, only when the image has an acquisition log
    assert (mh.needs, mh.after, mh.when, mh.timeout_s) == (
        ["hash"], [*_GROUP_STEPS, "extract_triage"], "acquisition_log", None)
    lc = steps["listing_check"]
    assert (lc.needs, lc.after, lc.when) == ([], ["extract_triage"], "acquisition_listing")
    assert pb.steps[0].timeout_s is None  # hashing a huge image is never killed
    assert pb.steps[1].timeout_s == runner.USE_SETTINGS
    import dfir.parsers  # noqa: F401
    assert get_parser("hash").name == "hash"
    assert get_parser("dissect_evtx_extract").name == "dissect_evtx_extract"


def test_dissect_step_expands_per_plugin_group():
    # one step per settings group, all needs: [], same parser, each with its group's plugins
    pb = load_playbook("windows_disk")
    groups = Settings(workers=1, tools={}).dissect_plugin_groups
    expanded = [s for s in pb.steps if s.id in _GROUP_STEPS]
    assert [s.id for s in expanded] == [f"dissect_{g}" for g in groups]
    for s, (g, plugins) in zip(expanded, groups.items()):
        assert (s.parser, s.needs, s.after) == ("dissect_windows", [], [])
        assert not hasattr(s, "tier")
        assert s.params == {"group": g, "plugins": plugins}
    assert "dissect_windows" not in {s.id for s in pb.steps}
    # the groups come from the settings handed to the loader
    st = Settings(workers=1, tools={}, dissect_plugin_groups={"a": ["evtx"], "b": ["lnk", "users"]})
    pb = load_playbook("windows_disk", settings=st)
    steps = {s.id: s for s in pb.steps}
    assert [s.id for s in pb.steps if s.parser == "dissect_windows"] == ["dissect_a", "dissect_b"]
    assert steps["dissect_b"].params == {"group": "b", "plugins": ["lnk", "users"]}
    assert steps["media_hash"].after == ["dissect_a", "dissect_b", "extract_triage"]


def test_linux_disk_playbook_expands():
    from dfir.settings import DEFAULT_LINUX_PLUGIN_GROUPS
    pb = load_playbook("linux_disk")
    groups = [f"dissect_{g}" for g in DEFAULT_LINUX_PLUGIN_GROUPS]
    assert [s.id for s in pb.steps] == ["hash", "extract_triage", *groups, "media_hash", "listing_check"]
    steps = {s.id: s for s in pb.steps}
    assert "hayabusa" not in steps and not any("evtx" in s.parser for s in pb.steps)
    assert steps["hash"].timeout_s is None and steps["hash"].needs == []
    assert steps["extract_triage"].parser == "extract_triage_linux"
    for g, gid in zip(DEFAULT_LINUX_PLUGIN_GROUPS, groups):
        s = steps[gid]
        assert (s.parser, s.needs, s.after, s.expanded_from) == ("dissect_linux", [], [], "dissect_linux")
        assert s.params == {"group": g, "plugins": DEFAULT_LINUX_PLUGIN_GROUPS[g]}
    mh = steps["media_hash"]
    assert (mh.needs, mh.after, mh.when, mh.timeout_s) == (
        ["hash"], [*groups, "extract_triage"], "acquisition_log", None)
    lc = steps["listing_check"]
    assert (lc.needs, lc.after, lc.when) == ([], ["extract_triage"], "acquisition_listing")
    assert pb.expanded == {"dissect_linux": groups}
    import dfir.parsers  # noqa: F401
    for s in pb.steps:
        assert get_parser(s.parser).name == s.parser
    # the groups come from settings.linux_plugin_groups
    st = Settings(workers=1, tools={}, linux_plugin_groups={"auth": ["authlog"]})
    assert [s.id for s in load_playbook("linux_disk", settings=st).steps] == [
        "hash", "extract_triage", "dissect_auth", "media_hash", "listing_check"]


def test_linux_disk_pipeline_end_to_end(tmp_path, monkeypatch):
    """The real linux_disk playbook and the real Linux steps on a fake Linux image. The steps run in
    spawned workers, so the fake target comes with the parser's module (fake_linux_target)."""
    import os
    import stat
    from dfir.pipeline import base
    for name in ("dissect_linux", "extract_triage_linux"):  # restored after the test
        monkeypatch.setitem(base._REGISTRY, name, base._REGISTRY[name])
    import fake_linux_target as flt
    monkeypatch.setitem(base._REGISTRY, "dissect_linux", flt.FakeTargetDissectLinux)
    monkeypatch.setitem(base._REGISTRY, "extract_triage_linux", flt.FakeTargetExtractTriageLinux)

    case = Case.open(tmp_path / "case", "C1")
    ev = tmp_path / "ev" / "lin.dd"
    ev.parent.mkdir()
    ev.write_bytes(b"linux image bytes" * 64)
    item = EvidenceItem("E001", ev, kind="raw_disk", playbook="linux_disk", size=ev.stat().st_size,
                        os="linux", label="E001_linhost")
    manifest = Manifest([item])
    manifest.save(case.manifest_path)
    settings = Settings(workers=2, tools={}, step_timeout_s=120,
                        linux_plugin_groups={"auth": ["authlog"]})
    con = open_store(case.db_path)
    try:
        recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
        assert set(recs) == {"hash", "extract_triage", "dissect_auth", "media_hash", "listing_check"}
        assert recs["hash"].status == "done"
        assert recs["dissect_auth"].status == "done", recs["dissect_auth"].notes
        assert recs["extract_triage"].status == "done", recs["extract_triage"].notes
        assert recs["media_hash"].status == "skipped" and recs["listing_check"].status == "skipped"
        data = ev.read_bytes()
        assert item.sha256 == hashlib.sha256(data).hexdigest() and item.md5 == hashlib.md5(data).hexdigest()
        rows = con.execute("select artifact, category, parser, host, message from events").fetchall()
        assert len(rows) == 1
        artifact, category, parser, host, message = rows[0]
        assert (artifact, category, parser, host.lower()) == ("authlog", "auth", "dissect_auth", "linhost")
        assert "Accepted publickey for bob" in message
        extracted = case.extracted_dir / "E001_linhost" / "rootfs" / "var" / "log" / "auth.log"
        assert extracted.read_bytes() == flt.AUTH_LOG
        arts = con.execute("select path, extracted_path from artifacts where evidence_id='E001'").fetchall()
        assert [a[0] for a in arts] == ["/var/log/auth.log"]
        parse = {r["args"][0]: r for r in _custody(case) if r["action"] == "parse"}
        assert parse["dissect_auth"]["command"][-1] == "plugins=authlog"
    finally:
        con.close()
        for dp, _, fns in os.walk(tmp_path):  # extracted copies are read-only
            for f in fns:
                os.chmod(os.path.join(dp, f), stat.S_IWRITE | stat.S_IREAD)


def test_expanded_step_needs_and_after_resolve_to_every_group(tmp_path):
    (tmp_path / "x.yaml").write_text(
        "name: x\nsteps:\n"
        "  - {id: scan, parser: p, needs: [], expand: dissect_plugin_groups, expand_id: 'scan_{group}'}\n"
        "  - {id: later, parser: q, needs: [scan], after: [scan, other]}\n"
        "  - {id: other, parser: q}\n", encoding="utf-8")
    st = Settings(workers=1, tools={}, dissect_plugin_groups={"one": ["a"], "two": ["b", "c"]})
    pb = load_playbook("x", dirs=[tmp_path], settings=st)
    steps = {s.id: s for s in pb.steps}
    assert list(steps) == ["scan_one", "scan_two", "later", "other"]
    assert steps["later"].needs == ["scan_one", "scan_two"]
    assert steps["later"].after == ["scan_one", "scan_two", "other"]
    # an expanded id colliding with another step is a duplicate
    st2 = Settings(workers=1, tools={}, dissect_plugin_groups={"x": ["a"]})
    (tmp_path / "y.yaml").write_text(
        "name: y\nsteps:\n  - {id: scan, parser: p, expand: dissect_plugin_groups, expand_id: 'scan_{group}'}\n"
        "  - {id: scan_x, parser: q}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate step id") as e:
        load_playbook("y", dirs=[tmp_path], settings=st2)
    assert "group 'x'" in str(e.value) and "scan_x" in str(e.value)  # names the group to rename
    (tmp_path / "w.yaml").write_text(  # also when the colliding step comes before the expand step
        "name: w\nsteps:\n  - {id: scan_x, parser: q}\n"
        "  - {id: scan, parser: p, expand: dissect_plugin_groups, expand_id: 'scan_{group}'}\n",
        encoding="utf-8")
    with pytest.raises(ValueError, match="group 'x'"):
        load_playbook("w", dirs=[tmp_path], settings=st2)
    (tmp_path / "z.yaml").write_text(
        "name: z\nsteps:\n  - {id: scan, parser: p, expand: not_a_setting}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="expand"):
        load_playbook("z", dirs=[tmp_path], settings=st)


def test_expanded_groups_run_with_their_params(env):
    case, manifest, settings, con, pbdir, _ = env
    settings.workers = 3
    settings.dissect_plugin_groups = {"g1": ["a"], "g2": ["b"], "g3": ["c"]}
    (pbdir / "t.yaml").write_text(
        "name: t\nsteps:\n"
        "  - {id: grp, parser: sleep2_parser, needs: [], expand: dissect_plugin_groups, "
        "expand_id: 'grp_{group}'}\n"
        "  - {id: par, parser: params_parser, needs: [], expand: dissect_plugin_groups, "
        "expand_id: 'par_{group}'}\n"
        "  - {id: last, parser: after_parser, after: [grp]}\n", encoding="utf-8")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert all(r.status == "done" for r in recs.values()), recs
    arts = case.load_state("artifacts")["E001"]
    assert arts["par_g2"] == {"params": {"group": "g2", "plugins": ["b"]}}
    # `after: [grp]` waited for every group step
    order = [r["args"][0] for r in _custody(case) if r["action"] == "parse"]
    assert order.index("last") > max(order.index(f"grp_g{i}") for i in (1, 2, 3))


def test_changed_group_plugins_rerun_the_group_step(env):
    # adding a plugin to a group (a quick win) reruns that group's step on an existing case
    case, manifest, settings, con, pbdir, _ = env
    settings.dissect_plugin_groups = {"g1": ["a"], "g2": ["b"]}
    (pbdir / "t.yaml").write_text(
        "name: t\nsteps:\n  - {id: par, parser: params_parser, expand: dissect_plugin_groups, "
        "expand_id: 'par_{group}'}\n", encoding="utf-8")
    run_pipeline(case, manifest, settings, con)
    settings.dissect_plugin_groups = {"g1": ["a", "z"], "g2": ["b"]}
    run_pipeline(case, manifest, settings, con)
    arts = case.load_state("artifacts")["E001"]
    assert arts["par_g1"]["params"]["plugins"] == ["a", "z"]
    runs = [r["args"][0] for r in _custody(case) if r["action"] == "parse"]
    assert runs.count("par_g1") == 2 and runs.count("par_g2") == 1


def test_group_steps_keep_each_others_rows(env):
    # rows are keyed by step: one group step's reload must not delete a sibling group's rows
    case, manifest, settings, con, pbdir, _ = env
    settings.dissect_plugin_groups = {"g1": ["a"], "g2": ["b"]}
    (pbdir / "t.yaml").write_text(
        "name: t\nsteps:\n  - {id: rows, parser: ok_parser, expand: dissect_plugin_groups, "
        "expand_id: 'rows_{group}'}\n", encoding="utf-8")
    run_pipeline(case, manifest, settings, con)
    assert _count(con) == 6
    assert dict(con.execute("select parser, count(*) from events group by 1").fetchall()) == {
        "rows_g1": 3, "rows_g2": 3}


def test_old_dissect_windows_step_is_migrated_without_duplicate_events(env, tmp_path):
    from dfir.activity import ActivityLog
    from dfir.store.loader import load_rows
    case, manifest, settings, con, pbdir, _ = env
    settings.dissect_plugin_groups = {"g1": ["a"], "g2": ["b"]}
    (pbdir / "t.yaml").write_text(
        "name: t\nsteps:\n  - {id: dissect_windows, parser: ok_parser, expand: dissect_plugin_groups, "
        "expand_id: 'dissect_{group}'}\n  - {id: other, parser: ok_parser}\n", encoding="utf-8")
    # an old case: one finished dissect_windows step, its events and a detection loaded under that key
    old = tmp_path / "old_rows.jsonl"
    old.write_text("".join(json.dumps({"kind": "event", "ts_utc": f"2024-01-01T00:00:0{i}Z",
                                       "artifact": "prefetch", "message": f"old{i}"}) + "\n" for i in range(3))
                   + json.dumps({"kind": "detection", "rule_id": "r1", "rule_name": "R", "severity": "high",
                                 "event": {"ts_utc": "2024-01-01T00:00:09Z", "message": "d"}}) + "\n",
                   encoding="utf-8")
    load_rows(con, old, "E001", "dissect_windows")
    load_rows(con, old, "E009", "dissect_windows")  # another case item: not in this manifest, untouched
    case.save_state("steps", {"E001": {"dissect_windows": {"status": "done", "notes": []}}})
    case.save_state("artifacts", {"E001": {"dissect_windows": {"host": "H"}}})
    old_work = case.work_dir / "E001" / "dissect_windows"
    old_work.mkdir(parents=True)
    (old_work / "rows.jsonl").write_bytes(old.read_bytes())
    before = _count(con)

    act = ActivityLog(case.dir, "r1")
    recs = {r.step_id: r.status for r in run_pipeline(case, manifest, settings, con, activity=act)}
    assert recs == {"dissect_g1": "done", "dissect_g2": "done", "other": "done"}

    def n(sql, *a):
        return con.execute(sql, list(a)).fetchone()[0]
    assert n("select count(*) from events where evidence_id='E001' and parser='dissect_windows'") == 0
    assert n("select count(*) from detections where evidence_id='E001' and parser='dissect_windows'") == 0
    assert n("select count(*) from events where evidence_id='E009' and parser='dissect_windows'") == 4
    assert n("select count(*) from events where evidence_id='E001'") == 9  # 3 per step, nothing doubled
    assert _count(con) == before - 4 + 9
    assert "dissect_windows" not in case.load_state("steps")["E001"]
    assert "dissect_windows" not in case.load_state("artifacts")["E001"]
    assert old_work.is_dir() and (old_work / "rows.jsonl").is_file()  # the old work folder is left alone
    mig = [r for r in load_activity(case.dir) if r["kind"] == "step_migrated"]
    assert len(mig) == 1 and mig[0]["evidence_id"] == "E001" and mig[0]["action"] == "dissect_windows"
    assert mig[0]["message"] == "dissect_windows split into plugin groups; old rows removed"
    # a second run has nothing to migrate and reuses the group steps
    run_pipeline(case, manifest, settings, con, activity=act)
    assert len([r for r in load_activity(case.dir) if r["kind"] == "step_migrated"]) == 1
    assert n("select count(*) from events where evidence_id='E001'") == 9


def test_timeout_loads_complete_rows_and_marks_partial(env):
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 2
    _write_pb(pbdir, "t", [("slow", "rows_then_hang", []), ("after_slow", "after_parser", ["slow"])])
    act = ActivityLog(case.dir, "r1")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con, activity=act)}
    assert recs["slow"].status == "partial"
    # the count is of rows actually loaded (the complete but malformed line is not one of them)
    assert recs["slow"].notes == ["1 malformed row(s) skipped",
                                  "timed out after 2s; loaded 3 complete rows written before the timeout"]
    assert _count(con) == 3  # the cut-off last line is ignored
    assert recs["after_slow"].status == "done"  # partial satisfies needs
    rows = case.work_dir / "E001" / "slow" / "rows.jsonl"
    assert rows.read_text(encoding="utf-8").count("\n") == 4 and rows.read_text(encoding="utf-8").endswith("\n")
    parse = [r for r in _custody(case) if r["action"] == "parse" and r["args"][0] == "slow"]
    assert parse[-1]["status"] == "partial"
    # tool, version and command come from the step (its parser's describe()), not placeholders
    assert (parse[-1]["tool"], parse[-1]["tool_version"]) == ("fake-rows", "3.1")
    assert parse[-1]["command"] == ["fake-rows", "--in", str(manifest.items[0].path)]
    assert case.load_state("steps")["E001"]["slow"]["status"] == "partial"
    fin = _fin(load_activity(case.dir), "slow")[0]
    assert fin["status"] == "partial" and fin["tool"] == "fake-rows" and fin["tool_version"] == "3.1"
    by_file = {o["file"]: o for o in fin["outputs"]}
    data = rows.read_bytes()
    assert by_file["rows.jsonl"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert by_file["rows.jsonl"]["md5"] == hashlib.md5(data).hexdigest()
    assert by_file["rows.jsonl"]["format"] == "jsonl"
    log = case.work_dir / "E001" / "slow" / "tool.log"
    assert by_file["tool.log"]["sha256"] == hashlib.sha256(log.read_bytes()).hexdigest()
    assert by_file["tool.log"]["md5"] == hashlib.md5(log.read_bytes()).hexdigest()


def test_renamed_group_leaves_no_orphan_rows_or_duplicates(env):
    from dfir.activity import ActivityLog
    case, manifest, settings, con, pbdir, _ = env
    settings.dissect_plugin_groups = {"g1": ["a"], "browser": ["b"]}
    (pbdir / "t.yaml").write_text(
        "name: t\nsteps:\n  - {id: dissect_windows, parser: ok_parser, expand: dissect_plugin_groups, "
        "expand_id: 'dissect_{group}'}\n", encoding="utf-8")
    act = ActivityLog(case.dir, "r1")
    run_pipeline(case, manifest, settings, con, activity=act)
    assert case.load_state("steps")["E001"]["dissect_browser"]["expanded_from"] == "dissect_windows"
    settings.dissect_plugin_groups = {"g1": ["a"], "web": ["b"]}  # browser renamed to web
    recs = {r.step_id: r.status for r in run_pipeline(case, manifest, settings, con, activity=act)}
    assert recs == {"dissect_g1": "done", "dissect_web": "done"}
    assert dict(con.execute("select parser, count(*) from events group by 1").fetchall()) == {
        "dissect_g1": 3, "dissect_web": 3}  # no dissect_browser orphans, nothing doubled
    assert "dissect_browser" not in case.load_state("steps")["E001"]
    assert "dissect_browser" not in case.load_state("artifacts")["E001"]
    mig = [r for r in load_activity(case.dir) if r["kind"] == "step_migrated"]
    assert [m["action"] for m in mig] == ["dissect_browser"]
    # removing a group entirely also removes its rows
    settings.dissect_plugin_groups = {"g1": ["a"]}
    run_pipeline(case, manifest, settings, con, activity=act)
    assert dict(con.execute("select parser, count(*) from events group by 1").fetchall()) == {"dissect_g1": 3}


def test_failed_migration_delete_skips_the_group_steps(env, monkeypatch, tmp_path):
    from dfir.store.loader import load_rows
    case, manifest, settings, con, pbdir, _ = env
    settings.dissect_plugin_groups = {"g1": ["a"], "g2": ["b"]}
    (pbdir / "t.yaml").write_text(
        "name: t\nsteps:\n  - {id: dissect_windows, parser: ok_parser, expand: dissect_plugin_groups, "
        "expand_id: 'dissect_{group}'}\n  - {id: other, parser: ok_parser}\n", encoding="utf-8")
    old = tmp_path / "old.jsonl"
    old.write_text(json.dumps({"kind": "event", "artifact": "prefetch", "message": "old"}) + "\n",
                   encoding="utf-8")
    load_rows(con, old, "E001", "dissect_windows")
    case.save_state("steps", {"E001": {"dissect_windows": {"status": "done", "notes": []}}})
    real = runner.delete_rows

    def failing(c, eid, key):
        if key == "dissect_windows":
            raise RuntimeError("database is locked")
        return real(c, eid, key)
    monkeypatch.setattr(runner, "delete_rows", failing)
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    for sid in ("dissect_g1", "dissect_g2"):  # not run: their rows would duplicate the old ones
        assert recs[sid].status == "skipped"
        assert "old rows of dissect_windows could not be removed" in recs[sid].notes[0]
        assert "database is locked" in recs[sid].notes[0]
    assert recs["other"].status == "done"
    assert con.execute("select count(*) from events where parser like 'dissect_g%'").fetchone()[0] == 0
    assert "dissect_windows" in case.load_state("steps")["E001"]  # tried again next run
    monkeypatch.setattr(runner, "delete_rows", real)
    recs = {r.step_id: r.status for r in run_pipeline(case, manifest, settings, con)}
    assert recs == {"dissect_g1": "done", "dissect_g2": "done", "other": "done"}
    assert con.execute("select count(*) from events where parser='dissect_windows'").fetchone()[0] == 0


def test_timeout_without_rows_still_fails(env):
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 1
    work = case.work_dir / "E001" / "slow"
    work.mkdir(parents=True)
    (work / "rows.jsonl").write_text('{"kind": "event", "message": "stale"}\n', encoding="utf-8")
    _write_pb(pbdir, "t", [("slow", "sleep_parser", [])])
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    # a rows file left by an earlier run is never loaded as this run's partial output
    assert recs["slow"].status == "failed" and recs["slow"].notes == ["timeout after 1s"]
    assert _count(con) == 0


def _add_item(manifest, tmp_path, eid="E002"):
    ev = tmp_path / f"{eid}.dd"
    ev.write_bytes(b"x" + eid.encode())
    manifest.items.append(EvidenceItem(eid, ev, playbook="t", size=ev.stat().st_size))


def test_queued_steps_do_not_time_out_while_waiting(env):
    import time
    case, manifest, settings, con, pbdir, _ = env
    settings.workers, settings.step_timeout_s = 1, 4
    _write_pb(pbdir, "t", [(f"s{i}", "sleep2_parser", []) for i in range(3)])
    recs = run_pipeline(case, manifest, settings, con)
    assert [r.status for r in recs] == ["done"] * 3


def test_hung_step_killed_promptly(env):
    import multiprocessing as mp
    import time
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 2
    _write_pb(pbdir, "t", [("hang", "hang_parser", []), ("ok", "ok_parser", [])])
    t0 = time.monotonic()
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert time.monotonic() - t0 < 45
    assert recs["hang"].status == "failed" and recs["hang"].notes == ["timeout after 2s"]
    assert recs["ok"].status == "done"
    assert mp.active_children() == []


def test_worker_crash_isolated(env, tmp_path):
    case, manifest, settings, con, pbdir, _ = env
    _add_item(manifest, tmp_path)
    _write_pb(pbdir, "t", [("crash", "crash_parser", []), ("ok", "ok_parser", []),
                           ("dep", "after_parser", ["crash"])])
    recs = {(r.evidence_id, r.step_id): r for r in run_pipeline(case, manifest, settings, con)}
    for eid in ("E001", "E002"):
        assert recs[(eid, "crash")].status == "failed"
        assert recs[(eid, "crash")].notes == ["worker crashed (exitcode 3)"]
        assert recs[(eid, "ok")].status == "done"
        assert recs[(eid, "dep")].status == "skipped"
    assert _count(con) == 6


def test_two_items_same_playbook(env, tmp_path):
    case, manifest, settings, con, pbdir, _ = env
    _add_item(manifest, tmp_path)
    _write_pb(pbdir, "t", [("ok", "ok_parser", []), ("after", "after_parser", ["ok"])])
    recs = run_pipeline(case, manifest, settings, con)
    assert len(recs) == 4 and all(r.status == "done" for r in recs)
    assert con.execute("select count(distinct evidence_id) from events").fetchone()[0] == 2
    assert _count(con) == 6


def _custody(case):
    return [json.loads(l) for l in case.custody_path.read_text(encoding="utf-8").splitlines()]


def test_custody_parse_records_are_complete(env):
    # Regression (I4): parse records lacked evidence id, command line and timestamps,
    # and the disk image hash never reached custody.
    case, manifest, settings, con, pbdir, ev = env
    _write_pb(pbdir, "t", [("hash", "hash", []), ("ok", "ok_parser", []), ("x", "nope_parser", []),
                           ("boom", "boom_parser", [])])
    run_pipeline(case, manifest, settings, con)
    recs = _custody(case)
    parse = {r["args"][0]: r for r in recs if r["action"] == "parse"}
    ok = parse["ok"]
    assert ok["evidence_id"] == "E001" and ok["tool"] == "fake" and ok["tool_version"] == "1.0"
    assert ok["command"] == ["fake-tool", "--in", str(ev)]
    assert ok["started_utc"].endswith("Z") and ok["finished_utc"] >= ok["started_utc"]
    assert parse["x"]["tool"] == "nope_parser" and parse["x"]["evidence_id"] == "E001"
    assert parse["boom"]["tool"] == "boom_parser" and parse["boom"]["started_utc"]
    assert "boom" in parse["boom"]["error"]
    sha = hashlib.sha256(ev.read_bytes()).hexdigest()
    h = [r for r in recs if r["action"] == "hash"]
    assert len(h) == 1 and h[0]["sha256"] == sha and h[0]["input_sha256"] == sha
    assert h[0]["md5"] == hashlib.md5(ev.read_bytes()).hexdigest() and h[0]["evidence_id"] == "E001"
    assert h[0]["command"] and h[0]["outputs"] == [f"sha256:{sha}", f"md5:{h[0]['md5']}"]


def _write_raw_pb(d, name, body):
    (d / f"{name}.yaml").write_text(f"name: {name}\nsteps:\n{body}", encoding="utf-8")


def test_step_timeout_override_and_null(env):
    # I5: per-step timeout_s (null = none) overrides settings.step_timeout_s.
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 1
    _write_raw_pb(pbdir, "t", "  - {id: nolimit, parser: sleep2_parser, timeout_s: null}\n"
                              "  - {id: longer, parser: sleep2_parser, timeout_s: 30}\n"
                              "  - {id: dflt, parser: sleep_parser}\n")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["nolimit"].status == "done" and recs["longer"].status == "done"
    assert recs["dflt"].status == "failed" and recs["dflt"].notes == ["timeout after 1s"]


def test_playbook_timeout_validation(tmp_path):
    _write_raw_pb(tmp_path, "b", "  - {id: a, parser: hash, timeout_s: -5}\n")
    with pytest.raises(ValueError, match="timeout_s"):
        load_playbook("b", dirs=[tmp_path])
    _write_raw_pb(tmp_path, "c", "  - {id: a, parser: hash, timeout_s: null}\n  - {id: b, parser: hash}\n")
    pb = load_playbook("c", dirs=[tmp_path])
    assert pb.steps[0].timeout_s is None and pb.steps[1].timeout_s == runner.USE_SETTINGS


# --- Task 3: examination activity logging -------------------------------------------------

from dfir.activity import ActivityLog  # noqa: E402


def load_activity(case_dir):
    out = []
    for ln in (case_dir / "logs" / "activity.jsonl").read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out


def _fin(recs, step):
    return [r for r in recs if r["kind"] == "step_finished" and r["action"] == step]


def test_step_records_outputs_and_tool_log(env):
    case, manifest, settings, con, pbdir, ev = env
    _write_pb(pbdir, "t", [("ok", "logging_parser", [])])
    act = ActivityLog(case.dir, "r1")
    recs_ = run_pipeline(case, manifest, settings, con, activity=act)
    assert recs_[0].status == "done"
    recs = load_activity(case.dir)
    start = [r for r in recs if r["kind"] == "step_started" and r["action"] == "ok"][0]
    assert start["phase"] == "examination" and start["actor"] == "tool:logging_parser"
    assert start["status"] == "started" and start["evidence_id"] == "E001"
    assert start["inputs"] == [{"path": str(ev), "evidence_id": "E001", "sha256": None,
                               "md5": None}]
    fin = _fin(recs, "ok")[0]
    assert fin["action_id"] == start["seq"] and fin["status"] == "done"
    assert fin["tool"] == "fake-log" and fin["tool_version"] == "2.0"
    assert fin["command"] == ["fake-log", "--in", str(ev)]
    jl = [o for o in fin["outputs"] if o["format"] == "jsonl"]
    assert jl and jl[0]["sha256"] and jl[0]["rows"] == 3 and jl[0]["size_bytes"] > 0
    assert any(o["format"] == "text" and o["file"] == "tool.log" and o["sha256"] for o in fin["outputs"])
    assert fin["details"]["rows_loaded"] == 3 and fin["details"]["notes"] == ["logged"]
    assert fin["details"]["timeout_s"] == 60
    tl = case.dir / "logs/3-examination/tools" / "E001-ok-r1.log"
    assert tl.exists() and tl.read_bytes() == fake_parsers.LoggingParser.log_bytes
    assert any(o["path"] == str(tl.resolve()) and o["sha256"] for o in fin["outputs"])
    phase_log = (case.dir / "logs/3-examination/phase.log").read_text(encoding="utf-8")
    assert "tail:" in phase_log and "finished ok" in phase_log
    # case.duckdb is logged by the CLI once the pipeline connection is closed (hashable on Windows)
    assert not [r for r in recs if r["kind"] == "artifact_written" and r["actor"] == "system:store"]
    parse = [l for l in _custody(case) if l["action"] == "parse"][0]
    assert parse["activity_seq"] == fin["seq"]


def test_timeout_and_crash_logged_failed(env):
    case, manifest, settings, con, pbdir, _ = env
    settings.step_timeout_s = 1
    _write_pb(pbdir, "t", [("slow", "sleep_parser", []), ("crash", "crash_parser", []),
                           ("boom", "boom_parser", []), ("x", "nope_parser", []),
                           ("dep", "ok_parser", ["boom"])])
    act = ActivityLog(case.dir, "r1")
    run_pipeline(case, manifest, settings, con, activity=act)
    recs = load_activity(case.dir)
    for step, err in [("slow", "timeout after 1s"), ("crash", "worker crashed"), ("boom", "boom"),
                      ("x", "unknown parser nope_parser")]:
        fin = _fin(recs, step)
        assert len(fin) == 1, step
        assert fin[0]["status"] == "failed" and err in fin[0]["error"] and fin[0]["outputs"] == []
        starts = [r for r in recs if r["seq"] == fin[0]["action_id"]]
        assert starts and starts[0]["kind"] == "step_started"
    dep = _fin(recs, "dep")[0]
    assert dep["status"] == "skipped" and "boom" in dep["message"]
    parse = {l["args"][0]: l for l in _custody(case) if l["action"] == "parse"}
    for step in ("slow", "crash", "boom", "x"):
        assert parse[step]["activity_seq"] == _fin(recs, step)[0]["seq"]
    # every started step has a finish: nothing is left 'running'
    finished = {r["action_id"] for r in recs if r["kind"] == "step_finished"}
    assert all(r["seq"] in finished for r in recs if r["kind"] == "step_started")


def test_non_utf8_tool_log_tail(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("bad", "badlog_parser", [])])
    act = ActivityLog(case.dir, "r1")
    assert run_pipeline(case, manifest, settings, con, activity=act)[0].status == "done"
    tl = case.dir / "logs/3-examination/tools" / "E001-bad-r1.log"
    assert tl.read_bytes() == fake_parsers.BadLogParser.log_bytes
    phase_log = (case.dir / "logs/3-examination/phase.log").read_text(encoding="utf-8")
    assert "\ufffd" in phase_log and "ok line" in phase_log


def test_hash_step_logged_under_preservation(env):
    case, manifest, settings, con, pbdir, ev = env
    _write_pb(pbdir, "t", [("hash", "hash", [])])
    act = ActivityLog(case.dir, "r1")
    run_pipeline(case, manifest, settings, con, activity=act)
    recs = load_activity(case.dir)
    fin = _fin(recs, "hash")[0]
    assert fin["phase"] == "preservation" and fin["status"] == "done" and fin["outputs"] == []
    assert fin["tool"] == "dfir-hash" and fin["command"][0] == "dfir-hash"
    h = [l for l in _custody(case) if l["action"] == "hash"][0]
    assert h["activity_seq"] == fin["seq"]
    assert (case.dir / "logs/2-preservation/phase.log").exists()


def test_no_activity_keeps_custody_unchanged(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("ok", "logging_parser", [])])
    run_pipeline(case, manifest, settings, con)
    assert not (case.dir / "logs" / "activity.jsonl").exists()
    assert all("activity_seq" not in l for l in _custody(case))


# --- final review fixes ------------------------------------------------------------------

def _open_starts(recs):
    ends = {r["action_id"] for r in recs if r["action_id"] != r["seq"]}
    return [r for r in recs if r["status"] == "started" and r["seq"] not in ends]


def test_stage_exception_finishes_inflight_steps(env, monkeypatch):
    """I2: an exception escaping the pipeline (custody write fails) leaves no step 'started'."""
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("ok", "sleep2_parser", []), ("slow", "sleep_parser", [])])
    act = ActivityLog(case.dir, "r1")
    orig = runner.Custody.record

    def rec(self, action, **kw):
        if kw.get("step") == "ok":
            raise OSError("custody disk full")
        return orig(self, action, **kw)
    monkeypatch.setattr(runner.Custody, "record", rec)
    with pytest.raises(OSError):
        run_pipeline(case, manifest, settings, con, activity=act)
    recs = load_activity(case.dir)
    assert not _open_starts(recs)
    slow = _fin(recs, "slow")
    assert len(slow) == 1 and slow[0]["status"] == "interrupted"
    assert "OSError: custody disk full" in slow[0]["error"]
    assert _fin(recs, "ok")[0]["status"] == "done"


def test_keyboard_interrupt_finishes_inflight_steps(env, monkeypatch):
    """I2: Ctrl-C while a step runs finishes it as interrupted (no rerun needed)."""
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("slow", "sleep_parser", [])])
    act = ActivityLog(case.dir, "r1")
    real_sleep = runner.time.sleep

    def sl(x):
        if act.last_seq >= 1:  # the step has started
            raise KeyboardInterrupt
        real_sleep(x)
    monkeypatch.setattr(runner.time, "sleep", sl)
    with pytest.raises(KeyboardInterrupt):
        run_pipeline(case, manifest, settings, con, activity=act)
    recs = load_activity(case.dir)
    assert not _open_starts(recs)
    fin = _fin(recs, "slow")
    assert len(fin) == 1 and fin[0]["status"] == "interrupted" and "KeyboardInterrupt" in fin[0]["error"]


def test_hash_step_records_hashes_and_segments(env, tmp_path):
    """I3: pipeline hash steps log bytes/sha256/md5/segments and list every segment as input;
    I1: the manifest re-save is logged with the hash of the saved file."""
    case, manifest, settings, con, pbdir, ev = env
    seg = ev.with_suffix(".002")
    seg.write_bytes(b"second segment")
    item = manifest.items[0]
    item.segments = [seg]
    item.size = ev.stat().st_size + seg.stat().st_size
    _write_pb(pbdir, "t", [("hash", "hash", [])])
    act = ActivityLog(case.dir, "r1")
    run_pipeline(case, manifest, settings, con, activity=act)
    recs = load_activity(case.dir)
    fin = _fin(recs, "hash")[0]
    data = ev.read_bytes() + seg.read_bytes()
    assert fin["details"] == {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                              "md5": hashlib.md5(data).hexdigest(), "segments": 2}
    assert fin["inputs"] == [{"path": str(ev), "evidence_id": "E001"},
                             {"path": str(seg), "evidence_id": "E001"}]
    plog = (case.dir / "logs/2-preservation/phase.log").read_text(encoding="utf-8")
    assert hashlib.md5(data).hexdigest() in plog and hashlib.sha256(data).hexdigest() in plog
    man = [r for r in recs if r["kind"] == "artifact_written" and r["action"] == "manifest"]
    assert len(man) == 1 and man[0]["phase"] == "preservation" and man[0]["seq"] > fin["seq"]
    assert man[0]["outputs"][0]["sha256"] == hashlib.sha256(case.manifest_path.read_bytes()).hexdigest()


def test_hash_outputs_converts_undeclared_entries(tmp_path):
    """I4a: a parser returning Path/str outputs gets them described, not passed through raw."""
    from dfir.activity import OutputFile
    from dfir.pipeline.base import StepOutput
    f = tmp_path / "o.txt"
    f.write_bytes(b"x")
    out = StepOutput("done", None, {}, [], outputs=[f, str(f), {"path": "d"}])
    runner._hash_outputs(out)
    assert [type(o) for o in out.outputs] == [OutputFile, OutputFile, dict]
    assert out.outputs[0].format == "unknown" and out.outputs[0].sha256 == hashlib.sha256(b"x").hexdigest()


def test_extract_dir_set_from_label(env):
    case, manifest, settings, con, pbdir, _ = env
    manifest.items[0].label = "E001_HOST1"
    _write_pb(pbdir, "t", [("c", "ctx_parser", [])])
    run_pipeline(case, manifest, settings, con)
    art = case.load_state("artifacts")["E001"]["c"]
    assert art["extract_dir"] == str(case.extracted_dir / "E001_HOST1")
    assert art["parsed_dir"] == str(case.parsed_dir / "E001_HOST1")
    manifest.items[0].label = None  # old manifests: fall back to the evidence id
    case.save_state("steps", {})
    run_pipeline(case, manifest, settings, con)
    assert case.load_state("artifacts")["E001"]["c"]["extract_dir"] == str(case.extracted_dir / "E001")
    assert case.load_state("artifacts")["E001"]["c"]["parsed_dir"] == str(case.parsed_dir / "E001")


def test_extraction_steps_merge_index_and_load_artifacts(env):
    import csv
    case, manifest, settings, con, pbdir, _ = env
    manifest.items[0].label = "E001_HOST1"
    _write_pb(pbdir, "t", [("ex_a", "index_parser", []), ("ex_b", "index_parser", [])])
    run_pipeline(case, manifest, settings, con)
    idx = case.extracted_dir / "E001_HOST1" / "_index.csv"
    rows = list(csv.DictReader(idx.open(encoding="utf-8")))
    assert sorted((r["step"], r["path_in_image"]) for r in rows) == [("ex_a", "C:/ex_a.bin"),
                                                                    ("ex_b", "C:/ex_b.bin")]
    assert con.execute("select count(*) from artifacts where evidence_id='E001'").fetchone()[0] == 2
    # rerun one step: no duplicates anywhere
    case.save_state("steps", {"E001": {"ex_b": {"status": "done", "notes": []}}})
    run_pipeline(case, manifest, settings, con)
    assert len(list(csv.DictReader(idx.open(encoding="utf-8")))) == 2
    assert con.execute("select count(*) from artifacts where evidence_id='E001'").fetchone()[0] == 2


def test_forget_evidence_removes_read_only_extracted_tree(env):
    import os
    import stat
    case = env[0]
    d = case.extracted_dir / "E001_HOST1" / "C" / "Windows"
    d.mkdir(parents=True)
    f = d / "SYSTEM"
    f.write_bytes(b"x")
    os.chmod(f, stat.S_IREAD)
    keep = case.extracted_dir / "E002_OTHER"
    keep.mkdir()
    runner.forget_evidence(case, "E001", "E001_HOST1")
    assert not (case.extracted_dir / "E001_HOST1").exists() and keep.is_dir()


def test_forget_evidence_clears_parsed_and_detections_and_renames_locked(env, monkeypatch):
    case, *_ = env
    for base in (case.extracted_dir, case.parsed_dir, case.detections_dir):
        (base / "E001_HOST1").mkdir(parents=True)
        (base / "E001_HOST1" / "f.csv").write_text("x", encoding="utf-8")
    assert runner.forget_evidence(case, "E001", "E001_HOST1") == []
    for base in (case.extracted_dir, case.parsed_dir, case.detections_dir):
        assert not (base / "E001_HOST1").exists()
    # a tree that cannot be deleted is renamed aside, with a note, and nothing raises
    (case.extracted_dir / "E001_HOST1").mkdir(parents=True)
    monkeypatch.setattr(runner, "_rmtree_force", lambda p: (_ for _ in ()).throw(PermissionError("locked")))
    notes = runner.forget_evidence(case, "E001", "E001_HOST1")
    assert len(notes) == 1 and "renamed to E001_HOST1.stale-" in notes[0]
    assert not (case.extracted_dir / "E001_HOST1").exists()
    assert any(p.name.startswith("E001_HOST1.stale-") for p in case.extracted_dir.iterdir())


def test_extracted_index_declared_point_in_time(env):
    from dfir.activity import ActivityLog
    case, manifest, settings, con, pbdir, _ = env
    manifest.items[0].label = "E001_HOST1"
    _write_pb(pbdir, "t", [("ex_a", "index_parser", []), ("ex_b", "index_parser", [])])
    act = ActivityLog(case.dir, "r1")
    run_pipeline(case, manifest, settings, con, activity=act)
    recs = [json.loads(l) for l in case.activity_path.read_text(encoding="utf-8").splitlines()]
    idx = [o for r in recs if r.get("action") == "extracted_index" for o in r["outputs"]]
    assert len(idx) == 2 and all(o.get("point_in_time") for o in idx)


def test_when_key_skips_step(env, tmp_path):
    case, manifest, settings, con, pbdir, _ = env
    _add_item(manifest, tmp_path, "E002")
    manifest.items[1].acquisition_log = str(tmp_path / "log.txt")
    _write_raw_pb(pbdir, "t", "  - {id: a, parser: ok_parser}\n"
                              "  - {id: b, parser: ok_parser, needs: [a], when: acquisition_log}\n"
                              "  - {id: c, parser: after_parser, needs: [b]}\n")
    recs = {(r.evidence_id, r.step_id): r for r in run_pipeline(case, manifest, settings, con)}
    assert recs[("E001", "b")].status == "skipped"
    assert recs[("E001", "b")].notes == ["condition not met: acquisition_log"]
    assert recs[("E001", "c")].status == "skipped"  # a dependent of a skipped step is skipped too
    assert recs[("E002", "b")].status == "done" and recs[("E002", "c")].status == "done"
    # a skipped step is decided again on the next run: the log has arrived meanwhile
    manifest.items[0].acquisition_log = "x.txt"
    again = {(r.evidence_id, r.step_id): r for r in run_pipeline(case, manifest, settings, con)}
    assert again[("E001", "b")].status == "done" and again[("E001", "c")].status == "done"


def test_when_key_validated(tmp_path):
    import pytest
    (tmp_path / "bad.yaml").write_text("name: bad\nsteps:\n  - {id: a, parser: p, when: 5}\n",
                                       encoding="utf-8")
    with pytest.raises(ValueError, match="when"):
        load_playbook("bad", dirs=[tmp_path])
    (tmp_path / "ok.yaml").write_text("name: ok\nsteps:\n  - {id: a, parser: p}\n", encoding="utf-8")
    assert load_playbook("ok", dirs=[tmp_path]).steps[0].when is None




def test_mismatch_limitation_and_custody(env, tmp_path):
    from dfir.intake.acquisition import acquisition_limitations
    case, manifest, settings, con, pbdir, ev = env
    data = b"raw image content " * 1000
    ev.write_bytes(data)
    it = manifest.items[0]
    it.kind, it.size = "raw_disk", len(data)
    it.acquisition_log = str(tmp_path / "img.dd.txt")
    it.acquisition_hashes = {"md5": "0" * 32, "sha1": hashlib.sha1(data).hexdigest()}
    it.label = "E001_HOST1"
    _write_pb(pbdir, "t", [("media_hash", "media_hash", [])])
    recs = run_pipeline(case, manifest, settings, con)
    assert recs[0].status == "done"
    assert it.media_md5 == hashlib.md5(data).hexdigest() and it.media_sha256
    assert it.acquisition_match == "mismatch"
    assert Manifest.load(case.manifest_path).items[0].acquisition_match == "mismatch"
    lims = acquisition_limitations(manifest)
    assert len(lims) == 1 and "0" * 32 in lims[0] and it.media_md5 in lims[0]
    rec = next(r for r in _custody(case) if r["action"] == "acquisition_verified")
    assert rec["evidence_id"] == "E001" and rec["match"] == "mismatch"
    assert rec["acquisition_hashes"] == it.acquisition_hashes
    assert rec["media_hashes"]["md5"] == it.media_md5 and rec["tool"] == "dfir-media-hash"
    # a matching log: match, no limitation
    it.acquisition_hashes = {"md5": it.media_md5}
    case.save_state("steps", {})
    run_pipeline(case, manifest, settings, con)
    assert it.acquisition_match == "match" and acquisition_limitations(manifest) == []


def test_media_hash_off_is_pending_with_note(env, tmp_path):
    from dfir.intake.acquisition import acquisition_limitations
    case, manifest, settings, con, pbdir, ev = env
    settings.media_hash = "off"
    it = manifest.items[0]
    it.kind = "raw_disk"
    it.acquisition_log = "x.txt"
    it.acquisition_hashes = {"md5": "0" * 32}
    _write_pb(pbdir, "t", [("media_hash", "media_hash", [])])
    recs = run_pipeline(case, manifest, settings, con)
    assert recs[0].status == "skipped" and "media_hash: off" in recs[0].notes[0]
    assert it.acquisition_match == "pending" and it.media_md5 is None
    assert any("not verified" in l for l in acquisition_limitations(manifest))
    settings.media_hash = "auto"  # the skipped step is decided again
    ev.write_bytes(b"data")
    recs = run_pipeline(case, manifest, settings, con)
    assert recs[0].status == "done" and it.acquisition_match == "mismatch"


def test_after_validated_and_cycles_rejected(tmp_path):
    import pytest
    (tmp_path / "a.yaml").write_text("name: a\nsteps:\n  - {id: x, parser: p, after: [nope]}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="after unknown step nope"):
        load_playbook("a", dirs=[tmp_path])
    (tmp_path / "b.yaml").write_text("name: b\nsteps:\n  - {id: x, parser: p, after: [y]}\n"
                                     "  - {id: y, parser: p, needs: [x]}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="cycle"):
        load_playbook("b", dirs=[tmp_path])
    (tmp_path / "c.yaml").write_text("name: c\nsteps:\n  - {id: x, parser: p}\n"
                                     "  - {id: y, parser: p, after: [x]}\n", encoding="utf-8")
    assert load_playbook("c", dirs=[tmp_path]).steps[1].after == ["x"]


def test_media_hash_runs_after_failed_parse_steps(env):
    case, manifest, settings, con, pbdir, ev = env
    data = b"raw image content " * 100
    ev.write_bytes(data)
    it = manifest.items[0]
    it.kind, it.acquisition_log = "raw_disk", "log.txt"
    it.acquisition_hashes = {"md5": hashlib.md5(data).hexdigest()}
    _write_raw_pb(pbdir, "t", "  - {id: hash, parser: hash}\n"
                              "  - {id: dissect_windows, parser: boom_parser}\n"
                              "  - {id: extract_triage, parser: sleep2_parser}\n"
                              "  - {id: media_hash, parser: media_hash, needs: [hash], "
                              "after: [dissect_windows, extract_triage]}\n")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["dissect_windows"].status == "failed"
    assert recs["media_hash"].status == "done"  # not skipped because a parse step failed
    assert it.acquisition_match == "match"
    # ordering: it started only after the slow extract_triage and the failing step finished
    done = [r for r in _custody(case) if r["action"] == "parse"]
    order = [r["args"][0] for r in done]
    assert order.index("media_hash") > order.index("extract_triage")
    assert order.index("media_hash") > order.index("dissect_windows")


def test_media_hash_failure_is_noted_on_item(env):
    case, manifest, settings, con, pbdir, ev = env
    it = manifest.items[0]
    it.kind, it.acquisition_log = "vmdk", "log.txt"  # not supported: the step fails
    _write_pb(pbdir, "t", [("media_hash", "media_hash", [])])
    recs = run_pipeline(case, manifest, settings, con)
    assert recs[0].status == "failed"
    assert "acquisition not verified: media hash failed" in it.notes
    assert it.acquisition_match != "match"


def _listing_env(env, tmp_path, listing_size="4"):
    import csv
    case, manifest, settings, con, pbdir, ev = env
    it = manifest.items[0]
    it.label = "E001_HOST1"
    lst = tmp_path / "list.csv"
    with open(lst, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["Filename", "Full Path", "Size", "Modified"])
        w.writerow(["extract_triage.bin", "img.E01\\Partition 1\\NONAME [NTFS]\\[root]\\extract_triage.bin",
                    listing_size, "x"])
        w.writerow(["other.txt", "img.E01\\Partition 1\\NONAME [NTFS]\\[root]\\other.txt", "10", "x"])
    _write_raw_pb(pbdir, "t", "  - {id: extract_triage, parser: index_parser}\n"
                              "  - {id: listing_check, parser: listing_check, after: [extract_triage], "
                              "when: acquisition_listing}\n")
    return it, lst


def test_listing_check_runs_through_runner_and_is_limitation_on_mismatch(env, tmp_path):
    case, manifest, settings, con, pbdir, ev = env
    it, lst = _listing_env(env, tmp_path, listing_size="9")
    it.acquisition_listing = str(lst)
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    lc = recs["listing_check"]
    assert lc.status == "partial"
    assert any("FTK listing mismatch" in n for n in lc.notes) and any("not extracted" in n for n in lc.notes)
    from dfir.report.markdown import _limitations
    from types import SimpleNamespace
    lims = _limitations(manifest, list(recs.values()), SimpleNamespace(status="done", error=None), 0, [])
    assert any("listing_check" in l and "mismatch" in l for l in lims)


def test_listing_check_clean_and_skipped_without_listing(env, tmp_path):
    case, manifest, settings, con, pbdir, ev = env
    it, lst = _listing_env(env, tmp_path, listing_size="4")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["listing_check"].status == "skipped"
    assert recs["listing_check"].notes == ["condition not met: acquisition_listing"]
    it.acquisition_listing = str(lst)
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["listing_check"].status == "done" and any("1 extracted file(s) compared" in n
                                                          for n in recs["listing_check"].notes)


def test_listing_arriving_later_is_compared_although_extraction_is_reused(env, tmp_path):
    case, manifest, settings, con, pbdir, ev = env
    it, lst = _listing_env(env, tmp_path, listing_size="9")
    r1 = run_pipeline(case, manifest, settings, con)
    assert {r.step_id: r.status for r in r1}["listing_check"] == "skipped"
    it.acquisition_listing = str(lst)  # attached on a later run; extract_triage is done and reused
    runs_before = sum(1 for r in _custody(case) if r["action"] == "parse" and r["args"][0] == "extract_triage")
    r2 = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    runs_after = sum(1 for r in _custody(case) if r["action"] == "parse" and r["args"][0] == "extract_triage")
    assert runs_after == runs_before  # extraction was reused, not redone
    assert r2["listing_check"].status == "partial"
    # unchanged pair: reused; a changed listing: compared again
    r3 = run_pipeline(case, manifest, settings, con)
    n3 = sum(1 for r in _custody(case) if r["action"] == "parse" and r["args"][0] == "listing_check")
    assert n3 == 1
    lst.write_text(lst.read_text(encoding="utf-8").replace(",9,", ",4,"), encoding="utf-8")
    r4 = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert r4["listing_check"].status == "done"
    # the extraction runs again (its input changed): the comparison follows it
    case.save_state("steps", {"E001": {k: v for k, v in case.load_state("steps")["E001"].items()
                                      if k != "extract_triage"}})
    run_pipeline(case, manifest, settings, con)
    n5 = sum(1 for r in _custody(case) if r["action"] == "parse" and r["args"][0] == "listing_check")
    assert n5 == 3


def test_hash_outputs_redescribes_missing_md5(tmp_path):
    import hashlib
    from dfir.activity import OutputFile
    from dfir.pipeline.base import StepOutput
    from dfir.pipeline.runner import _hash_outputs
    f = tmp_path / "o.txt"
    f.write_bytes(b"data")
    out = StepOutput(status="ok")
    out.outputs = [OutputFile(str(f), str(tmp_path), "o.txt", "text", 4, "stale-sha")]
    _hash_outputs(out)
    assert out.outputs[0].md5 == hashlib.md5(b"data").hexdigest()
    assert out.outputs[0].sha256 == hashlib.sha256(b"data").hexdigest()


# --- plan H2 task 5: loads run on the loader thread, in step-key order ---------------------------

def _wait_for(path, timeout=30):
    import time as _t
    end = _t.monotonic() + timeout
    while _t.monotonic() < end:
        if path.exists():
            return True
        _t.sleep(0.05)
    return False


def test_scheduler_starts_steps_while_a_load_runs(env, monkeypatch):
    """With one worker, step b can only start once a's process is done; a's load blocks until b has
    run, which only works if the scheduler does not wait for a's rows to be inserted."""
    import dfir.store.loader as ld
    case, manifest, settings, con, pbdir, _ = env
    settings.workers = 1
    _write_pb(pbdir, "t", [("a", "ok_parser", []), ("b", "marker_parser", [])])
    marker = case.work_dir / "E001" / "b" / "marker"
    seen = {}
    real = ld.replace_rows

    def slow_load(c, rows_file, eid, key, *a, **k):
        if key == "a":
            seen["b_started_during_load"] = _wait_for(marker)
        return real(c, rows_file, eid, key, *a, **k)
    monkeypatch.setattr(ld, "replace_rows", slow_load)
    recs = {r.step_id: r.status for r in run_pipeline(case, manifest, settings, con)}
    assert seen == {"b_started_during_load": True}
    assert recs == {"a": "done", "b": "done"}
    assert _count(con) == 3


def test_ids_follow_step_key_order_not_finish_order(env, tmp_path):
    case, manifest, settings, con, pbdir, _ = env
    settings.workers = 2
    _write_pb(pbdir, "t", [("a", "slow_rows_parser", []), ("b", "ok_parser", [])])
    recs = {r.step_id: r.status for r in run_pipeline(case, manifest, settings, con)}
    assert recs == {"a": "done", "b": "done"}
    got = con.execute("SELECT id, parser FROM events ORDER BY id").fetchall()
    assert got == [(1, "a"), (2, "a"), (3, "a"), (4, "b"), (5, "b"), (6, "b")]


def test_failed_load_fails_the_step_and_it_reloads_next_run(env, monkeypatch):
    import dfir.store.loader as ld
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("a", "ok_parser", []), ("b", "ok_parser", []), ("c", "after_parser", ["a"])])
    real = ld.replace_rows

    def failing(c, rows_file, eid, key, *a, **k):
        if key == "a":
            raise RuntimeError("disk gone")
        return real(c, rows_file, eid, key, *a, **k)
    monkeypatch.setattr(ld, "replace_rows", failing)
    act = ActivityLog(case.dir, "r1")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con, activity=act)}
    assert recs["a"].status == "failed" and recs["a"].notes[-1] == "row load failed: RuntimeError: disk gone"
    assert recs["b"].status == "done"
    assert recs["c"].status == "done"  # a's process succeeded: its artifacts were there to use
    assert case.load_state("steps")["E001"]["a"]["status"] == "failed"
    assert con.execute("SELECT DISTINCT parser FROM events").fetchall() == [("b",)]
    fin = _fin(load_activity(case.dir), "a")[0]
    assert fin["status"] == "failed" and "disk gone" in fin["error"]
    monkeypatch.setattr(ld, "replace_rows", real)
    recs = {r.step_id: r.status for r in run_pipeline(case, manifest, settings, con)}
    assert recs["a"] == "done"
    assert con.execute("SELECT parser, count(*) FROM events GROUP BY 1 ORDER BY 1").fetchall() == [("a", 3), ("b", 3)]


def test_interrupt_while_a_load_waits_leaves_the_step_unfinished(env, monkeypatch):
    """Ctrl-C while a's rows are being inserted: the load is cancelled and NOT committed, a is not
    recorded as done (its state says its rows are pending) and its activity record is finished as
    interrupted. The next run loads a's saved rows instead of running a again (a crash between a
    step's finish and its load resumes by loading)."""
    import threading
    import dfir.store.loader as ld
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("a", "ok_parser", [])])
    in_load = threading.Event()
    real = ld.replace_rows
    seen: dict = {}

    def slow(c, rows_file, eid, key, *a, **k):
        in_load.set()
        cancel = k["cancel"]
        end = time.monotonic() + 20
        pause = threading.Event()
        while not cancel() and time.monotonic() < end:  # the run is stopped meanwhile
            pause.wait(0.01)  # (time.sleep is patched below to stop the main loop)
        seen["cancelled"] = cancel()
        try:
            return real(c, rows_file, eid, key, *a, **k)  # must not commit anything now
        except ld.LoadCancelled:
            seen["raised"] = True
            raise
    monkeypatch.setattr(ld, "replace_rows", slow)
    real_sleep = runner.time.sleep

    def sl(x):
        if in_load.is_set():
            raise KeyboardInterrupt
        real_sleep(x)
    monkeypatch.setattr(runner.time, "sleep", sl)
    act = ActivityLog(case.dir, "r1")
    real_get = ld.RowLoader.get
    monkeypatch.setattr(ld.RowLoader, "get", lambda self, timeout=None: (
        (_ for _ in ()).throw(KeyboardInterrupt) if in_load.is_set() else real_get(self, timeout)))
    with pytest.raises(KeyboardInterrupt):
        run_pipeline(case, manifest, settings, con, activity=act)
    assert not [t for t in threading.enumerate() if t.name.startswith("dfir-loader") and t.is_alive()]
    assert seen == {"cancelled": True, "raised": True}
    assert _count(con) == 0  # the abandoned load committed nothing
    st = case.load_state("steps")["E001"]["a"]
    assert st["status"] == "pending_load" and st["pending"]["rows_file"].endswith("rows.jsonl")
    fin = _fin(load_activity(case.dir), "a")
    assert len(fin) == 1 and fin[0]["status"] == "interrupted"
    monkeypatch.setattr(ld, "replace_rows", real)
    monkeypatch.setattr(ld.RowLoader, "get", real_get)
    monkeypatch.setattr(runner.time, "sleep", real_sleep)
    # the next run loads a's saved rows: it does not run a again (its parser would now fail)
    _write_pb(pbdir, "t", [("a", "boom_parser", [])])
    act2 = ActivityLog(case.dir, "r2")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con, activity=act2)}
    assert recs["a"].status == "done" and recs["a"].notes == ["ok"] and _count(con) == 3
    st = case.load_state("steps")["E001"]["a"]
    assert st["status"] == "done" and "pending" not in st
    assert case.load_state("artifacts")["E001"]["a"] == {"n": 3}
    parse = [r for r in _custody(case) if r["action"] == "parse" and r["args"][0] == "a"]
    assert parse[-1]["status"] == "done" and parse[-1]["tool"] == "fake"


def test_long_rowless_step_does_not_hold_back_other_steps(env):
    """A step that never writes rows (a long hash) takes no place in the load order: b, which
    sorts after it, is loaded and saved as done while it still runs."""
    case, manifest, settings, con, pbdir, _ = env
    settings.workers = 2
    _write_pb(pbdir, "t", [("a", "wait_norows_parser", []), ("b", "ok_parser", [])])
    recs = {r.step_id: r.status for r in run_pipeline(case, manifest, settings, con)}
    assert recs == {"a": "done", "b": "done"}
    assert case.load_state("artifacts")["E001"]["a"] == {"b_done_while_running": True}
    assert _count(con) == 3


def test_requeue_style_delete_only_goes_through_the_loader(env, monkeypatch):
    """A row-emitting step that finishes without a rows file has its old rows removed by the
    loader (in queue order), not on the scheduler's connection."""
    import dfir.store.loader as ld
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("a", "ok_parser", [])])
    run_pipeline(case, manifest, settings, con)
    assert _count(con) == 3
    calls = []
    real = ld.replace_rows
    monkeypatch.setattr(ld, "replace_rows", lambda c, rows, eid, key, *a, **k: (
        calls.append((key, rows)), real(c, rows, eid, key, *a, **k))[1])
    monkeypatch.setattr(runner, "delete_rows", lambda *a: (_ for _ in ()).throw(AssertionError("main-thread delete")))
    _write_pb(pbdir, "t", [("a", "after_parser", [])])  # same step id, now without rows
    case.save_state("steps", {})
    recs = {r.step_id: r.status for r in run_pipeline(case, manifest, settings, con)}
    assert recs == {"a": "done"} and calls == [("a", None)] and _count(con) == 0


def test_rowless_step_never_deletes_on_the_scheduler_connection(env, monkeypatch):
    """A parser that never writes rows (hash) does no row delete at all: a delete on the main
    connection while the loader writes could conflict and fail the step."""
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("hash", "hash", []), ("a", "ok_parser", [])])
    monkeypatch.setattr(runner, "delete_rows", lambda *a: (_ for _ in ()).throw(RuntimeError("conflict")))
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["hash"].status == "done" and not recs["hash"].notes, recs["hash"].notes
    assert recs["a"].status == "done"


def _to_pending(case, sid, rel: bool = True) -> dict:
    """Turn the done step ``sid`` (an ok_parser step) back into "finished, rows not loaded yet"."""
    from dfir.activity import describe_file
    from dfir.pipeline.base import StepOutput
    work = case.work_dir / "E001" / sid
    rows = work / "rows.jsonl"
    out = StepOutput("done", rows, {"n": 3}, ["ok"], tool="fake",
                     outputs=[describe_file(rows, "jsonl", 3)])
    pend = runner._pending_payload(out, rows, "", None, "done", ["ok"],
                                   case_dir=case.dir if rel else None)
    if not rel:  # a payload written before the rows file's hash and relative path were kept
        pend.pop("rows_sha256", None)
    state = case.load_state("steps")
    state["E001"][sid] = {"status": "pending_load", "notes": ["ok"], "pending": pend}
    case.save_state("steps", state)
    return pend


def test_pending_rows_file_is_stored_relative_to_the_case(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("a", "ok_parser", [])])
    run_pipeline(case, manifest, settings, con)
    pend = _to_pending(case, "a")
    assert not pend["rows_file"].startswith(str(case.dir)) and pend["rows_file"].endswith("rows.jsonl")
    assert pend["rows_sha256"] == hashlib.sha256((case.work_dir / "E001" / "a" / "rows.jsonl").read_bytes()).hexdigest()


def test_tampered_pending_rows_are_not_loaded_the_step_runs_again(env):
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("a", "ok_parser", [])])
    run_pipeline(case, manifest, settings, con)
    _to_pending(case, "a")
    rows = case.work_dir / "E001" / "a" / "rows.jsonl"
    with rows.open("a", encoding="utf-8") as f:  # altered between the runs
        f.write(json.dumps({"kind": "event", "ts_utc": "2024-01-01T00:00:09Z", "artifact": "test",
                            "message": "planted"}) + "\n")
    _write_pb(pbdir, "t", [("a", "marker_parser", [])])
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert (case.work_dir / "E001" / "a" / "marker").is_file()  # it ran again
    assert recs["a"].status == "done" and any("SHA-256" in n for n in recs["a"].notes), recs["a"].notes
    assert con.execute("SELECT count(*) FROM events WHERE message = 'planted'").fetchone()[0] == 0


@pytest.mark.parametrize("rel", [True, False])
def test_pending_rows_still_load_after_the_case_folder_moved(env, rel):
    import os
    case, manifest, settings, con, pbdir, _ = env
    _write_pb(pbdir, "t", [("a", "ok_parser", [])])
    run_pipeline(case, manifest, settings, con)
    _to_pending(case, "a", rel=rel)
    con.close()
    new = case.dir.with_name("moved case")
    os.replace(case.dir, new)
    case2 = Case.at(new)
    con2 = open_store(case2.db_path)
    try:
        _write_pb(pbdir, "t", [("a", "boom_parser", [])])  # a rerun would fail
        recs = {r.step_id: r for r in run_pipeline(case2, manifest, settings, con2)}
        assert recs["a"].status == "done" and recs["a"].notes == ["ok"], recs["a"].notes
        assert _count(con2) == 3
    finally:
        con2.close()


def test_requeued_step_whose_rerun_fails_leaves_no_superseded_rows(env, monkeypatch):
    """b finished and its load waits behind a (key order); an answer re-queues b and the rerun
    fails: the superseded load must not land later (b would be failed with rows in the store)."""
    case, manifest, settings, con, pbdir, _ = env
    settings.workers = 2
    _write_pb(pbdir, "t", [("a", "wait_failed_rows_parser", []), ("b", "fail_second_parser", [])])
    monkeypatch.setattr(runner, "_ANSWER_STEPS", ("fail_second_parser",))

    class Answers:
        fired = False

        def poll(self):
            if self.fired:
                return []
            st = case.load_state("steps").get("E001", {}).get("b") or {}
            if st.get("status") == "pending_load":  # b finished, its load waits for a
                self.fired = True
                return ["E001"]
            return []

    answers = Answers()
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con, answers=answers)}
    assert answers.fired
    assert recs["a"].status == "done" and recs["b"].status == "failed"
    assert con.execute("SELECT count(*) FROM events WHERE parser = 'b'").fetchone()[0] == 0
    assert con.execute("SELECT count(*) FROM events WHERE parser = 'a'").fetchone()[0] == 3


def test_loader_spills_under_case_tmp_with_configured_limit(env):
    case, manifest, settings, con, pbdir, _ = env
    settings.loader_memory_limit = "512MB"
    _write_pb(pbdir, "t", [("a", "ok_parser", [])])
    run_pipeline(case, manifest, settings, con)
    assert (case.dir / "_system" / "tmp").is_dir()
    assert con.execute("SELECT current_setting('temp_directory')").fetchone()[0].replace("\\", "/") \
        == str(case.dir / "_system" / "tmp").replace("\\", "/")
    assert "488" in con.execute("SELECT current_setting('memory_limit')").fetchone()[0]


def _tests_on_path():
    import sys
    from pathlib import Path
    tests = str(Path(__file__).resolve().parents[1])
    if tests not in sys.path:
        sys.path.insert(0, tests)  # eztools.fake_ez, toolreg.fakes


@pytest.mark.skipif(__import__("os").name != "nt", reason="EZ tools are Windows tools")
def test_ez_resume_key_changes_with_tool_version(tmp_path):
    _tests_on_path()
    from eztools.fake_ez import install_fake_ez
    from dfir.pipeline.playbooks import PlaybookStep
    from dfir.toolreg import status as tstatus
    tstatus.clear_caches()
    tools = tmp_path / "dfir tools"
    st = PlaybookStep(id="ez_pecmd", parser="ez_pecmd", after=["extract_triage"])
    item = EvidenceItem("E001", tmp_path / "img.E01")
    settings = Settings(workers=1, tools={}, tools_dir=tools)
    missing = runner._resume_key(item, st, settings, {})
    assert missing == "ez:PECmd:unavailable:not_installed:prefetch=ez"
    install_fake_ez(tools, version="1.0")
    k1 = runner._resume_key(item, st, settings, {})
    assert k1.startswith("ez:PECmd:1.0:") and k1.endswith(":prefetch=ez:")
    install_fake_ez(tools, version="1.0.1")
    k2 = runner._resume_key(item, st, settings, {})
    assert k2.startswith("ez:PECmd:1.0.1:") and k2 != k1
    settings.artifact_engine = {**settings.artifact_engine, "prefetch": "both"}
    assert runner._resume_key(item, st, settings, {}).endswith(":prefetch=both:")


@pytest.mark.skipif(__import__("os").name != "nt", reason="EZ tools are Windows tools")
def test_ez_step_runs_through_the_pipeline_and_reuses_until_the_tool_changes(env, monkeypatch):
    _tests_on_path()
    from eztools.fake_ez import install_fake_ez
    from dfir.toolreg import status as tstatus
    case, manifest, settings, con, pbdir, _ = env
    tstatus.clear_caches()
    manifest.items[0].label = "E001 label"
    manifest.items[0].host = "HOST1"
    monkeypatch.setenv("FAKE_EZ_MODE", "ok")
    monkeypatch.delenv("FAKE_EZ_RECORD", raising=False)
    tools = case.dir.parent / "dfir tools"
    install_fake_ez(tools)
    settings.tools_dir = tools
    pre = case.extracted_dir / "E001 label" / "C" / "Windows" / "Prefetch"
    pre.mkdir(parents=True)
    (pre / "ALPHA.EXE-0000AAAA.pf").write_bytes(b"SCCA synthetic")
    _write_pb(pbdir, "t", [("ez_pecmd", "ez_pecmd", [])])
    recs = run_pipeline(case, manifest, settings, con)
    assert recs[0].status == "done", recs[0].notes
    assert _count(con) == 10
    assert (case.parsed_dir / "E001 label" / "ez" / "PECmd" / "C" / "pecmd.csv").is_file()
    run_pipeline(case, manifest, settings, con)  # same tool: reused
    install_fake_ez(tools, version="1.0.1")  # new tool version: parsed again, no duplicates
    run_pipeline(case, manifest, settings, con)
    runs = [r["args"][0] for r in _custody(case) if r["action"] == "parse"]
    assert runs.count("ez_pecmd") == 2 and _count(con) == 10


def test_ez_resume_key_error_is_empty(monkeypatch, tmp_path):
    from dfir.parsers import ez_step
    from dfir.pipeline.playbooks import PlaybookStep

    def boom(self, item, settings):
        raise RuntimeError("x")

    monkeypatch.setattr(ez_step.EzStep, "resume_key", boom)
    st = PlaybookStep(id="ez_pecmd", parser="ez_pecmd")
    assert runner._resume_key(EvidenceItem("E001", tmp_path / "i"), st,
                              Settings(workers=1, tools={}), {}) == ""


def test_dissect_group_resume_key_includes_engine(tmp_path, monkeypatch):
    from dfir.parsers import dissect_windows as dw
    from dfir.pipeline.playbooks import PlaybookStep
    # which EZ steps exist is fixed here (not whatever happens to be registered)
    monkeypatch.setattr(dw, "_ez_step_registered", lambda step: step in ("ez_pecmd", "ez_amcacheparser"))
    item = EvidenceItem("E001", tmp_path / "img.E01")
    params = {"group": "execution", "plugins": ["prefetch", "amcache.applications", "browser.history"]}
    st = PlaybookStep(id="dissect_execution", parser="dissect_windows", params=params,
                      expanded_from="dissect_windows")
    settings = Settings(workers=1, tools={})
    base_key = "params:" + json.dumps(params, sort_keys=True)
    key = runner._resume_key(item, st, settings, {})
    # the effective hand-over (engine ez AND the EZ step registered): browser's step (ez_sqlecmd) is not here
    assert key == base_key + "|engine:" + json.dumps(
        {"amcache.applications": "ez_amcacheparser", "prefetch": "ez_pecmd"}, sort_keys=True)
    settings.artifact_engine = {**settings.artifact_engine, "prefetch": "both", "amcache": "both"}
    assert runner._resume_key(item, st, settings, {}) == base_key  # both: the group still runs it
    settings.artifact_engine = {**settings.artifact_engine, "prefetch": "dissect", "amcache": "dissect"}
    assert runner._resume_key(item, st, settings, {}) == base_key
    plain = PlaybookStep(id="dissect_accounts", parser="dissect_windows",
                         params={"group": "accounts", "plugins": ["users"]})
    assert runner._resume_key(item, plain, settings, {}) == "params:" + json.dumps(
        {"group": "accounts", "plugins": ["users"]}, sort_keys=True)


def test_dissect_group_resume_key_changes_when_an_ez_step_is_registered(tmp_path, monkeypatch):
    # Important 2: a later task registering ez_sqlecmd hands browser over: the group reruns
    from dfir.parsers import dissect_windows as dw
    from dfir.pipeline.playbooks import PlaybookStep
    item = EvidenceItem("E001", tmp_path / "img.E01")
    st = PlaybookStep(id="dissect_execution", parser="dissect_windows",
                      params={"group": "execution", "plugins": ["prefetch", "browser.history"]})
    settings = Settings(workers=1, tools={})
    monkeypatch.setattr(dw, "_ez_step_registered", lambda step: step == "ez_pecmd")
    before = runner._resume_key(item, st, settings, {})
    assert before.endswith("|engine:" + json.dumps({"prefetch": "ez_pecmd"}, sort_keys=True))
    monkeypatch.setattr(dw, "_ez_step_registered", lambda step: step in ("ez_pecmd", "ez_sqlecmd"))
    after = runner._resume_key(item, st, settings, {})
    assert after != before
    assert after.endswith("|engine:" + json.dumps({"browser.history": "ez_sqlecmd",
                                                   "prefetch": "ez_pecmd"}, sort_keys=True))


@pytest.mark.skipif(__import__("os").name != "nt", reason="EZ tools are Windows tools")
def test_ez_step_reruns_when_the_extraction_it_follows_reruns(env, monkeypatch):
    # Important 3: a step that ran with no input runs again once extract_triage runs again
    _tests_on_path()
    from eztools.fake_ez import install_fake_ez
    from dfir.toolreg import status as tstatus
    case, manifest, settings, con, pbdir, _ = env
    tstatus.clear_caches()
    record = case.dir.parent / "argv log.jsonl"
    monkeypatch.setenv("FAKE_EZ_MODE", "ok")
    monkeypatch.setenv("FAKE_EZ_TOOL", "NoCannedOutput")  # no canned CSV: exits 0 with no records
    monkeypatch.setenv("FAKE_EZ_RECORD", str(record))
    tools = case.dir.parent / "dfir tools"
    install_fake_ez(tools, "JLECmd")
    settings.tools_dir = tools
    _write_raw_pb(pbdir, "t", "  - {id: extract, parser: jl_extract_parser}\n"
                              "  - {id: ez_jle, parser: ez_jle_fake, after: [extract]}\n")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["extract"].status == "failed"
    assert recs["ez_jle"].status == "done"
    assert recs["ez_jle"].notes[0].startswith("no JLECmd input in 02_extracted and Dissect has no jumplist")
    assert not record.exists()
    (case.dir / "make_input").write_text("x", encoding="utf-8")
    recs = {r.step_id: r for r in run_pipeline(case, manifest, settings, con)}
    assert recs["extract"].status == "done"
    assert recs["ez_jle"].status == "done" and "no data: JLECmd found no records" in recs["ez_jle"].notes
    assert len(record.read_text(encoding="utf-8").splitlines()) == 1  # the tool ran on the new input
    run_pipeline(case, manifest, settings, con)  # nothing reran: the EZ step is reused
    runs = [r["args"][0] for r in _custody(case) if r["action"] == "parse"]
    assert runs.count("ez_jle") == 2 and runs.count("extract") == 2


def test_extract_triage_resume_key_follows_its_targets_and_caps(tmp_path):
    from dfir.parsers.extract_triage import ExtractTriage, ExtractTriageLinux
    item = EvidenceItem("E001", tmp_path / "i")
    s = Settings(workers=1, tools={})
    win, lin = ExtractTriage().resume_key(item, s), ExtractTriageLinux().resume_key(item, s)
    assert win.startswith("extract:triage_targets:") and lin.startswith("extract:linux_triage_targets:")
    s.triage_targets = [*s.triage_targets, "Windows/Temp/*.dll"]
    assert ExtractTriage().resume_key(item, s) != win
    assert ExtractTriageLinux().resume_key(item, s) == lin  # the Linux class reads its own targets
    s.linux_triage_targets = [*s.linux_triage_targets, "etc/extra.conf"]
    assert ExtractTriageLinux().resume_key(item, s) != lin
    k = ExtractTriage().resume_key(item, s)
    s.extract_max_bytes = {**s.extract_max_bytes, "default": 1}
    assert ExtractTriage().resume_key(item, s) != k
    st = __import__("dfir.pipeline.playbooks", fromlist=["PlaybookStep"]).PlaybookStep(
        id="extract_triage", parser="extract_triage")
    assert runner._resume_key(item, st, s, {}).startswith("extract:triage_targets:")


def test_changed_triage_targets_rerun_extraction_and_its_followers(env):
    case, manifest, settings, con, pbdir, ev = env
    _write_pb(pbdir, "t", [("extract_triage", "fake_extract", []), ("ez_like", "follow_parser", ["extract_triage"])])

    def runs(step):
        return sum(1 for r in _custody(case) if r["action"] == "parse" and r["args"][0] == step)

    run_pipeline(case, manifest, settings, con)
    assert (runs("extract_triage"), runs("ez_like")) == (1, 1)
    run_pipeline(case, manifest, settings, con)  # nothing changed: both reused
    assert (runs("extract_triage"), runs("ez_like")) == (1, 1)
    settings.triage_targets = [*settings.triage_targets, "Windows/Temp/*.dll"]
    run_pipeline(case, manifest, settings, con)  # the targets changed: extraction and its follower again
    assert (runs("extract_triage"), runs("ez_like")) == (2, 2)
    run_pipeline(case, manifest, settings, con)
    assert (runs("extract_triage"), runs("ez_like")) == (2, 2)
