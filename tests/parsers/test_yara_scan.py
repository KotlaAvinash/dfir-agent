"""yara_scan step: synthetic rule files (a benign marker, built at runtime) in a user registry rule
set, synthetic extracted files. Every path lives under ``tmp_path / "dfir tools"`` (spaces)."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # tests/: toolreg.fakes

from toolreg.fakes import spaced, write_lock  # noqa: E402

from dfir.export.parsed import categorise  # noqa: E402
from dfir.intake.manifest import EvidenceItem  # noqa: E402
from dfir.parsers.yara_scan import YaraScan  # noqa: E402
from dfir.pipeline.base import StepContext, get_parser  # noqa: E402
from dfir.settings import Settings  # noqa: E402
from dfir.store.artifacts import write_index_part  # noqa: E402
from dfir.store.loader import load_rows  # noqa: E402
from dfir.store.schema import open_store  # noqa: E402
from dfir.toolreg import status as tstatus  # noqa: E402

yara = pytest.importorskip("yara")

MARK = "DFIR_TEST_" + "MARKER_123"  # a benign marker, built at runtime
RULE = (
    "rule Test_Marker : T1059 demo {\n"
    "  meta:\n"
    '    description = "synthetic test rule"\n'
    '    author = "dfir tests"\n'
    '    reference = "https://example.invalid/rule"\n'
    "    score = 85\n"
    '    other = "not kept"\n'
    "  strings:\n"
    f'    $m = "{MARK}"\n'
    "  condition:\n"
    "    $m\n"
    "}\n")
RULESET = {"name": "test-rules", "version": "1", "kind": "rules", "description": "synthetic rules",
           "source": {"url": "https://example.invalid/test-rules.zip", "sha256": "a" * 64},
           "install": {"dir": "yara/test-rules", "rules_glob": "*.yar"}}


def _rows(out) -> list[dict]:
    if out.rows_file is None or not Path(out.rows_file).is_file():
        return []
    return [json.loads(x) for x in Path(out.rows_file).read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def world(tmp_path):
    tstatus.clear_caches()
    base = spaced(tmp_path)

    def make(rules: dict[str, str] | None = None, *, installed=True, max_bytes=268435456):
        root = base / "tools root"
        user = base / "user tools"
        user.mkdir(parents=True, exist_ok=True)
        (user / "rules.yaml").write_text(yaml.safe_dump({"tools": [RULESET]}, sort_keys=False), encoding="utf-8")
        folder = root / "yara" / "test-rules"
        folder.mkdir(parents=True, exist_ok=True)
        for name, text in (rules if rules is not None else {"test rules.yar": RULE}).items():
            (folder / name).write_text(text, encoding="utf-8")
        write_lock(root, {"test-rules": {"version": "1"}} if installed else {})
        case = base / "my case"
        ex = case / "02_extracted" / "E001 label"
        docs = ex / "C" / "Users" / "bob smith"
        docs.mkdir(parents=True, exist_ok=True)
        hit = docs / "note file.txt"
        hit.write_bytes(b"prefix " + MARK.encode() + b" suffix")
        (docs / "clean.txt").write_bytes(b"nothing to see")
        loose = ex / "loose dir" / "other hit.bin"
        loose.parent.mkdir(parents=True, exist_ok=True)
        loose.write_bytes(MARK.encode())  # not in the extraction index
        data = hit.read_bytes()
        write_index_part(ex / "_index.csv", [{
            "path_in_image": "C:/Users/bob smith/note file.txt",
            "extracted_path": "02_extracted/E001 label/C/Users/bob smith/note file.txt",
            "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "md5": hashlib.md5(data).hexdigest(), "mtime_utc": "2024-05-01T10:00:00Z",
            "status": "done", "step": "extract_triage"}])
        work = case / "work" / "E001" / "yara_scan"
        work.mkdir(parents=True, exist_ok=True)
        st = Settings(workers=1, tools={}, tools_dir=root, user_tools_dir=user, yara_rule_sets=["test-rules"],
                      yara_max_file_bytes=max_bytes)
        ctx = StepContext(case, work, st, extract_dir=ex, parsed_dir=case / "03_parsed" / "E001 label",
                          timeout_s=300)
        item = EvidenceItem("E001", base / "image.E01", host="HOST1")
        return item, ctx, hit, loose

    yield make
    tstatus.clear_caches()


def test_registered():
    assert isinstance(get_parser("yara_scan"), YaraScan)
    assert YaraScan.follows_inputs is True


def test_yara_scan_detection_rows(world):
    item, ctx, hit, loose = world()
    out = YaraScan().run(item, ctx)
    assert out.status == "done", out.notes
    rows = _rows(out)
    assert len(rows) == 2, rows
    by_path = {r["event"]["object_path"]: r for r in rows}
    d = by_path["C:/Users/bob smith/note file.txt"]
    assert d["kind"] == "detection"
    assert d["rule_id"] == "test-rules:Test_Marker" and d["rule_name"] == "Test_Marker"
    assert d["severity"] == "high" and d["mitre"] == ["T1059"]
    ev = d["event"]
    data = hit.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    assert ev["artifact"] == "yara" and ev["event_type"] == "yara_match" and ev["host"] == "HOST1"
    assert ev["ts_utc"] == "2024-05-01T10:00:00+00:00"
    assert ev["message"] == "YARA Test_Marker matched C:/Users/bob smith/note file.txt (score 85)"
    x = ev["extra"]
    assert x["file_sha256"] == sha and x["file_md5"] == hashlib.md5(data).hexdigest()
    assert x["extracted_path"] == "02_extracted/E001 label/C/Users/bob smith/note file.txt"
    assert x["tags"] == ["T1059", "demo"]
    assert x["meta"] == {"description": "synthetic test rule", "author": "dfir tests",
                         "reference": "https://example.invalid/rule", "score": 85}
    assert x["strings"] == [{"identifier": "$m", "offset": 7, "data": MARK.encode().hex()[:64]}]
    assert ev["raw_ref"] == ("E001:yara:test-rules:Test_Marker:02_extracted/E001 label/C/Users/bob smith/"
                             f"note file.txt#sha256={sha}")
    # a file the index does not know: hashes computed, no time, path relative to the extract folder
    o = by_path["loose dir/other hit.bin"]["event"]
    ldata = loose.read_bytes()
    assert o["ts_utc"] is None
    assert o["extra"]["file_sha256"] == hashlib.sha256(ldata).hexdigest()
    assert o["extra"]["file_md5"] == hashlib.md5(ldata).hexdigest()
    assert o["extra"]["extracted_path"] == "02_extracted/E001 label/loose dir/other hit.bin"
    assert out.tool == "yara-python" and out.tool_version
    names = {Path(o.path).name: o for o in out.outputs}
    assert names["rows.jsonl"].rows == 2


def test_yara_scan_severity_and_mitre_from_meta(world):
    rule = RULE.replace("score = 85", "score = 45").replace(": T1059 demo", "").replace(
        '"synthetic test rule"', '"see T1027.002 and T1059"')
    item, ctx, _hit, _loose = world({"r.yar": rule})
    rows = _rows(YaraScan().run(item, ctx))
    assert rows and all(r["severity"] == "low" and r["mitre"] == ["T1027.002", "T1059"] for r in rows)
    no_score = RULE.replace("    score = 85\n", "")
    item, ctx, _hit, _loose = world({"r.yar": no_score})
    rows = _rows(YaraScan().run(item, ctx))
    assert rows and all(r["severity"] == "medium" for r in rows)
    assert all(r["event"]["message"].endswith("(no score)") for r in rows)


def test_yara_scan_skips_big_files_and_bad_rule_file(world):
    item, ctx, hit, _loose = world({"good.yar": RULE, "bad.yar": "rule Broken { condition: nope_nope }\n"},
                                   max_bytes=25)
    out = YaraScan().run(item, ctx)
    assert out.status == "partial", out.notes  # a rule file did not compile
    assert any("bad.yar" in n and "did not compile" in n for n in out.notes), out.notes
    assert any("larger than 25 bytes" in n and "not scanned" in n for n in out.notes), out.notes
    rows = _rows(out)
    # note file.txt (34 bytes) is skipped; other hit.bin (20 bytes) still matches the good file
    assert [r["event"]["object_path"] for r in rows] == ["loose dir/other hit.bin"]
    assert rows[0]["rule_id"] == "test-rules:Test_Marker"


def test_yara_scan_no_rules_note(world):
    item, ctx, _hit, _loose = world(installed=False)
    out = YaraScan().run(item, ctx)
    assert out.status == "done" and _rows(out) == []
    assert any("no YARA rules installed (run dfir tools update)" in n for n in out.notes), out.notes
    item, ctx, _hit, _loose = world()
    ctx.settings.yara_rule_sets = []
    out = YaraScan().run(item, ctx)
    assert out.status == "done" and any("no YARA rules installed" in n for n in out.notes)


def test_yara_scan_resume_key(world):
    item, ctx, _hit, _loose = world()
    k1 = YaraScan().resume_key(item, ctx.settings)
    assert k1.startswith(f"yara:{yara.__version__}:")
    folder = ctx.settings.tools_dir / "yara" / "test-rules"
    (folder / "test rules.yar").write_text(RULE + "\n// changed\n", encoding="utf-8")
    tstatus.clear_caches()
    assert YaraScan().resume_key(item, ctx.settings) != k1


def test_yara_scan_detection_is_on_disk_before_the_next_files(world, monkeypatch):
    """A detection followed by many files without a match: it must reach rows.jsonl at once (a step
    killed while the scan goes on keeps it)."""
    from dfir.parsers import yara_scan as ys
    item, ctx, _hit, _loose = world()
    many = ctx.extract_dir / "zz many"
    many.mkdir()
    for i in range(40):
        (many / f"f{i:03d}.txt").write_bytes(b"nothing here %d" % i)
    seen: list[int] = []
    real = ys._match

    def spy(rules, path, data, externals):
        if path.parent.name == "zz many":  # sorted after both hits
            seen.append(len(ctx.work_dir.joinpath("rows.jsonl").read_text(encoding="utf-8").splitlines()))
        return real(rules, path, data, externals)

    monkeypatch.setattr(ys, "_match", spy)
    out = YaraScan().run(item, ctx)
    assert out.status == "done", out.notes
    assert len(seen) == 40 and all(n == 2 for n in seen), seen


def test_yara_scan_externals_filename_rule(world):
    rule = ("rule By_Name {\n  condition:\n    filename == \"note file.txt\" and extension == \".txt\"\n"
            "    and filepath contains \"\\\\Users\\\\bob smith\\\\\" and owner == \"\" and filetype == \"\"\n}\n")
    item, ctx, _hit, _loose = world({"names.yar": rule})
    out = YaraScan().run(item, ctx)
    assert out.status == "done", out.notes
    rows = _rows(out)
    assert [r["event"]["object_path"] for r in rows] == ["C:/Users/bob smith/note file.txt"]


def test_yara_scan_combines_rule_files_and_dedups_fallback(world):
    from dfir.parsers import yara_scan as ys
    other = RULE.replace("Test_Marker", "Other_Marker")
    item, ctx, _hit, _loose = world({"a.yar": RULE, "b.yar": other})
    sets, _ = ys._rule_sets(ctx.settings)
    compiled, notes, bad = ys._compile(yara, sets)
    assert len(compiled) == 1 and compiled[0][2] == 2 and not bad  # one ruleset through include
    rows = _rows(YaraScan().run(item, ctx))
    assert sorted({r["rule_id"] for r in rows}) == ["test-rules:Other_Marker", "test-rules:Test_Marker"]
    assert len(rows) == 4  # 2 files x 2 rules
    # the same rule name in two files: the combined compile fails, each file runs on its own, and one
    # file and one rule still give one detection
    item, ctx, _hit, _loose = world({"a.yar": RULE, "b.yar": RULE})
    sets, _ = ys._rule_sets(ctx.settings)
    compiled, notes, bad = ys._compile(yara, sets)
    assert len(compiled) == 2 and not bad
    out = YaraScan().run(item, ctx)
    rows = _rows(out)
    assert out.status == "done", out.notes
    assert sorted(r["event"]["object_path"] for r in rows) == ["C:/Users/bob smith/note file.txt",
                                                               "loose dir/other hit.bin"]


def test_yara_scan_unhashable_file_note(world, monkeypatch):
    from dfir.parsers import yara_scan as ys

    def boom(path, fmt, rows=None):
        raise OSError("locked")

    monkeypatch.setattr(ys, "describe_file", boom)
    item, ctx, _hit, _loose = world()
    out = YaraScan().run(item, ctx)
    loose = next(r for r in _rows(out) if r["event"]["object_path"] == "loose dir/other hit.bin")
    assert loose["event"]["raw_ref"].endswith("other hit.bin#sha256=unhashed")
    assert loose["event"]["extra"]["file_sha256"] is None
    assert any("1 matched file(s) could not be hashed" in n for n in out.notes), out.notes


def test_yara_scan_stops_at_its_deadline(world, monkeypatch):
    import time as _time
    from dfir.parsers import yara_scan as ys
    item, ctx, _hit, _loose = world()
    many = ctx.extract_dir / "zz many"
    many.mkdir()
    for i in range(20):
        (many / f"f{i:03d}.txt").write_bytes(b"x")
    monkeypatch.setattr(ys, "_MARGIN_S", 60)
    monkeypatch.setattr(ys, "_MIN_BUDGET_S", 0)
    ctx.timeout_s = 61  # one second for the scan
    real = ys._match

    def slow(rules, path, data, externals):
        _time.sleep(0.3)
        return real(rules, path, data, externals)

    monkeypatch.setattr(ys, "_match", slow)
    t0 = _time.monotonic()
    out = YaraScan().run(item, ctx)
    assert _time.monotonic() - t0 < 5
    assert out.status == "partial", out.notes
    note = next(n for n in out.notes if "not scanned: the step's time budget" in n)
    assert int(note.split()[0]) >= 10


def test_yara_detection_loads_into_store(world, tmp_path):
    item, ctx, _hit, _loose = world()
    out = YaraScan().run(item, ctx)
    con = open_store(tmp_path / "c.duckdb")
    assert load_rows(con, out.rows_file, "E001", "yara_scan") == 2
    assert con.execute("select count(*) from detections where parser = 'yara_scan'").fetchone()[0] == 2
    ev_id = con.execute("select event_ids[1] from detections where rule_id = 'test-rules:Test_Marker' "
                        "order by id limit 1").fetchone()[0]
    art, etype, cat, fam = con.execute(
        f"select artifact, event_type, category, family from events where id = {ev_id}").fetchone()
    assert (art, etype) == ("yara", "yara_match")
    assert (cat, fam) == categorise("yara") == ("edr", "edr")
    assert con.execute("select mitre[1], severity from detections limit 1").fetchone() == ("T1059", "high")
