"""Generic registry-tool step (``registry_tool``), run against fake user tools (``.cmd`` launchers of a
python script) declared in a user registry folder. Every path lives under ``tmp_path / "dfir tools"``
(spaces)."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # tests/: toolreg.fakes

from toolreg.fakes import sha256, spaced, write_cmd_tool, write_lock  # noqa: E402

from dfir.activity import describe_file  # noqa: E402
from dfir.intake.manifest import EvidenceItem  # noqa: E402
from dfir.parsers.registry_tool import RegistryTool  # noqa: E402
from dfir.pipeline.base import StepContext, get_parser  # noqa: E402
from dfir.pipeline.playbooks import load_playbook  # noqa: E402
from dfir.settings import Settings, load_settings  # noqa: E402
from dfir.toolreg import status as tstatus  # noqa: E402

windows_only = pytest.mark.skipif(os.name != "nt", reason="registry cli tools are Windows tools")

FAKE = r'''
import json, os, sys, time
from pathlib import Path
argv = sys.argv[1:]
mode = os.environ.get("FAKE_RT_MODE", "csv")


def opt(flag):
    for i, a in enumerate(argv[:-1]):
        if a == flag:
            return argv[i + 1]
    return None


src, out = opt("-i"), opt("-o")
if src is None or out is None or not Path(src).exists():
    print("fake: bad arguments", argv, file=sys.stderr)
    sys.exit(1)
Path(out).parent.mkdir(parents=True, exist_ok=True)
if mode == "csv":
    Path(out).write_text(
        "Created,Modified,Owner,Proc,Path,Extra\n"
        ",2024-03-01 10:00:00,bob,evil.exe," + src + ",x\n"
        "2024-03-02 11:00:00,,alice,good.exe," + src + ",\n", encoding="utf-8")
elif mode == "json":
    Path(out).write_text(json.dumps({"result": {"items": [
        {"When": "2024-04-01T08:00:00Z", "Proc": "a.exe", "Nested": {"k": [1, 2]}},
        {"When": "", "Proc": None, "Count": 7},
        "just a string"]}}), encoding="utf-8")
elif mode == "raw":
    Path(out).write_text("synthetic report line\n", encoding="utf-8")
    print("synthetic stdout")
elif mode == "sleep":
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("Created,Proc\n2024-03-01 10:00:00,evil.exe\n")
        fh.flush()
        os.fsync(fh.fileno())
    print("working...", flush=True)
    time.sleep(600)
print("fake done")
'''

ENTRY = {"name": "my-tool", "version": "1.2", "kind": "cli", "description": "A synthetic user tool",
         "source": {"url": "https://example.invalid/my-tool.zip", "sha256": "c" * 64},
         "install": {"dir": "mytool", "exe": "mytool.exe"}, "pipeline": True,
         "run": {"args": ["-i", "{input}", "-o", "{out_dir}/{name}.csv"], "input_flag_mode": "each_file",
                 "inputs": ["Users/*/*.exe"]},
         "output": {"format": "csv", "artifact": "my_tool", "ts": ["Created", "Modified"],
                    "fields": {"user": "Owner", "process": "Proc", "object_path": "Path",
                               "message": "{Proc} by {Owner} at {Path}{Nope}"}}}


def _rows(out) -> list[dict]:
    if out.rows_file is None or not Path(out.rows_file).is_file():
        return []
    return [json.loads(x) for x in Path(out.rows_file).read_text(encoding="utf-8").splitlines()]


def _outputs(out) -> dict:
    return {Path(o.path).name: o for o in out.outputs}


@pytest.fixture
def world(tmp_path, monkeypatch):
    tstatus.clear_caches()
    base = spaced(tmp_path)

    def make(entry: dict | None = None, *, mode="csv", installed=True, timeout_s=300):
        entry = entry or ENTRY
        monkeypatch.setenv("FAKE_RT_MODE", mode)
        root = base / "tools root"
        user = base / "user tools"
        user.mkdir(parents=True, exist_ok=True)
        (user / "mine.yaml").write_text(yaml.safe_dump({"tools": [entry]}, sort_keys=False), encoding="utf-8")
        cmd = write_cmd_tool(root / entry["install"]["dir"], "mytool", FAKE)
        locks = {}
        if installed:
            locks[entry["name"]] = {"exe": cmd.name, "signature": "Valid", "version": "1.2",
                                    "exe_sha256": sha256(cmd.read_bytes())}
        write_lock(root, locks)
        case = base / "my case"
        ex = case / "02_extracted" / "E001 label"
        users = ex / "C" / "Users" / "bob smith"
        users.mkdir(parents=True, exist_ok=True)
        (users / "evil file.exe").write_bytes(b"MZ synthetic")
        (ex / "_index.csv").write_text("x\n", encoding="utf-8")
        work = case / "work" / "E001" / "tool_my_tool"
        work.mkdir(parents=True, exist_ok=True)
        st = Settings(workers=1, tools={}, tools_dir=root, user_tools_dir=user)
        ctx = StepContext(case, work, st, extract_dir=ex, parsed_dir=case / "03_parsed" / "E001 label",
                          params={"group": "my_tool", "plugins": [entry["name"]]}, timeout_s=timeout_s)
        item = EvidenceItem("E001", base / "image.E01", host="HOST1")
        return item, ctx, cmd, users / "evil file.exe"

    yield make
    tstatus.clear_caches()


def test_registered():
    assert isinstance(get_parser("registry_tool"), RegistryTool)
    assert RegistryTool.follows_inputs is True


@windows_only
def test_registry_tool_csv_user_tool_rows(world):
    item, ctx, cmd, evil = world()
    out = RegistryTool().run(item, ctx)
    assert out.status == "done", out.notes
    rows = _rows(out)
    assert len(rows) == 2
    raw = ctx.parsed_dir / "tools" / "my-tool" / "1"
    assert (raw / "my-tool.csv").is_file()
    a, b = rows
    assert a["artifact"] == "my_tool" and a["kind"] == "event" and a["host"] == "HOST1"
    assert a["ts_utc"] == "2024-03-01T10:00:00+00:00"  # Created empty: Modified wins
    assert a["extra"]["ts_column"] == "Modified"
    assert b["ts_utc"] == "2024-03-02T11:00:00+00:00"
    assert a["user"] == "bob" and a["process"] == "evil.exe"
    assert a["object_path"] == "C:\\Users\\bob smith\\evil file.exe"  # path in the image
    assert a["extra"]["Path"] == str(evil)  # the raw value is kept
    assert a["message"] == f"evil.exe by bob at {evil}"  # unknown {Nope} -> ""
    assert a["raw_ref"].startswith("E001:tool:")
    assert a["raw_ref"] == "E001:tool:my-tool:03_parsed/E001 label/tools/my-tool/1/my-tool.csv#L2"
    assert out.tool == "my-tool" and out.tool_version == "1.2"
    # literal text around a placeholder is kept as written ("{out_dir}/{name}.csv")
    assert out.command == [os.path.abspath(cmd), "-i", str(evil), "-o", str(raw) + "/my-tool.csv"]
    assert out.artifacts["engine"] == "registry"
    outs = _outputs(out)
    assert outs["rows.jsonl"].rows == 2 and outs["my-tool.csv"].rows == 2


@windows_only
def test_registry_tool_json_records_path(world):
    entry = {**ENTRY, "run": {**ENTRY["run"], "args": ["-i", "{input}", "-o", "{out_file}"]},
             "output": {"format": "json", "records": "result.items", "artifact": "my_json", "ts": ["When"],
                        "fields": {"process": "Proc", "message": "ran {Proc} {Count}"}}}
    item, ctx, _cmd, _evil = world(entry, mode="json")
    out = RegistryTool().run(item, ctx)
    assert out.status == "done", out.notes
    rows = _rows(out)
    assert len(rows) == 3
    a, b, c = rows
    assert a["ts_utc"] == "2024-04-01T08:00:00+00:00" and a["process"] == "a.exe"
    assert a["message"] == "ran a.exe "
    assert a["extra"]["Nested"] == {"k": [1, 2]}  # raw values are not altered
    assert b["ts_utc"] is None and b["message"] == "ran  7" and b["extra"]["Count"] == 7
    assert c["extra"]["value"] == "just a string"
    assert a["raw_ref"].endswith("/tools/my-tool/1/my-tool.json#result.items[0]")
    assert c["raw_ref"].endswith("#result.items[2]")
    assert _outputs(out)["my-tool.json"].rows == 3


@windows_only
def test_registry_tool_raw_only_declares_outputs(world):
    entry = {**ENTRY, "run": {**ENTRY["run"], "args": ["-i", "{input}", "-o", "{out_dir}/report.txt"],
                              "stdout": "stdout.txt"},
             "output": {"format": "raw"}}
    item, ctx, _cmd, _evil = world(entry, mode="raw")
    out = RegistryTool().run(item, ctx)
    assert out.status == "done", out.notes
    assert _rows(out) == []
    outs = _outputs(out)
    report = ctx.parsed_dir / "tools" / "my-tool" / "1" / "report.txt"
    # declared here (format by extension); the step process hashes declared files (sha256 + md5)
    assert outs["report.txt"].format == "text" and Path(outs["report.txt"].path) == report
    d = describe_file(Path(outs["report.txt"].path), outs["report.txt"].format)
    assert d.sha256 == hashlib.sha256(report.read_bytes()).hexdigest()
    assert d.md5 == hashlib.md5(report.read_bytes()).hexdigest()
    assert "synthetic stdout" in (report.parent / "stdout.txt").read_text(encoding="utf-8")
    assert "stdout.txt" in outs and outs["rows.jsonl"].rows == 0
    assert any("raw output only" in n for n in out.notes), out.notes
    assert not any(n.startswith("no data") for n in out.notes)


@windows_only
def test_registry_tool_timeout_partial(world):
    entry = {**ENTRY, "run": {**ENTRY["run"], "timeout_s": 3},
             "output": {"format": "csv", "ts": ["Created"], "fields": {"process": "Proc"}}}
    item, ctx, _cmd, _evil = world(entry, mode="sleep")
    t0 = time.monotonic()
    out = RegistryTool().run(item, ctx)
    assert time.monotonic() - t0 < 60  # the 600 s sleeper was killed
    assert out.status == "partial", out.notes
    assert [r["process"] for r in _rows(out)] == ["evil.exe"]  # the rows written before the kill
    assert any("timed out after 3s" in n and "working..." in n for n in out.notes), out.notes


@windows_only
def test_registry_tool_exit_nonzero_without_output_failed(world):
    entry = {**ENTRY, "run": {**ENTRY["run"], "args": ["-o", "{out_dir}/x.csv"]}}  # no -i: exit 1
    item, ctx, _cmd, _evil = world(entry)
    out = RegistryTool().run(item, ctx)
    assert out.status == "failed"
    assert any("exited 1" in n and "bad arguments" in n for n in out.notes), out.notes


@windows_only
def test_registry_tool_unavailable_notes(world):
    item, ctx, _cmd, _evil = world(installed=False)
    out = RegistryTool().run(item, ctx)
    assert out.status == "done"
    assert _rows(out) == []
    assert any("my-tool unavailable (not_installed" in n and "dfir.toolreg.install --tools my-tool" in n
               for n in out.notes), out.notes


@windows_only
def test_registry_tool_no_input_note(world):
    entry = {**ENTRY, "run": {**ENTRY["run"], "inputs": ["Nowhere/*.bin"]}}
    item, ctx, _cmd, _evil = world(entry)
    out = RegistryTool().run(item, ctx)
    assert out.status == "done" and _rows(out) == []
    assert any("no my-tool input in 02_extracted" in n for n in out.notes), out.notes


@windows_only
def test_registry_tool_dir_mode_one_run_per_folder(world):
    entry = {**ENTRY, "run": {**ENTRY["run"], "args": ["-i", "{input_dir}", "-o", "{out_dir}/{name}.csv"],
                              "input_flag_mode": "dir", "inputs": ["Users/*/*.exe", "Users/*/*.dll"]}}
    item, ctx, _cmd, evil = world(entry)
    (evil.parent / "x.dll").write_bytes(b"MZ")
    other = evil.parent.parent / "alice"
    other.mkdir()
    (other / "y.exe").write_bytes(b"MZ")
    out = RegistryTool().run(item, ctx)
    assert out.status == "done", out.notes
    assert len(_rows(out)) == 4  # two folders, two rows each
    assert sorted(p.name for p in (ctx.parsed_dir / "tools" / "my-tool").iterdir()) == ["1", "2"]


@windows_only
def test_registry_tool_resume_key_and_describe(world):
    item, ctx, cmd, evil = world()
    params = ctx.params
    k1 = RegistryTool().resume_key(item, ctx.settings, params=params)
    assert k1.startswith("tool:my-tool:1.2:")
    st = ctx.settings
    entry2 = {**ENTRY, "output": {**ENTRY["output"], "artifact": "other"}}
    (st.user_tools_dir / "mine.yaml").write_text(yaml.safe_dump({"tools": [entry2]}, sort_keys=False),
                                                encoding="utf-8")
    tstatus.clear_caches()
    k2 = RegistryTool().resume_key(item, st, params=params)
    assert k2 != k1  # the output spec is part of the key
    d = RegistryTool().describe(item, ctx)
    assert d["tool"] == "my-tool" and d["tool_version"] == "1.2" and d["command"][1:3] == ["-i", str(evil)]


@pytest.mark.parametrize("pattern", ["../../*.txt", "Users/../../x", "Users/{a,..}/x", "C:/Windows/*",
                                     "C:x", "/Windows/*", "\\Windows\\*", "Users\\*\\x", "$MFT:$DATA"])
def test_registry_rejects_inputs_outside_the_drive_root(pattern):
    from dfir.toolreg.registry import check_entry
    raw = {**ENTRY, "run": {**ENTRY["run"], "inputs": ["Users/*/*.exe", pattern]}}
    for origin in ("user:mine.yaml", "builtin:x.yaml"):
        with pytest.raises(ValueError, match="run.inputs"):
            check_entry(raw, origin)


def test_builtin_registry_inputs_still_load():
    from dfir.toolreg.registry import load_registry
    reg = load_registry(None)
    assert reg.get("PECmd") is not None and not reg.problems
    assert all(e.run.inputs is not None for e in reg.entries.values() if e.run is not None)


@windows_only
def test_registry_tool_drops_inputs_outside_their_root(world, monkeypatch):
    import dataclasses
    from dfir.parsers import ez_step
    item, ctx, _cmd, evil = world()
    outside = ctx.extract_dir.parent / "other label"  # a sibling evidence item's extraction
    outside.mkdir()
    (outside / "stolen.exe").write_bytes(b"MZ other item")
    real = ez_step.EzStep._entry

    def entry(self, settings):  # an entry that slipped past the registry check
        e = real(self, settings)
        return dataclasses.replace(e, run=dataclasses.replace(
            e.run, inputs=("Users/*/*.exe", "../../other label/*.exe")))

    monkeypatch.setattr(ez_step.EzStep, "_entry", entry)
    out = RegistryTool().run(item, ctx)
    assert out.status == "done", out.notes
    assert {r["object_path"] for r in _rows(out)} == {"C:\\Users\\bob smith\\evil file.exe"}
    assert any("1 input path(s) outside 02_extracted" in n for n in out.notes), out.notes


@windows_only
def test_registry_tool_json_too_large_is_a_note(world, monkeypatch):
    from dfir.parsers import registry_tool as rt
    assert rt._JSON_MAX == 256 << 20
    monkeypatch.setattr(rt, "_JSON_MAX", 10)
    entry = {**ENTRY, "run": {**ENTRY["run"], "args": ["-i", "{input}", "-o", "{out_file}"]},
             "output": {"format": "json", "records": "result.items"}}
    item, ctx, _cmd, _evil = world(entry, mode="json")
    out = RegistryTool().run(item, ctx)
    assert _rows(out) == []
    assert "my-tool.json" in _outputs(out)  # still declared
    assert any("my-tool.json" in n and "not mapped" in n for n in out.notes), out.notes


def test_runner_passes_params_to_resume_key(tmp_path):
    from dfir.pipeline import runner
    from dfir.pipeline.playbooks import PlaybookStep
    st = PlaybookStep(id="tool_x", parser="registry_tool", params={"group": "x", "plugins": ["x"]})
    key = runner._resume_key(EvidenceItem("E001", tmp_path / "i.E01"), st, Settings(workers=1, tools={}), {})
    assert key.startswith("tool:x:unavailable:")


def test_playbook_expands_registry_pipeline_tools(tmp_path):
    pb = load_playbook("windows_disk", settings=Settings(workers=1, tools={}))
    ids = [s.id for s in pb.steps]
    assert not [i for i in ids if i.startswith("tool_")]  # zero entries -> no steps
    assert pb.expanded["registry_tool"] == []
    assert "yara_scan" in ids
    yara = next(s for s in pb.steps if s.id == "yara_scan")
    assert yara.after == ["extract_triage", "dissect_evtx_extract"] and yara.needs == []

    cfg = spaced(tmp_path) / "config"
    (cfg / "tools").mkdir(parents=True)
    (cfg / "tools" / "mine.yaml").write_text(yaml.safe_dump({"tools": [ENTRY]}, sort_keys=False),
                                             encoding="utf-8")
    (cfg / "settings.yaml").write_text("workers: 1\n", encoding="utf-8")
    settings = load_settings(cfg / "settings.yaml")
    assert settings.registry_pipeline_tools == {"my_tool": ["my-tool"]}
    pb = load_playbook("windows_disk", settings=settings)
    step = next(s for s in pb.steps if s.id == "tool_my_tool")
    assert step.parser == "registry_tool" and step.params == {"group": "my_tool", "plugins": ["my-tool"]}
    assert step.after == ["extract_triage"] and step.needs == []
    assert pb.expanded["registry_tool"] == ["tool_my_tool"]


def test_registry_pipeline_tools_is_derived(tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "settings.yaml").write_text("workers: 1\nregistry_pipeline_tools: {x: [y]}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="registry_pipeline_tools"):
        load_settings(cfg / "settings.yaml")


def test_pipeline_tool_groups_slugs():
    from dfir.toolreg.registry import pipeline_tool_groups

    class E:
        def __init__(self, name):
            self.name = name

    assert pipeline_tool_groups([E("My-Tool"), E("my_tool"), E("7zip.x")]) == {
        "my_tool": ["My-Tool"], "my_tool_2": ["my_tool"], "t_7zip_x": ["7zip.x"]}
