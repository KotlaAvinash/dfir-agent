"""Shared test harness for the EZ tool steps (tests/parsers/test_ez_tools_*.py): a fake Dissect
Target, the ``env`` fixture (fake EZ tool installed under ``tmp_path / "case dir"``, spaces in every
path) and small helpers. Synthetic data only."""
from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path

import pytest

from eztools.fake_ez import install_fake_ez

from dfir.intake.manifest import EvidenceItem
from dfir.parsers import dissect_windows as dw
from dfir.pipeline.base import StepContext
from dfir.settings import Settings
from dfir.toolreg import status as tstatus

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "ez"
DATA_DIRS = {"EvtxECmd": ["Maps"], "RECmd": ["BatchExamples"], "SQLECmd": ["Maps"]}


class _Rec:
    def __init__(self, d):
        self.d = d

    def _asdict(self):
        return dict(self.d)


class FakeTarget:
    os = "windows"
    hostname = "FAKEHOST"
    opened: list = []

    @classmethod
    def open(cls, path):
        cls.opened.append(path)
        return cls()

    def get_function(self, name):
        return object(), lambda: iter([_Rec({"ts": datetime(2024, 1, 1), "name": name})])


@pytest.fixture
def env(tmp_path, monkeypatch):
    tstatus.clear_caches()
    FakeTarget.opened = []
    monkeypatch.setattr(dw, "Target", FakeTarget)
    base = tmp_path / "case dir"
    base.mkdir()
    record = base / "argv log.jsonl"
    monkeypatch.setenv("FAKE_EZ_RECORD", str(record))

    def make(tool, files, *, mode="ok", installed=True, engine=None, batch="DFIRBatch.reb",
             batches=("DFIRBatch.reb",)):
        monkeypatch.setenv("FAKE_EZ_TOOL", tool)
        monkeypatch.setenv("FAKE_EZ_MODE", mode)
        tools = base / "dfir tools"
        cmd = None
        if installed:
            folder = tools / "eztools" / tool
            for d in DATA_DIRS.get(tool, ()):
                (folder / d).mkdir(parents=True, exist_ok=True)
            if tool == "RECmd":
                for b in batches:
                    (folder / "BatchExamples" / b).write_text("Description: synthetic\n", encoding="utf-8")
            cmd = install_fake_ez(tools, tool)
        case = base / "my case"
        ex = case / "02_extracted" / "E001 label"
        ex.mkdir(parents=True, exist_ok=True)
        for rel, data in files.items():
            p = ex / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        work = case / "work" / "E001" / f"ez_{tool.lower()}"
        work.mkdir(parents=True, exist_ok=True)
        st = Settings(workers=1, tools={}, tools_dir=tools, artifact_engine=engine or {}, ez_recmd_batch=batch)
        ctx = StepContext(case, work, st, extract_dir=ex, parsed_dir=case / "03_parsed" / "E001 label",
                          timeout_s=300)
        item = EvidenceItem("E001", base / "image.E01", host="HOST1")
        return item, ctx, cmd

    make.record = record
    return make


def rows_of(out):
    return [json.loads(x) for x in Path(out.rows_file).read_text(encoding="utf-8").splitlines()]


def argvs(env):
    if not env.record.is_file():
        return []
    return [json.loads(x) for x in env.record.read_text(encoding="utf-8").splitlines()]


def outputs(out):
    return {Path(o.path).name: o for o in out.outputs}


def invocations(step, ctx):
    st = tstatus.tool_status(step.tool, ctx.settings)
    assert st.available, st
    raw = ctx.parsed_dir / "ez" / step.tool
    return step.invocations(st.exe, step.inputs(ctx, step._roots(ctx)), raw, ctx), raw


def map_rows(step, ctx, csv_path: Path, rel: str = "x.csv"):
    step.__dict__["_extract_dir"] = ctx.extract_dir
    return list(step.map_csv(csv_path, rel, "E001", "HOST1"))


def write_csv(path: Path, header: list[str], rows: list[dict]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        for r in rows:
            w.writerow([r.get(h, "") for h in header])
    return path


def header(tool: str, name: str) -> list[str]:
    with open(FIXTURES / tool / name, encoding="utf-8", newline="") as fh:
        return next(csv.reader(fh))
