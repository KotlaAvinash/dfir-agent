"""Test-only parsers; importable by spawned pool workers (tests/pipeline is on sys.path)."""
from __future__ import annotations

import json
import time

from dfir.pipeline.base import StepContext, StepOutput, register


@register
class OkParser:
    name = "ok_parser"

    def run(self, item, ctx: StepContext) -> StepOutput:
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        rows = ctx.work_dir / "rows.jsonl"
        with rows.open("w", encoding="utf-8") as f:
            for i in range(3):
                f.write(json.dumps({"kind": "event", "ts_utc": f"2024-01-01T00:00:0{i}Z",
                                    "artifact": "test", "message": f"m{i}"}) + "\n")
        return StepOutput("done", rows, {"n": 3}, ["ok"], tool="fake", tool_version="1.0",
                          command=["fake-tool", "--in", str(item.path)])


@register
class BoomParser:
    name = "boom_parser"

    def run(self, item, ctx):
        raise RuntimeError("boom")


@register
class AfterParser:
    name = "after_parser"

    def run(self, item, ctx):
        return StepOutput("done", None, {"dep": ctx.dep_artifacts}, [])


@register
class SleepParser:
    name = "sleep_parser"

    def run(self, item, ctx):
        time.sleep(4)
        return StepOutput("done", None, {}, [])


@register
class Sleep2Parser:
    name = "sleep2_parser"

    def run(self, item, ctx):
        time.sleep(1)
        return StepOutput("done", None, {}, [])


@register
class HangParser:
    name = "hang_parser"

    def run(self, item, ctx):
        time.sleep(60)
        return StepOutput("done", None, {}, [])


@register
class CrashParser:
    name = "crash_parser"

    def run(self, item, ctx):
        import os

        os._exit(3)


@register
class CtxParser:
    name = "ctx_parser"

    def run(self, item, ctx):
        return StepOutput("done", None, {"work_dir": str(ctx.work_dir), "case_dir": str(ctx.case_dir),
                                         "dep": ctx.dep_artifacts}, [])
