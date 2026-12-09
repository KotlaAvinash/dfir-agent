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
class GrandchildParser:
    """Spawns a tool grandchild (a 60 s sleeper), records its pid in the work dir, then hangs."""
    name = "grandchild_parser"

    def run(self, item, ctx):
        import subprocess
        import sys

        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        (ctx.work_dir / "gc.pid").write_text(str(gc.pid), encoding="utf-8")
        time.sleep(60)
        return StepOutput("done", None, {}, [])


@register
class CtxTimeoutParser:
    name = "ctx_timeout_parser"

    def run(self, item, ctx):
        return StepOutput("done", None, {"timeout_s": ctx.timeout_s}, [])


@register
class QuarantinedOutputParser:
    """Writes and declares tool.csv, then removes it (as antivirus would) before the parent looks."""
    name = "quarantined_parser"

    def run(self, item, ctx):
        from dfir.activity import describe_file

        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        f = ctx.work_dir / "tool.csv"
        f.write_text("a,b\n1,2\n", encoding="utf-8")
        declared = describe_file(f, "csv")
        f.unlink()
        return StepOutput("done", None, {}, ["ok"], tool="fake", outputs=[declared])


@register
class BlockedReadParser:
    """Writes one row, then says antivirus blocked its tool's output (tool.csv) when it read it."""
    name = "blocked_read_parser"

    def run(self, item, ctx):
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        rows = ctx.work_dir / "rows.jsonl"
        rows.write_text(json.dumps({"kind": "event", "ts_utc": "2024-01-01T00:00:00Z",
                                    "artifact": "test", "message": "m"}) + "\n", encoding="utf-8")
        return StepOutput("done", rows, {}, [], tool="fake", blocked=["tool.csv"])


@register
class SilentFailParser:
    """Fails without saying why (the bug the runner's guard reports)."""
    name = "silent_fail_parser"

    def run(self, item, ctx):
        return StepOutput("failed", None, {}, [], tool="fake")


@register
class BlankFailParser:
    """Fails with only a blank note."""
    name = "blank_fail_parser"

    def run(self, item, ctx):
        return StepOutput("failed", None, {}, ["  "], tool="fake")


@register
class RowsThenHangParser:
    """Writes 3 good rows, 1 complete but malformed line and a cut-off last line to rows.jsonl plus a
    tool log, then hangs past any short timeout."""
    name = "rows_then_hang"

    def describe(self, item, ctx):
        return {"tool": "fake-rows", "tool_version": "3.1", "command": ["fake-rows", "--in", str(item.path)]}

    def run(self, item, ctx):
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        (ctx.work_dir / "tool.log").write_text("started\n3 rows so far\n", encoding="utf-8")
        with (ctx.work_dir / "rows.jsonl").open("w", encoding="utf-8", newline="\n") as f:
            for i in range(3):
                f.write(json.dumps({"kind": "event", "ts_utc": f"2024-01-01T00:00:0{i}Z",
                                    "artifact": "test", "message": f"m{i}"}) + "\n")
            f.write("not json\n")
            f.write('{"kind": "event", "ts_utc": "2024-01-01T00:00:09Z", "artif')
            f.flush()
            time.sleep(60)
        return StepOutput("done", ctx.work_dir / "rows.jsonl", {}, [])


@register
class SlowRowsParser:
    """Like ok_parser, but finishes after 1.5 s (so a step keyed after it finishes first)."""
    name = "slow_rows_parser"

    def run(self, item, ctx):
        time.sleep(1.5)
        return OkParser().run(item, ctx)


@register
class WaitNoRowsParser:
    """A long step that never writes rows (like ``hash``): it blocks until step ``b`` of its item is
    recorded as done in the step state (a condition, not a delay), and reports whether that
    happened. The deadline is only a backstop against a hang when ``b`` is held back (the failure
    this test exists to catch); it is far beyond any load a busy machine produces."""
    name = "wait_norows_parser"
    emits_rows = False

    def run(self, item, ctx):
        state = ctx.case_dir / "_system" / "state" / "steps.json"
        end = time.monotonic() + 120
        seen = False
        while time.monotonic() < end and not seen:
            try:
                seen = json.loads(state.read_text(encoding="utf-8"))[item.evidence_id]["b"]["status"] == "done"
            except (OSError, ValueError, KeyError):
                pass
            if not seen:
                time.sleep(0.05)
        return StepOutput("done", None, {"b_done_while_running": seen}, [])


@register
class FailSecondParser:
    """Like ok_parser the first time it runs in a work dir; after that it writes its rows file
    again and then raises (a parser that crashes after writing output)."""
    name = "fail_second_parser"

    def run(self, item, ctx):
        marker = ctx.work_dir / "ran_once"
        out = OkParser().run(item, ctx)
        if marker.exists():
            raise RuntimeError("second run fails")
        marker.write_text("x", encoding="utf-8")
        return out


@register
class WaitFailedRowsParser:
    """Holds its place in the load order until step ``b`` of its item is recorded as failed in the
    step state (a condition; the deadline is only a backstop), then writes rows like ok_parser."""
    name = "wait_failed_rows_parser"

    def run(self, item, ctx):
        state = ctx.case_dir / "_system" / "state" / "steps.json"
        end = time.monotonic() + 120
        while time.monotonic() < end:
            try:
                if json.loads(state.read_text(encoding="utf-8"))[item.evidence_id]["b"]["status"] == "failed":
                    break
            except (OSError, ValueError, KeyError):
                pass
            time.sleep(0.05)
        return OkParser().run(item, ctx)


@register
class MarkerParser:
    """Writes ``marker`` in its work dir when it runs (proves the step started)."""
    name = "marker_parser"

    def run(self, item, ctx):
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        (ctx.work_dir / "marker").write_text("x", encoding="utf-8")
        return StepOutput("done", None, {}, [])


@register
class ParamsParser:
    name = "params_parser"

    def run(self, item, ctx):
        return StepOutput("done", None, {"params": dict(ctx.params)}, [])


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
                                         "extract_dir": str(ctx.extract_dir),
                                         "parsed_dir": str(ctx.parsed_dir),
                                         "dep": ctx.dep_artifacts}, [])


@register
class JlExtractParser:
    """Fails until ``<case>/make_input`` exists; then writes one synthetic jump list where JLECmd
    looks (02_extracted/<label>/C/Users/...)."""
    name = "jl_extract_parser"
    emits_rows = False

    def run(self, item, ctx):
        if not (ctx.case_dir / "make_input").exists():
            return StepOutput("failed", None, {}, ["no input yet"])
        d = (ctx.extract_dir / "C" / "Users" / "u1" / "AppData" / "Roaming" / "Microsoft" / "Windows"
             / "Recent" / "AutomaticDestinations")
        d.mkdir(parents=True, exist_ok=True)
        (d / "0000000000000001.automaticDestinations-ms").write_bytes(b"synthetic")
        return StepOutput("done", None, {}, [])


from dfir.parsers.ez_step import EzStep  # noqa: E402


@register
class EzJleFake(EzStep):
    """An EZ step on JLECmd (its jumplist key has no Dissect fallback), for runner tests."""
    name = "ez_jle_fake"
    tool = "JLECmd"


def _declare(path, fmt, rows=None):
    from dfir.activity import OutputFile

    p = path.resolve()
    return OutputFile(str(p), str(p.parent), p.name, fmt, None, None, rows)


@register
class LoggingParser:
    """Declares rows.jsonl plus a raw tool console log (Task 3 activity logging)."""

    name = "logging_parser"
    log_bytes = b"starting\nprocessing 3 records\nfinished ok\n"

    def run(self, item, ctx: StepContext) -> StepOutput:
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        rows = ctx.work_dir / "rows.jsonl"
        with rows.open("w", encoding="utf-8") as f:
            for i in range(3):
                f.write(json.dumps({"kind": "event", "ts_utc": f"2024-01-01T00:00:0{i}Z",
                                    "artifact": "test", "message": f"m{i}"}) + "\n")
        log = ctx.work_dir / "tool.log"
        log.write_bytes(self.log_bytes)
        return StepOutput("done", rows, {"n": 3}, ["logged"], tool="fake-log", tool_version="2.0",
                          command=["fake-log", "--in", str(item.path)],
                          outputs=[_declare(rows, "jsonl", 3), _declare(log, "text")], log_file=log)


@register
class BadLogParser(LoggingParser):
    """Same as LoggingParser but the console log is not valid UTF-8."""

    name = "badlog_parser"
    log_bytes = b"ok line\n\xff\xfe bad\n"


@register
class IndexParser:
    """Extraction-style step: one file under extract_dir plus its index_part.csv row."""

    name = "index_parser"

    def run(self, item, ctx: StepContext) -> StepOutput:
        from dfir.store.artifacts import write_index_part

        ctx.extract_dir.mkdir(parents=True, exist_ok=True)
        f = ctx.extract_dir / f"{ctx.work_dir.name}.bin"
        f.write_bytes(b"data")
        write_index_part(ctx.work_dir / "index_part.csv", [{
            "path_in_image": f"C:/{f.name}", "extracted_path": str(f), "size_bytes": "4",
            "sha256": "ab" * 32, "status": "done", "reason": "", "step": "ignored"}])
        return StepOutput("done", None, {"extracted_index": str(ctx.work_dir / "index_part.csv")}, [])


@register
class AnswerHookParser:
    """Answers an analyst question while the run is on (env DFIR_TEST_ANSWER=QID=value)."""
    name = "answer_hook"

    def run(self, item, ctx):
        import os
        from pathlib import Path

        from dfir import questions
        from dfir.case import Case
        from dfir.logs.profiles import load_profiles

        qid, _, value = os.environ["DFIR_TEST_ANSWER"].partition("=")
        questions.record_answer(Case(Path(ctx.case_dir)), qid, value, load_profiles())
        return StepOutput("done", None, {}, [])


@register
class FakeEvtxParse:
    """The real ``evtx_parse`` step with a fake EVTX reader (a real EVTX cannot be built as a tiny fixture)."""
    name = "fake_evtx_parse"

    def run(self, item, ctx):
        from datetime import datetime, timezone

        from dfir.parsers import evtx_files

        class _Fake:
            def __init__(self, fh, path=None):
                self.fh = fh

            def __iter__(self):
                for i, eid in enumerate((4624, 4688)):
                    yield {"Provider_Name": "Microsoft-Windows-Security-Auditing", "EventID": eid,
                           "TimeCreated_SystemTime": datetime(2020, 9, 18, 4, 17 + i, 0, tzinfo=timezone.utc),
                           "EventRecordID": 10 + i, "Channel": "Security", "Computer": "DC01.example.test"}

        evtx_files.Evtx = _Fake
        return evtx_files.EvtxFiles().run(item, ctx)


from dfir.parsers.extract_triage import ExtractTriage  # noqa: E402


@register
class FakeExtract(ExtractTriage):
    """The real extraction's resume_key and ``targets_setting``, a body that only counts."""
    name = "fake_extract"

    def run(self, item, ctx):
        return StepOutput("done", None, {}, ["extracted"])


@register
class FollowParser:
    """Like an EZ step: reads what the step it needs wrote."""
    name = "follow_parser"
    follows_inputs = True

    def run(self, item, ctx):
        return StepOutput("done", None, {}, ["followed"])
