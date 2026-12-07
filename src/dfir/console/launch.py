"""Launcher for console-started runs.

Arms a control dir, watches it for a `stop` file and turns that into a
KeyboardInterrupt in the main thread, so Stop uses the run's graceful-interrupt path.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import sys
import threading
import time
import _thread
from pathlib import Path

import typer
import typer.main

from dfir.console.runs import control_dir


def _watch(d: Path, done: threading.Event) -> None:
    stop = d / "stop"
    last = None
    while not done.is_set():
        if stop.exists():
            now = time.monotonic()
            if last is None or now - last >= 30:
                last = now
                _thread.interrupt_main()
        time.sleep(0.25)


def _resolve(spec: str):
    mod, _, attr = spec.partition(":")
    obj = importlib.import_module(mod)
    for part in attr.split("."):
        obj = getattr(obj, part)
    return obj


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" in argv:
        i = argv.index("--")
        own, rest = argv[:i], argv[i + 1:]
    else:
        own, rest = argv, []
    ap = argparse.ArgumentParser(prog="dfir.console.launch")
    ap.add_argument("--runtime-dir", required=True)
    ap.add_argument("--case-dir", required=True)
    ap.add_argument("--target", default="dfir.cli:app")
    args = ap.parse_args(own)

    d = control_dir(Path(args.runtime_dir), Path(args.case_dir), os.getpid())
    d.mkdir(parents=True, exist_ok=True)
    (d / "armed").write_text(
        json.dumps({"pid": os.getpid(), "ppid": os.getppid()}), encoding="utf-8")
    done = threading.Event()
    threading.Thread(target=_watch, args=(d, done), daemon=True).start()
    code = 0
    try:
        target = _resolve(args.target)
        try:
            if isinstance(target, typer.Typer):
                cmd = typer.main.get_command(target)
                cmd(args=rest, prog_name="dfir", standalone_mode=True)
            elif hasattr(target, "main"):
                target(args=rest, prog_name="dfir", standalone_mode=True)
            else:
                code = target(rest)
        except SystemExit as exc:
            code = exc.code
            if isinstance(code, str):
                print(code, file=sys.stderr)
                code = 1
    except KeyboardInterrupt:
        code = 130
    finally:
        done.set()
        shutil.rmtree(d, ignore_errors=True)
    if code is None:
        return 0
    return code if isinstance(code, int) else 1


if __name__ == "__main__":
    sys.exit(main())
