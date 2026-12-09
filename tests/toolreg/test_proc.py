import sys
import time

import psutil

from dfir.toolreg.proc import ToolRun, run_tool

from .fakes import spaced, write_cmd_tool, write_py_tool

PARENT = r'''
import subprocess, sys, time
from pathlib import Path
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
Path(sys.argv[1]).write_text(str(child.pid), encoding="utf-8")
time.sleep(120)
'''


def _wait_gone(pid: int, seconds: float = 10) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            p = psutil.Process(pid)
            if p.status() == psutil.STATUS_ZOMBIE:
                return True
        except psutil.NoSuchProcess:
            return True
        time.sleep(0.1)
    return False


def test_run_tool_timeout_kills_tree(tmp_path):
    d = spaced(tmp_path)
    script = write_py_tool(d, "parent tool", PARENT)
    pid_file = d / "child pid.txt"
    start = time.monotonic()
    run = run_tool([sys.executable, str(script), str(pid_file)], cwd=d, log_path=d / "logs" / "tool.log",
                   timeout_s=3)
    assert isinstance(run, ToolRun)
    assert run.timed_out is True
    assert run.error and "timed out" in run.error
    assert time.monotonic() - start < 60
    assert pid_file.is_file()
    assert _wait_gone(int(pid_file.read_text(encoding="utf-8")))


def test_run_tool_stdout_to_file(tmp_path):
    d = spaced(tmp_path)
    script = write_py_tool(d, "talk", 'import sys\nprint("rows on stdout")\n'
                                      'print("noise on stderr", file=sys.stderr)\nsys.exit(3)\n')
    log, out = d / "tool.log", d / "out" / "result.json"
    out.parent.mkdir()
    log.write_text("earlier line\n", encoding="utf-8")
    run = run_tool([sys.executable, str(script)], cwd=d, log_path=log, timeout_s=60, stdout_path=out)
    assert run.returncode == 3 and run.timed_out is False and run.error is None
    assert run.duration_s >= 0
    assert out.read_text(encoding="utf-8").strip() == "rows on stdout"
    text = log.read_text(encoding="utf-8")
    assert text.startswith("earlier line\n")  # stderr is appended
    assert "noise on stderr" in text and "rows on stdout" not in text


def test_run_tool_path_with_spaces(tmp_path):
    d = spaced(tmp_path)
    tool_dir = d / "my tool dir"
    launcher = write_cmd_tool(tool_dir, "echo args",
                              'import sys, os\nprint(repr(sys.argv[1:]))\nprint(os.getcwd())\n')
    work = d / "work dir"
    work.mkdir()
    arg = str(d / "input folder" / "file name.evtx")
    run = run_tool([str(launcher), arg, "--csv", str(work)], cwd=work, log_path=work / "run.log",
                   timeout_s=60)
    assert run.returncode == 0, (work / "run.log").read_text(encoding="utf-8")
    text = (work / "run.log").read_text(encoding="utf-8")
    assert repr([arg, "--csv", str(work)]) in text
    assert str(work) in text


def test_run_tool_never_raises(tmp_path):
    d = spaced(tmp_path)
    run = run_tool([str(d / "no such tool.exe")], cwd=d, log_path=d / "x.log", timeout_s=5)
    assert run.returncode is None and run.timed_out is False and run.error


def test_run_tool_drops_capa_save_workspace_from_the_child_environment(tmp_path, monkeypatch):
    d = spaced(tmp_path)
    monkeypatch.setenv("CAPA_SAVE_WORKSPACE", "1")  # would make capa/FLOSS write .viv files beside evidence
    monkeypatch.setenv("DFIR_KEEP_ME", "kept")
    script = write_py_tool(d, "envdump", 'import os\nprint(os.environ.get("CAPA_SAVE_WORKSPACE", "absent"), '
                                         'os.environ.get("DFIR_KEEP_ME", "absent"))\n')
    out = d / "env.txt"
    run = run_tool([sys.executable, str(script)], cwd=d, log_path=d / "t.log", timeout_s=60, stdout_path=out)
    assert run.returncode == 0
    assert out.read_text(encoding="utf-8").split() == ["absent", "kept"]
