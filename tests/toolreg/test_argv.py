"""fill_args: registry argv templates -> a real argv list (absolute paths, spaces kept whole)."""
from __future__ import annotations

from pathlib import Path

import pytest

from dfir.toolreg.argv import fill_args, insert_after, remove_flag, set_flag


def test_remove_flag_drops_flag_and_value():
    argv = ["x.exe", "-d", "in dir", "--bn", "a b.reb", "--csv", "o"]
    assert remove_flag(argv, "--bn") == ["x.exe", "-d", "in dir", "--csv", "o"]
    assert argv == ["x.exe", "-d", "in dir", "--bn", "a b.reb", "--csv", "o"]  # a copy
    assert remove_flag(argv, "--nope") == argv
    assert remove_flag(["x.exe", "--bn", "a", "--bn", "b"], "--bn") == ["x.exe"]  # every occurrence
    assert remove_flag(["x.exe", "-q", "--bn"], "--bn") == ["x.exe", "-q"]  # a trailing flag alone
    assert remove_flag(["x.exe", "--BN", "a"], "--bn") == ["x.exe", "--BN", "a"]  # exact match only


def test_fill_args_dir_template_with_spaces(tmp_path):
    exe = tmp_path / "dfir tools" / "eztools" / "PECmd" / "PECmd.exe"
    inp = tmp_path / "case dir" / "02_extracted" / "L" / "C" / "Windows" / "Prefetch"
    out = tmp_path / "case dir" / "03_parsed" / "L" / "ez" / "PECmd" / "C"
    argv = fill_args(("-d", "{input_dir}", "--csv", "{out_dir}", "--csvf", "{name}.csv", "-q"),
                     exe=exe, out_dir=out, name="pecmd", input_dir=inp)
    assert argv == [str(exe), "-d", str(inp), "--csv", str(out), "--csvf", "pecmd.csv", "-q"]


def test_fill_args_literal_text_around_placeholders(tmp_path):
    exe = tmp_path / "t dir" / "RECmd.exe"
    argv = fill_args(("--bn", "{exe_dir}/BatchExamples/DFIRBatch.reb", "-o", "{out_dir}/bstrings.txt",
                      "-f", "{input}", "--of", "{out_file}"),
                     exe=exe, out_dir=tmp_path / "o", name="n", input=tmp_path / "in file",
                     out_file=tmp_path / "o" / "x.txt")
    assert argv[2] == f"{exe.parent}/BatchExamples/DFIRBatch.reb"
    assert argv[4] == f"{tmp_path / 'o'}/bstrings.txt"
    assert argv[6] == str(tmp_path / "in file") and argv[8] == str(tmp_path / "o" / "x.txt")


def test_fill_args_relative_paths_made_absolute(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    argv = fill_args(("-f", "{input}", "--csv", "{out_dir}"), exe=Path("tool.exe"), out_dir=Path("out"),
                     name="n", input=Path("in.bin"))
    assert all(Path(a).is_absolute() for a in (argv[0], argv[2], argv[4]))


def test_fill_args_missing_value_raises(tmp_path):
    with pytest.raises(ValueError, match="input_dir"):
        fill_args(("-d", "{input_dir}"), exe=tmp_path / "t.exe", out_dir=tmp_path, name="n")
    with pytest.raises(ValueError, match="unknown placeholder"):
        fill_args(("{bogus}",), exe=tmp_path / "t.exe", out_dir=tmp_path, name="n")


def test_set_flag_replaces_or_appends():
    argv = ["x.exe", "--bn", "old.reb", "--csv", "o"]
    assert set_flag(argv, "--bn", "new.reb") == ["x.exe", "--bn", "new.reb", "--csv", "o"]
    assert set_flag(argv, "--nl", "true") == [*argv, "--nl", "true"]
    assert argv == ["x.exe", "--bn", "old.reb", "--csv", "o"]  # never changed in place


def test_insert_after_flag_value_or_appends():
    argv = ["x.exe", "-f", "a b.dat", "--csv", "o"]
    assert insert_after(argv, "-f", ["-r", "SOFT WARE"]) == ["x.exe", "-f", "a b.dat", "-r", "SOFT WARE",
                                                             "--csv", "o"]
    assert insert_after(argv, "-d", ["--hunt"]) == [*argv, "--hunt"]  # flag absent: appended
    assert insert_after(["x.exe", "-f"], "-f", ["--hunt"]) == ["x.exe", "-f", "--hunt"]  # no value
    assert argv == ["x.exe", "-f", "a b.dat", "--csv", "o"]  # never changed in place
