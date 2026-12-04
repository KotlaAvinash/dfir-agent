"""Rules for choosing a case folder (design section 3)."""
import os
import shutil
from collections import namedtuple
from pathlib import Path

import pytest

from dfir import case_folder
from dfir.case_folder import check_case_folder, default_case_folder, repo_root
from dfir.settings import Settings

GIB = 1 << 30
Usage = namedtuple("Usage", "total used free")


def _check(folder, evidence=(), repo=None, ev_bytes=0):
    return check_case_folder(Path(folder), [Path(e) for e in evidence], repo, ev_bytes)


def test_empty_folder_ok(tmp_path):
    r = _check(tmp_path / "c", [tmp_path / "ev"])
    assert r.ok and not r.errors and not r.warnings and not r.resume
    (tmp_path / "e").mkdir()
    assert _check(tmp_path / "e").ok  # existing empty folder


def test_inside_evidence_refused(tmp_path):
    ev = tmp_path / "ev"
    ev.mkdir()
    r = _check(ev / "case", [ev])
    assert not r.ok and any("evidence" in e for e in r.errors)
    assert not (ev / "case").exists() and not list(ev.iterdir())  # nothing created


def test_contains_evidence_refused(tmp_path):
    case = tmp_path / "case"
    (case / "ev").mkdir(parents=True)
    r = _check(case, [case / "ev" / "disk.dd"])
    assert not r.ok and any("evidence" in e for e in r.errors)


def test_case_and_dotdot_variants_refused(tmp_path):
    ev = tmp_path / "Ev"
    ev.mkdir()
    dotdot = tmp_path / "Ev" / ".." / "Ev" / "case"
    assert not _check(dotdot, [ev]).ok
    if os.name == "nt":
        assert not _check(str(ev / "case").swapcase(), [ev]).ok
        assert not _check(ev / "case", [str(ev).swapcase()]).ok


def test_inside_repo_warns(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    r = _check(repo / "cases" / "c", [], repo)
    assert r.ok and any("repo" in w.lower() for w in r.warnings)
    assert not _check(tmp_path / "elsewhere", [], repo).warnings


def test_unwritable_refused(tmp_path, monkeypatch):
    def deny(path):
        raise PermissionError("denied")
    monkeypatch.setattr(case_folder, "_probe_writable", deny)
    r = _check(tmp_path / "c")
    assert not r.ok and any("writ" in e for e in r.errors)


def test_low_space_refused_and_warned(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "disk_usage", lambda p: Usage(10 * GIB, 9 * GIB + 1, GIB // 2))
    r = _check(tmp_path / "c")
    assert not r.ok and any("space" in e for e in r.errors)
    monkeypatch.setattr(shutil, "disk_usage", lambda p: Usage(10 * GIB, 0, 5 * GIB))
    r = _check(tmp_path / "c", ev_bytes=6 * GIB)
    assert r.ok and any("space" in w for w in r.warnings)
    assert _check(tmp_path / "c", ev_bytes=GIB).warnings == []


def test_foreign_nonempty_refused(tmp_path):
    f = tmp_path / "docs"
    f.mkdir()
    (f / "a.txt").write_text("x", encoding="utf-8")
    r = _check(f)
    assert not r.ok and any("not a dfir case folder" in e for e in r.errors)


def test_existing_case_resumes(tmp_path):
    f = tmp_path / "case"
    f.mkdir()
    (f / "case.json").write_text('{"layout": 2}', encoding="utf-8")
    (f / "other").write_text("x", encoding="utf-8")
    r = _check(f)
    assert r.ok and r.resume


def test_default_folder_outside_repo(tmp_path, monkeypatch):
    s = Settings(workers=1, tools={})
    real = repo_root()
    assert real is not None  # this test runs from the checkout
    d = default_case_folder(s, "c1")
    assert d == real.parent / "dfir-cases" / "c1"
    assert _check(d, [], real).warnings == []
    s.cases_root = tmp_path / "root"
    assert default_case_folder(s, "c1") == tmp_path / "root" / "c1"
    s.cases_root = None
    monkeypatch.setattr(case_folder, "repo_root", lambda: None)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    assert default_case_folder(s, "c1") == tmp_path / "home" / "dfir-cases" / "c1"


def test_probe_never_runs_near_evidence_or_for_refused_folder(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(case_folder, "_probe_writable", lambda p: calls.append(p))
    ev = tmp_path / "ev"
    ev.mkdir()
    assert not _check(ev / "case", [ev]).ok          # inside evidence: refused, ancestor is ev
    assert not _check(ev, [ev]).ok                    # equal to evidence
    assert not _check(tmp_path / "x", [tmp_path / "x" / "d.dd"]).ok  # contains evidence
    f = tmp_path / "foreign"
    f.mkdir()
    (f / "a").write_text("x", encoding="utf-8")
    assert not _check(f).ok                           # refused by rule 5
    assert calls == []
    (tmp_path / "cases").mkdir()
    assert _check(tmp_path / "cases" / "fine", [ev]).ok
    assert len(calls) == 1


def test_no_probe_in_the_directory_holding_the_evidence(tmp_path, monkeypatch):
    # M4: evidence in a directory, new case folder next to it: the nearest existing dir holds the evidence
    calls = []
    monkeypatch.setattr(case_folder, "_probe_writable", lambda p: calls.append(p))
    ev = tmp_path / "ev" / "img.E01"
    ev.parent.mkdir()
    ev.write_bytes(b"x")
    assert _check(tmp_path / "ev" / "newcase", [ev]).ok
    assert calls == []


def test_layout1_folder_gets_layout_message(tmp_path):
    old = tmp_path / "old"
    old.mkdir()
    (old / "manifest.json").write_text("{}", encoding="utf-8")
    res = _check(old)
    assert not res.ok and "layout-1" in res.errors[0]


def test_long_case_path_warns(tmp_path):
    res = _check(tmp_path / ("d" * 60) / ("e" * 60))
    assert any("characters long" in w for w in res.warnings)
    assert not any("characters long" in w for w in _check(tmp_path / "short").warnings)


def test_in_repo_flag(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    assert _check(repo / "c", [], repo).in_repo
    assert not _check(tmp_path / "c", [], repo).in_repo
