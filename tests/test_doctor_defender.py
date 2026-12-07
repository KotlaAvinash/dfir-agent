from pathlib import Path

from dfir import doctor
from dfir.doctor import defender_lines
from dfir.settings import Settings


def _settings(tmp_path):
    return Settings(workers=1, tools={"hayabusa": tmp_path / "tools" / "hayabusa" / "hayabusa.exe"},
                    cases_root=tmp_path / "cases")


def test_warns_when_realtime_on_and_not_excluded(tmp_path):
    lines = defender_lines(_settings(tmp_path), lambda: (True, [str(tmp_path / "other")]))
    assert len(lines) == 1 and lines[0].startswith("[WARN] defender")
    assert f"Add-MpPreference -ExclusionPath '{tmp_path / 'cases'}', '{tmp_path / 'tools' / 'hayabusa'}'" in lines[0]


def test_command_single_quotes_paths_with_dollar_and_quote(tmp_path):
    s = Settings(workers=1, tools={}, cases_root=tmp_path / "ca$es it's")
    line = defender_lines(s, lambda: (True, []))[0]
    assert "'" + str(tmp_path / "ca$es it's").replace("'", "''") + "'" in line
    assert "it''s'" in line


def test_non_admin_na_line_is_unreadable(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor.sys, "platform", "win32")

    def fake_ps(cmd):
        return (["True"] if "RealTime" in cmd
                else ["N/A: Must be an administrator to view exclusions"])
    monkeypatch.setattr(doctor, "_powershell", fake_ps)
    assert doctor.query_defender() == (True, None)
    assert defender_lines(_settings(tmp_path)) == ["[WARN] defender: could not read Defender exclusions"]


def test_off_windows_the_check_is_skipped_not_warned(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor.sys, "platform", "linux")
    monkeypatch.setattr(doctor, "_powershell", lambda cmd: (_ for _ in ()).throw(AssertionError(cmd)))
    assert defender_lines(_settings(tmp_path)) == ["[OK] defender: Defender check skipped (not Windows)"]


def test_parent_exclusion_counts_case_insensitively(tmp_path):
    ex = [str(tmp_path).upper()]
    lines = defender_lines(_settings(tmp_path), lambda: (True, ex))
    assert lines == ["[OK] defender: cases root and tools folder are excluded from scanning"]


def test_only_the_uncovered_folder_is_named(tmp_path):
    lines = defender_lines(_settings(tmp_path), lambda: (True, [str(tmp_path / "cases")]))
    assert "WARN" in lines[0]
    assert f"-ExclusionPath '{tmp_path / 'tools' / 'hayabusa'}'" in lines[0]
    assert str(tmp_path / "cases") not in lines[0]


def test_sibling_prefix_is_not_a_parent(tmp_path):
    lines = defender_lines(_settings(tmp_path), lambda: (True, [str(tmp_path / "cases2"), str(tmp_path / "tools")]))
    assert "WARN" in lines[0] and "cases2" not in lines[0].split("Add-MpPreference")[1]


def test_realtime_off_is_fine(tmp_path):
    assert defender_lines(_settings(tmp_path), lambda: (False, []))[0].startswith("[OK]")


def test_unreadable_exclusions_do_not_fail(tmp_path):
    assert defender_lines(_settings(tmp_path), lambda: (True, None)) == [
        "[WARN] defender: could not read Defender exclusions"]

    def boom():
        raise OSError("no powershell")
    assert "could not read Defender exclusions" in defender_lines(_settings(tmp_path), boom)[0]


def test_doctor_prints_defender_line_and_still_passes(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(doctor, "query_defender", lambda: (True, None))
    monkeypatch.setattr(doctor, "check_tools", lambda s: [])
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "settings.yaml").write_text("workers: 1\ntools: {}\n", encoding="utf-8")
    assert doctor.run_doctor(cfg) == 0
    assert "could not read Defender exclusions" in capsys.readouterr().out
