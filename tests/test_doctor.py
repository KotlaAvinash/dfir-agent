from dfir.doctor import check_tools
from dfir.settings import Settings


def test_doctor_reports_missing_hayabusa(tmp_path):
    s = Settings(workers=1, tools={"hayabusa": tmp_path / "nope.exe"}, dissect_plugin_groups={})
    checks = {c.name: c for c in check_tools(s)}
    assert checks["hayabusa"].ok is False
    assert "not found" in checks["hayabusa"].detail
    assert checks["hayabusa_rules"].ok is False
    assert checks["python"].ok is True


def test_python_version_boundaries():
    from dfir.doctor import python_version_ok
    assert not python_version_ok((3, 10))
    assert python_version_ok((3, 11))
    assert python_version_ok((3, 12))
    assert python_version_ok((3, 13))
    assert not python_version_ok((3, 14))


def _doctor_with(monkeypatch, tmp_path, checks, required):
    """run_doctor over the given checks; ``required``: name -> required flag of the dependency."""
    from dfir import deps, doctor
    from dfir.deps import Dependency
    (tmp_path / "settings.yaml").write_text("workers: 1\n", encoding="utf-8")
    monkeypatch.setattr(doctor, "load_settings", lambda p: Settings(workers=1, tools={}))
    monkeypatch.setattr(doctor, "check_tools", lambda s: list(checks))
    monkeypatch.setattr(doctor, "defender_lines", lambda s: [])
    monkeypatch.setattr(deps, "REGISTRY", [Dependency(n, lambda s: None, required=r)
                                           for n, r in required.items()])
    return doctor.run_doctor(tmp_path)


def test_missing_optional_tool_is_a_warning_not_a_failure(monkeypatch, tmp_path, capsys):
    from dfir.deps import ToolCheck
    checks = [ToolCheck("python", True, "3.12"),
              ToolCheck("tshark", False, "not found (optional: extra packet-capture protocol detail)"),
              ToolCheck("zeek", False, "not found (optional: extra packet-capture log analysis)")]
    code = _doctor_with(monkeypatch, tmp_path, checks, {"python": True, "tshark": False, "zeek": False})
    out = capsys.readouterr().out
    assert code == 0
    assert "[FAIL]" not in out
    assert "[WARN] tshark: not found (optional" in out and "[WARN] zeek: not found (optional" in out
    assert "[OK] python: 3.12" in out


def test_missing_required_tool_still_fails(monkeypatch, tmp_path, capsys):
    from dfir.deps import ToolCheck
    checks = [ToolCheck("hayabusa", False, "not found"), ToolCheck("zeek", False, "not found (optional)")]
    code = _doctor_with(monkeypatch, tmp_path, checks, {"hayabusa": True, "zeek": False})
    out = capsys.readouterr().out
    assert code == 1
    assert "[FAIL] hayabusa: not found" in out and "[WARN] zeek" in out
