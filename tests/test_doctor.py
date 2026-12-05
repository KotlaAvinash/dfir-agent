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
