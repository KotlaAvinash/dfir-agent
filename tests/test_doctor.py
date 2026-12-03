from dfir.doctor import check_tools
from dfir.settings import Settings


def test_doctor_reports_missing_hayabusa(tmp_path):
    s = Settings(workers=1, tools={"hayabusa": tmp_path / "nope.exe"}, dissect_plugins_fast=[])
    checks = {c.name: c for c in check_tools(s)}
    assert checks["hayabusa"].ok is False
    assert "not found" in checks["hayabusa"].detail
    assert checks["hayabusa_rules"].ok is False
    assert checks["python"].ok is True
