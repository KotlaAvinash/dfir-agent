import csv
from pathlib import Path

from dfir.case import Case
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.intake.register import REGISTER_COLUMNS, write_register


def test_register_columns_and_bom(tmp_path):
    case = Case.at(tmp_path / "c")
    it = EvidenceItem("E001", Path("C:/ev/d.E01"), segments=[Path("C:/ev/d.E02"), Path("C:/ev/d.E03")],
                      kind="ewf", size=9, sha256="ab", md5="cd", status="pending",
                      label="E001_WS01", host="=WS01", os="windows", notes=["n1", "n2"])
    out = write_register(case, Manifest([it]))
    raw = case.register_path.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    rows = list(csv.DictReader(case.register_path.read_text(encoding="utf-8-sig").splitlines()))
    assert list(rows[0].keys()) == REGISTER_COLUMNS
    r = rows[0]
    assert r["evidence_id"] == "E001" and r["label"] == "E001_WS01" and r["size_bytes"] == "9"
    assert r["segments"] == "; ".join(str(x) for x in it.segments)
    assert r["host"] == "'=WS01"  # formula-safe
    assert r["log_type"] == "" and r["acquisition_sha256"] == "" and r["acquisition_match"] == ""
    assert Path(out.path).resolve() == case.register_path.resolve()


def test_register_atomic(tmp_path):
    case = Case.at(tmp_path / "c")
    write_register(case, Manifest([EvidenceItem("E001", Path("x"))]))
    write_register(case, Manifest([EvidenceItem("E001", Path("x")), EvidenceItem("E002", Path("y"))]))
    assert not list(case.evidence_dir.glob("*.tmp"))
    assert len(case.register_path.read_text(encoding="utf-8-sig").splitlines()) == 3
