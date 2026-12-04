from pathlib import Path

import pytest

from dfir.intake.labels import assign_labels, make_label
from dfir.intake.manifest import EvidenceItem, Manifest


def _it(eid, name="d.dd", kind="raw_disk", host=None, **kw):
    return EvidenceItem(eid, Path("C:/ev") / name, kind=kind, host=host, **kw)


def test_disk_label_uses_host():
    assert make_label(_it("E001", host="WS01"), set()) == "E001_WS01"


def test_same_host_gets_suffix():
    taken: set[str] = set()
    assert make_label(_it("E001", host="WS01"), taken) == "E001_WS01"
    assert make_label(_it("E002", host="ws01"), taken) == "E002_ws01-2"
    assert make_label(_it("E003", host="WS01"), taken) == "E003_WS01-3"


def test_no_host_uses_stem():
    assert make_label(_it("E004", "laptop.dd"), set()) == "E004_laptop"


def test_ewf_uses_first_segment_stem():
    assert make_label(_it("E005", "case7.E01", kind="ewf"), set()) == "E005_case7"


def test_sanitise_and_truncate():
    lab = make_label(_it("E001", host="WS 01/\u00e9vil:*"), set())
    assert lab == "E001_WS-01-vil"
    long = make_label(_it("E002", host="a" * 100), set())
    assert long == "E002_" + "a" * 40
    assert make_label(_it("E003", host="***"), set()) == "E003_item"


@pytest.mark.parametrize("kind,prefix", [
    ("ewf", "E"), ("raw_disk", "E"), ("vmdk", "E"), ("vhd", "E"), ("vhdx", "E"),
    ("memory", "M"), ("pcap", "N"), ("network", "N"),
    ("evtx", "L"), ("text_log", "L"), ("cloudtrail_json", "L"), ("registry_hive", "L"),
    ("unknown", "X"), ("zip", "X")])
def test_prefix_by_kind(kind, prefix):
    assert make_label(_it("E012", "x.bin", kind=kind), set()) == f"{prefix}012_x"


def test_existing_label_never_changes():
    a, b = _it("E001", host="WS01"), _it("E002", host="WS01")
    a.label = "E001_OLD"
    m = Manifest([b, a])
    assign_labels(m)
    assert a.label == "E001_OLD"
    assert b.label == "E002_WS01"
    host_changed = _it("E003", host="NEW")
    host_changed.label = "E003_before"
    assign_labels(Manifest([host_changed]))
    assert host_changed.label == "E003_before"


def test_suffix_keeps_name_within_limit():
    taken: set[str] = set()
    make_label(_it("E001", host="a" * 40), taken)
    lab = make_label(_it("E002", host="a" * 40), taken)
    assert len(lab.partition("_")[2]) <= 40 and lab.endswith("-2")
