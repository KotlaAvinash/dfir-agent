import gzip
import json

import pytest

from dfir.intake.identify import identify


def _put(size, *pairs):
    b = bytearray(size)
    for off, data in pairs:
        b[off:off + len(data)] = data
    return bytes(b)


CT = json.dumps({"Records": [{"eventSource": "iam.amazonaws.com", "eventName": "X"}]}).encode()

CASES = [
    ("ewf1", "a.E01", _put(64, (0, b"EVF\x09\x0d\x0a\xff\x00")), "ewf"),
    ("ewf2", "a.Ex01", _put(64, (0, b"EVF2\r\n\x81\x00")), "ewf"),
    ("vmdk_bin", "a.vmdk", _put(64, (0, b"KDMV")), "vmdk"),
    ("vmdk_txt", "a.vmdk", b"# Disk DescriptorFile\nversion=1\n", "vmdk"),
    ("vhdx", "a.vhdx", _put(64, (0, b"vhdxfile")), "vhdx"),
    ("vhd", "a.vhd", _put(2048, (2048 - 512, b"conectix")), "vhd"),
    ("evtx", "a.evtx", _put(64, (0, b"ElfFile\x00")), "evtx"),
    ("regf", "SYSTEM", _put(64, (0, b"regf")), "registry_hive"),
    ("mbr", "a.dd", _put(1024, (510, b"\x55\xaa")), "raw_disk"),
    ("gpt", "a.dd", _put(1024, (512, b"EFI PART")), "raw_disk"),
    ("ntfs", "a.dd", _put(1024, (3, b"NTFS    ")), "raw_disk"),
    ("ext", "a.dd", _put(2048, (1080, b"\x53\xef")), "raw_disk"),
    ("xfs", "a.dd", _put(1024, (0, b"XFSB")), "raw_disk"),
    ("btrfs", "a.dd", _put(0x10040 + 16, (0x10040, b"_BHRfS_M")), "raw_disk"),
    ("lime", "a.bin", _put(64, (0, b"EMiL")), "memory"),
    ("pagedu64", "a.bin", _put(64, (0, b"PAGEDU64")), "memory"),
    ("pagedump", "a.bin", _put(64, (0, b"PAGEDUMP")), "memory"),
    ("mem_ext", "a.vmem", bytes(range(256)) * 4, "memory"),
    ("zip", "a.zip", _put(64, (0, b"PK\x03\x04")), "archive"),
    ("7z", "a.7z", _put(64, (0, b"7z\xbc\xaf\x27\x1c")), "archive"),
    ("gz", "a.gz", gzip.compress(b"hello world"), "archive"),
    ("cloudtrail", "ct.json", CT, "cloudtrail_json"),
    ("cloudtrail_gz", "ct.json.gz", gzip.compress(CT), "cloudtrail_json"),
    ("text", "a.log", b"Dec 4 host sshd[1]: hello\n" * 50, "text_log"),
    ("unknown", "a.bin", bytes(range(128, 256)) * 8, "unknown"),
    ("empty", "a.bin", b"", "unknown"),
]


@pytest.mark.parametrize("name,fname,data,kind", CASES, ids=[c[0] for c in CASES])
def test_kind(tmp_path, name, fname, data, kind):
    p = tmp_path / fname
    p.write_bytes(data)
    assert identify(p).kind == kind


@pytest.mark.parametrize("data", [
    _put(4096, (3, b"-FVE-FS-")),
    _put(4096, (0, b"LUKS\xba\xbe")),
])
def test_encrypted_flag(tmp_path, data):
    p = tmp_path / "vol.dd"
    p.write_bytes(data)
    r = identify(p)
    assert r.kind == "raw_disk" and r.encrypted


def test_plain_disk_not_encrypted(tmp_path):
    p = tmp_path / "d.dd"
    p.write_bytes(_put(1024, (510, b"\x55\xaa")))
    assert not identify(p).encrypted


def test_e02_is_segment(tmp_path):
    p = tmp_path / "disk.E02"
    p.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + bytes(100))
    assert identify(p).kind == "ewf_segment"


def test_lowercase_ex02_is_segment(tmp_path):
    p = tmp_path / "disk.ex02"
    p.write_bytes(b"EVF2\r\n\x81\x00" + bytes(100))
    assert identify(p).kind == "ewf_segment"


def test_mbr_disk_with_mem_extension_is_disk(tmp_path):
    p = tmp_path / "x.mem"
    b = bytearray(1024)
    b[510:512] = b"\x55\xaa"
    p.write_bytes(b)
    assert identify(p).kind == "raw_disk"


def test_non_cloudtrail_json_is_text(tmp_path):
    p = tmp_path / "a.json"
    p.write_bytes(b'{"Records": [{"x": 1}]}')
    assert identify(p).kind == "text_log"


def test_directory_or_missing_is_unknown(tmp_path):
    assert identify(tmp_path / "nope").kind == "unknown"


def test_deeply_nested_json_does_not_raise(tmp_path):
    # Regression (C2): json.loads raised RecursionError on hostile nesting.
    p = tmp_path / "evil.json"
    p.write_bytes(b"[" * (1 << 20))
    idn = identify(p)
    assert idn.kind in ("text_log", "unknown")
    p2 = tmp_path / "evil2.json"
    p2.write_bytes(b'{"Records":[{' + b'"a":' * 200000 + b"1")
    assert identify(p2).kind in ("text_log", "unknown", "cloudtrail_json")
