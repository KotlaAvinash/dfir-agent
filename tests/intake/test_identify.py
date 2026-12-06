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
    ("pcap_le", "a.pcap", _put(64, (0, b"\xd4\xc3\xb2\xa1")), "pcap"),
    ("pcap_be", "a.pcap", _put(64, (0, b"\xa1\xb2\xc3\xd4")), "pcap"),
    ("pcap_ns", "a.pcap", _put(64, (0, b"\x4d\x3c\xb2\xa1")), "pcap"),
    ("pcapng", "a.pcapng", _put(64, (0, b"\x0a\x0d\x0d\x0a"), (8, b"\x4d\x3c\x2b\x1a")), "pcap"),
    ("pcap_with_mbr_bytes", "a.pcap", _put(1024, (0, b"\xd4\xc3\xb2\xa1"), (510, b"\x55\xaa")), "pcap"),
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
    ("gz", "a.gz", gzip.compress(bytes(range(256)) * 4), "archive"),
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


# ---- Plan E task 1: encoding-aware text, imaging logs, listings, documents, raw splits ----

import codecs  # noqa: E402

from dfir.intake.identify import detect_encoding  # noqa: E402

CSV_LINES = "".join(
    f"2024-05-01 10:{i % 60:02d}:00,host1,event {i}\n" for i in range(60)
)


def test_detect_encoding_variants():
    assert detect_encoding(codecs.BOM_UTF8 + b"abc") == "utf-8-sig"
    assert detect_encoding(codecs.BOM_UTF16_LE + "abc".encode("utf-16-le")) == "utf-16-le"
    assert detect_encoding(codecs.BOM_UTF16_BE + "abc".encode("utf-16-be")) == "utf-16-be"
    assert detect_encoding("hello world line\n".encode("utf-16-le")) == "utf-16-le"
    assert detect_encoding("hello world line\n".encode("utf-16-be")) == "utf-16-be"
    assert detect_encoding("plain ascii é".encode("utf-8")) == "utf-8"
    assert detect_encoding("caf\xe9 au lait ".encode("cp1252") * 5) == "cp1252"
    assert detect_encoding(bytes(range(0, 32)) * 20) is None


def test_utf16le_bom_csv_is_text_log(tmp_path):
    p = tmp_path / "events.csv"
    p.write_bytes(codecs.BOM_UTF16_LE + CSV_LINES.encode("utf-16-le"))
    r = identify(p)
    assert r.kind == "text_log" and "encoding:utf-16-le" in r.notes


def test_utf16le_without_bom_is_text_log(tmp_path):
    p = tmp_path / "events.csv"
    p.write_bytes(CSV_LINES.encode("utf-16-le"))
    r = identify(p)
    assert r.kind == "text_log" and "encoding:utf-16-le" in r.notes


def test_utf8_bom_is_text_log(tmp_path):
    p = tmp_path / "events.log"
    p.write_bytes(codecs.BOM_UTF8 + CSV_LINES.encode("utf-8"))
    r = identify(p)
    assert r.kind == "text_log" and "encoding:utf-8-sig" in r.notes


def test_gzip_text_is_text_log_with_gzip_note(tmp_path):
    p = tmp_path / "events.log.gz"
    p.write_bytes(gzip.compress(CSV_LINES.encode("utf-8")))
    r = identify(p)
    assert r.kind == "text_log"
    assert "gzip" in r.notes and "encoding:utf-8" in r.notes


def test_gzip_binary_still_archive(tmp_path):
    p = tmp_path / "blob.gz"
    p.write_bytes(gzip.compress(bytes(range(256)) * 40))
    r = identify(p)
    assert r.kind == "archive" and "gzip" in r.notes


def test_ftk_imager_log_is_imaging_log(tmp_path):
    p = tmp_path / "image.E01.txt"
    text = ("Created By AccessData\u00ae FTK\u00ae Imager 9.9.9.9\r\n\r\n"
            "Case Information:\r\nAcquired using: ADI9.9.9.9\r\n")
    p.write_bytes(codecs.BOM_UTF8 + text.encode("utf-8"))
    assert identify(p).kind == "imaging_log"


def test_ewfacquire_log_is_imaging_log(tmp_path):
    p = tmp_path / "acq.log"
    p.write_bytes(b"ewfacquire 20171109\n\nAcquiry completed at: Dec 04, 2024 10:00:00\n")
    assert identify(p).kind == "imaging_log"


@pytest.mark.parametrize("enc", ["utf-16", "utf-8"])
def test_ftk_listing_csv_detected(tmp_path, enc):
    p = tmp_path / "listing.csv"
    text = ('Filename,Full Path,Size,Created,Modified,Accessed\r\n'
            'a.txt,"img/Root/a.txt",12,2024-01-01 10:00:00,2024-01-01 10:00:00,2024-01-01 10:00:00\r\n')
    p.write_bytes(text.encode(enc))  # "utf-16" writes a BOM
    assert identify(p).kind == "ftk_listing"


def test_readme_is_text_document(tmp_path):
    p = tmp_path / "README.txt"
    p.write_bytes(b"This package contains triage output.\nUse the tools folder.\n" * 20)
    assert identify(p).kind == "text_document"


def test_dated_text_is_text_log(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_bytes(CSV_LINES.encode())
    assert identify(p).kind == "text_log"


def test_raw_split_segments(tmp_path):
    p1 = tmp_path / "disk.001"
    b = bytearray(1024)
    b[510:512] = b"\x55\xaa"
    p1.write_bytes(b)
    p2 = tmp_path / "disk.002"
    p2.write_bytes(bytes(1024))
    p3 = tmp_path / "other.002"  # no matching .001
    p3.write_bytes(bytes(range(128, 256)) * 8)
    assert identify(p1).kind == "raw_disk"
    r = identify(p2)
    assert r.kind == "raw_segment"
    assert identify(p3).kind != "raw_segment"


def test_binary_uint32_array_is_not_utf16_text(tmp_path):
    import struct

    p = tmp_path / "blob.dat"
    p.write_bytes(struct.pack("<512I", *range(1, 513)))
    assert identify(p).kind == "unknown"


def test_readme_with_ips_and_versions_is_text_document(tmp_path):
    p = tmp_path / "NOTES.txt"
    p.write_bytes(
        b"Server 10.10.10.10 runs tool version 1.2.34\n"
        b"Gateway 192.168.1.254 build 2.10.15\n"
        b"Serial 1234567890 and 9876543210 are assets\n" * 10
    )
    assert identify(p).kind == "text_document"


@pytest.mark.parametrize("line", [
    "2020-09-18 03:04:05 user logged in",
    "Sep 18 03:04:05 host sshd[1]: accepted",
    "9/18/2020 8:37 PM service started",
    "18.09.2020 22:18 service started",
    "1600000000 something happened",
])
def test_real_dated_lines_are_text_log(tmp_path, line):
    _check_dated(tmp_path, line)


@pytest.mark.parametrize("line", [
    "2020-09-18T03:04:05Z user logged in",
    "2020-09-18 03:04:05 W3C GET /index.html 200",
    "9/18/2020 10:18:11 PM service started",
    "Fri, 18 Sep 2020 03:04:05 GMT request served",
    "Sep 18 03:04:05 host sshd[1]: accepted",
    "<34>1 2020-09-18T03:04:05.003Z host app 1 ID47 - message",
    '127.0.0.1 - - [18/Sep/2020:03:04:05 +0000] "GET / HTTP/1.1" 200 1',
    "18/Sep/2020 03:04:05 something happened",
    "1600000000.123456\tCabc\t10.0.0.1\t1234",
])
def test_common_log_timestamp_styles_are_text_log(tmp_path, line):
    _check_dated(tmp_path, line)


def _check_dated(tmp_path, line):
    p = tmp_path / "events.txt"
    p.write_bytes((line + "\n").encode() * 30)
    assert identify(p).kind == "text_log"
