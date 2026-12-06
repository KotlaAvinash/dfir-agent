"""Task 2: the hash step of a raw image also yields SHA-1 and the byte count in the same single pass."""
import hashlib

from dfir.intake.hashing import hash_files, hash_files_all
from dfir.intake.manifest import EvidenceItem
from dfir.parsers.hash_step import HashStep
from dfir.pipeline.base import StepContext
from dfir.settings import Settings


def _ctx(tmp_path):
    return StepContext(tmp_path, tmp_path / "work", Settings(workers=1, tools={}))


def test_hash_files_all_matches_hash_files(tmp_path):
    a, b = tmp_path / "a.001", tmp_path / "a.002"
    a.write_bytes(b"x" * 100)
    b.write_bytes(b"y" * 50)
    r = hash_files_all([a, b], chunk=16)
    assert (r["sha256"], r["md5"]) == hash_files([a, b])
    assert r["sha1"] == hashlib.sha1(b"x" * 100 + b"y" * 50).hexdigest()
    assert r["bytes"] == 150


def test_hash_step_raw_adds_sha1_one_pass(tmp_path):
    data = bytes(range(256)) * 300
    p = tmp_path / "disk.dd"
    p.write_bytes(data)
    it = EvidenceItem("E001", p, kind="raw_disk", playbook="windows_disk")
    out = HashStep().run(it, _ctx(tmp_path))
    assert out.status == "done"
    assert out.artifacts["sha256"] == hashlib.sha256(data).hexdigest()
    assert out.artifacts["md5"] == hashlib.md5(data).hexdigest()
    assert out.artifacts["sha1"] == hashlib.sha1(data).hexdigest()
    assert out.artifacts["bytes"] == len(data)
    assert out.artifacts["files"] == [str(p)]
    assert out.command[:2] == ["dfir-hash", "sha256+md5+sha1"]


def test_hash_step_ewf_no_sha1(tmp_path):
    p = tmp_path / "d.E01"
    p.write_bytes(b"EVF" * 100)
    it = EvidenceItem("E001", p, kind="ewf")
    out = HashStep().run(it, _ctx(tmp_path))
    assert "sha1" not in out.artifacts and "files" not in out.artifacts
    assert out.command[:2] == ["dfir-hash", "sha256+md5"]
    assert out.artifacts["sha256"] == hashlib.sha256(b"EVF" * 100).hexdigest()
