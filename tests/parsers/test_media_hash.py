"""Task 8: media hash = the image content (never the container), split raw as one stream."""
import hashlib
import io

from dfir.intake.manifest import EvidenceItem
from dfir.parsers import media_hash
from dfir.parsers.media_hash import MediaHash
from dfir.pipeline.base import StepContext
from dfir.settings import Settings


def _ctx(tmp_path):
    return StepContext(tmp_path, tmp_path / "work", Settings(workers=1, tools={}))


def _digests(data: bytes):
    return (hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(),
            hashlib.sha256(data).hexdigest())


def test_media_hash_raw(tmp_path):
    data = bytes(range(256)) * 1000
    p = tmp_path / "disk.dd"
    p.write_bytes(data)
    it = EvidenceItem("E001", p, kind="raw_disk", playbook="windows_disk")
    out = MediaHash().run(it, _ctx(tmp_path))
    md5, sha1, sha256 = _digests(data)
    assert out.status == "done"
    assert (out.artifacts["media_md5"], out.artifacts["media_sha1"], out.artifacts["media_sha256"]) == (
        md5, sha1, sha256)
    assert out.artifacts["media_bytes"] == len(data) and "duration_s" in out.artifacts
    assert out.tool == "dfir-media-hash" and out.rows_file is None
    assert any("in " in n and "s" in n for n in out.notes)  # the duration is noted


def test_media_hash_split_raw_one_stream(tmp_path):
    parts = [b"A" * 5000, b"B" * 7000, b"C" * 3]
    files = []
    for n, d in enumerate(parts, 1):
        f = tmp_path / f"img.{n:03d}"
        f.write_bytes(d)
        files.append(f)
    # the manifest lists the segments in an arbitrary order: they are read in .001, .002 ... order
    it = EvidenceItem("E001", files[0], segments=[files[2], files[1]], kind="raw_disk")
    out = MediaHash().run(it, _ctx(tmp_path))
    assert out.status == "done"
    assert out.artifacts["media_md5"] == hashlib.md5(b"".join(parts)).hexdigest()
    assert out.artifacts["media_bytes"] == 12003
    part_only = hashlib.md5(parts[0]).hexdigest()
    assert out.artifacts["media_md5"] != part_only


def test_media_hash_ewf_content_not_container(tmp_path, monkeypatch):
    container = tmp_path / "d.E01"
    container.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + b"compressed container bytes" * 50)
    seg = tmp_path / "d.E02"
    seg.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + b"more container")
    content = b"the real disk sectors " * 40000
    seen = {}

    class Handle:
        closed = False

        def close(self):
            self.closed = True

    handles = [Handle(), Handle()]

    def fake_open(paths):
        seen["paths"] = list(paths)
        return io.BytesIO(content), handles

    monkeypatch.setattr(media_hash, "open_ewf", fake_open)
    it = EvidenceItem("E001", container, segments=[seg], kind="ewf")
    out = MediaHash().run(it, _ctx(tmp_path))
    md5, sha1, sha256 = _digests(content)
    assert out.status == "done" and out.artifacts["media_md5"] == md5
    assert out.artifacts["media_sha256"] == sha256 and out.artifacts["media_bytes"] == len(content)
    container_md5 = hashlib.md5(container.read_bytes() + seg.read_bytes()).hexdigest()
    assert out.artifacts["media_md5"] != container_md5
    assert seen["paths"] == [container, seg]  # segments in order
    assert all(h.closed for h in handles)  # the segment handles are released


def _no_read(paths):
    raise AssertionError("the image must not be read a second time")
    yield  # pragma: no cover


def _hash_artifacts(data: bytes, files):
    md5, sha1, sha256 = _digests(data)
    return {"sha256": sha256, "md5": md5, "sha1": sha1, "bytes": len(data),
            "files": [str(f) for f in files]}


def test_media_hash_raw_reuses_hash_step(tmp_path, monkeypatch):
    data = b"raw sectors" * 500
    p = tmp_path / "disk.dd"
    p.write_bytes(data)
    monkeypatch.setattr(media_hash, "_raw_stream", _no_read)
    ctx = _ctx(tmp_path)
    ctx.dep_artifacts = {"hash": _hash_artifacts(data, [p])}
    out = MediaHash().run(EvidenceItem("E001", p, kind="raw_disk"), ctx)
    md5, sha1, sha256 = _digests(data)
    assert out.status == "done"
    assert (out.artifacts["media_md5"], out.artifacts["media_sha1"], out.artifacts["media_sha256"]) == (
        md5, sha1, sha256)
    assert out.artifacts["media_bytes"] == len(data) and out.artifacts["duration_s"] == 0.0
    assert "raw image: content = container; digests of the hash step reused (no second read)" in out.notes
    assert out.command[:3] == ["dfir-media-hash", "md5+sha1+sha256", "raw_disk"]


def test_media_hash_raw_reuse_with_segments_in_manifest_order(tmp_path, monkeypatch):
    parts = [b"A" * 500, b"B" * 700]
    f1, f2 = tmp_path / "i.001", tmp_path / "i.002"
    f1.write_bytes(parts[0])
    f2.write_bytes(parts[1])
    monkeypatch.setattr(media_hash, "_raw_stream", _no_read)
    ctx = _ctx(tmp_path)
    ctx.dep_artifacts = {"hash": _hash_artifacts(b"".join(parts), [f1, f2])}
    out = MediaHash().run(EvidenceItem("E001", f1, segments=[f2], kind="raw_disk"), ctx)
    assert out.status == "done" and out.artifacts["media_bytes"] == 1200


def test_media_hash_raw_reads_when_hash_artifacts_incomplete(tmp_path):
    data = b"raw sectors" * 500
    p = tmp_path / "disk.dd"
    p.write_bytes(data)
    full = _hash_artifacts(data, [p])
    no_sha1 = {k: v for k, v in full.items() if k != "sha1"}
    wrong_files = {**full, "files": [str(tmp_path / "other.dd")]}
    bad_bytes = {**full, "bytes": "12"}
    md5, sha1, sha256 = _digests(data)
    for dep in (no_sha1, wrong_files, bad_bytes, {}):
        ctx = _ctx(tmp_path)
        ctx.dep_artifacts = {"hash": dep}
        out = MediaHash().run(EvidenceItem("E001", p, kind="raw_disk"), ctx)
        assert out.status == "done" and out.artifacts["media_sha1"] == sha1
        assert out.artifacts["media_md5"] == md5 and out.artifacts["media_sha256"] == sha256
        assert not any("reused" in n for n in out.notes)


def test_media_hash_ewf_never_reuses(tmp_path, monkeypatch):
    container = tmp_path / "d.E01"
    container.write_bytes(b"EVF container")
    content = b"decompressed disk" * 100
    calls = []

    def fake_open(paths):
        calls.append(list(paths))
        return io.BytesIO(content), []

    monkeypatch.setattr(media_hash, "open_ewf", fake_open)
    ctx = _ctx(tmp_path)
    ctx.dep_artifacts = {"hash": _hash_artifacts(container.read_bytes(), [container])}
    out = MediaHash().run(EvidenceItem("E001", container, kind="ewf"), ctx)
    assert calls == [[container]]
    assert out.artifacts["media_md5"] == _digests(content)[0]


def test_media_hash_failures_are_step_failures(tmp_path, monkeypatch):
    def boom(paths):
        raise RuntimeError("bad chunk table")

    monkeypatch.setattr(media_hash, "open_ewf", boom)
    it = EvidenceItem("E001", tmp_path / "d.E01", kind="ewf")
    (tmp_path / "d.E01").write_bytes(b"x")
    out = MediaHash().run(it, _ctx(tmp_path))
    assert out.status == "failed" and "bad chunk table" in " ".join(out.notes)
    vm = EvidenceItem("E002", tmp_path / "d.vmdk", kind="vmdk")
    assert MediaHash().run(vm, _ctx(tmp_path)).status == "failed"
