import json

from dfir.store.artifacts import INDEX_COLUMNS, load_artifact_index, merge_index_part, write_index_part
from dfir.store.loader import delete_evidence_rows
from dfir.store.schema import open_store


def _row(path, step, status="done", sha="aa"):
    return {"path_in_image": path, "extracted_path": f"x/{path}" if status == "done" else "",
            "size_bytes": "1", "sha256": sha, "status": status, "reason": "", "step": step}


def test_load_artifact_index_replaces_rows(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    idx = tmp_path / "_index.csv"
    write_index_part(idx, [_row("C:/a", "s1"), _row("C:/b", "s1", status="skipped")])
    assert load_artifact_index(con, idx, "E001") == 1
    write_index_part(idx, [_row("C:/a", "s1", sha="bb"), _row("C:/c", "s1")])
    assert load_artifact_index(con, idx, "E001") == 2
    rows = con.execute("select path, hashes, extracted_path, recovered from artifacts "
                       "where evidence_id='E001' order by path").fetchall()
    assert [r[0] for r in rows] == ["C:/a", "C:/c"]
    assert json.loads(rows[0][1]) == {"sha256": "bb", "md5": ""} and rows[0][2] == "x/C:/a" and rows[0][3] is False
    load_artifact_index(con, idx, "E002")  # other evidence untouched by E001 reload
    assert con.execute("select count(*) from artifacts").fetchone()[0] == 4


def test_extracted_index_has_md5(tmp_path):
    import hashlib
    from dfir.store.artifacts import copy_hashed
    src = tmp_path / "s.bin"
    src.write_bytes(b"hello")
    sha, n, md5 = copy_hashed(src, tmp_path / "d" / "s.bin")
    assert (sha, n, md5) == (hashlib.sha256(b"hello").hexdigest(), 5, hashlib.md5(b"hello").hexdigest())
    assert INDEX_COLUMNS[INDEX_COLUMNS.index("sha256") + 1] == "md5"
    con = open_store(tmp_path / "c.duckdb")
    idx = tmp_path / "_index.csv"
    write_index_part(idx, [dict(_row("C:/a", "s1"), md5="m5")])
    load_artifact_index(con, idx, "E001")
    h = con.execute("select hashes from artifacts").fetchone()[0]
    assert json.loads(h) == {"sha256": "aa", "md5": "m5"}


def test_delete_evidence_rows_clears_artifacts(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    idx = tmp_path / "_index.csv"
    write_index_part(idx, [_row("C:/a", "s1")])
    load_artifact_index(con, idx, "E001")
    load_artifact_index(con, idx, "E002")
    delete_evidence_rows(con, "E001")
    assert con.execute("select evidence_id from artifacts").fetchall() == [("E002",)]


def test_merge_keeps_other_steps_and_never_duplicates(tmp_path):
    idx, part = tmp_path / "_index.csv", tmp_path / "part.csv"
    write_index_part(part, [_row("C:/a", "whatever")])
    merge_index_part(idx, part, "s1")
    write_index_part(part, [_row("C:/z", "whatever")])
    merge_index_part(idx, part, "s2")
    write_index_part(part, [_row("C:/a2", "whatever")])
    merge_index_part(idx, part, "s1")  # rerun of s1 replaces only its rows
    import csv
    rows = list(csv.DictReader(idx.open(encoding="utf-8")))
    assert [(r["path_in_image"], r["step"]) for r in rows] == [("C:/z", "s2"), ("C:/a2", "s1")]
    assert list(rows[0].keys()) == INDEX_COLUMNS
