"""Single-pass deterministic loader (plan H2 task 5): stored values, ids, loader thread."""
import json
import random
import struct
import threading
import time

import pytest

import legacy_loader_oracle as legacy
from dfir.store import loader as ld
from dfir.store.schema import open_store


def _write_lines(path, lines):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(x if isinstance(x, str) else json.dumps(x) for x in lines) + "\n")


def _floats(n, seed=7):
    rnd = random.Random(seed)
    out = [float(10 ** k) for k in range(-9, 24)] + [1.5 * 10 ** k for k in range(-9, 24)]
    out += [0.0, -0.0, 1e-4, 9.999e-5, 1e16, 9999999999999998.0, 5e-324, 1.7976931348623157e308]
    while len(out) < n:
        if rnd.random() < 0.5:
            out.append(rnd.random() * 10 ** rnd.randint(-30, 30) * rnd.choice((1, -1)))
        else:
            v = struct.unpack("d", struct.pack("Q", rnd.getrandbits(64)))[0]
            if v == v and v not in (float("inf"), float("-inf")):
                out.append(v)
    return out


def _tricky_rows():
    ctrl = "".join(chr(c) for c in range(0, 128))
    rows = [
        {"kind": "event", "message": "plain", "artifact": "prefetch", "pid": 42, "user": "bob",
         "extra": {"a": 1, "b": [1, 2, {"c": None}], "t": True}},
        {"kind": "event", "message": "uni \u00e9\u65e5\U0001f600\u2028", "host": "H\u00c9",
         "extra": {"u": "\u00e9 \u65e5 \U0001f600 \u2028 \x7f", "k\u00e9y": "v"}},
        {"kind": "event", "message": "ctrl", "extra": {"s": ctrl}},
        {"kind": "event", "message": {"nested": {"x": 1.5, "y": "\u00e9"}}, "pid": 1.0, "host": {"a": 1},  # a host that is already its own normal form
         "user": 1e20, "process": [1, "a"], "action": False, "src_ip": 12345678901234567890123,
         "dst_ip": -7, "extra": "just a string"},
        {"kind": "event", "message": "nan", "extra": {"n": float("nan"), "i": float("inf"),
                                                      "m": float("-inf")}, "process": float("nan"),
         "action": float("inf")},
        {"kind": "event", "message": "list extra", "extra": [1, 2.5e-7, "x"]},
        {"kind": "event", "message": "null extra", "extra": None, "host": None},
        {"kind": "event", "message": "bad ts", "ts_utc": "not a time \u00e9", "extra": {"u": "\u00e9", "f": 1e20}},
        {"kind": "event", "message": "bad ts no extra", "ts_utc": "nope"},
        {"kind": "event", "message": "good ts", "ts_utc": "2024-03-01T12:00:00+02:00", "pid": "77"},
        {"kind": "event", "message": "naive ts", "ts_utc": "2024-03-01 12:00:00", "pid": "x"},
        {"kind": "event", "message": "hexy", "extra": {"h": "a1e5f00d" * 4, "s": "x:1e5", "g": "1e5"}},
        {"kind": "event", "message": "big int", "extra": {"i": 123456789012345678901234567890,
                                                          "j": 132514894560000000}},
        {"kind": "detection", "rule_id": 5, "rule_name": {"x": 1, "y": "\u00e9"}, "severity": True,
         "mitre": ["T1", 5, {"a": 1}, None, True, 1.5],
         "event": {"message": "d1", "artifact": "hayabusa", "extra": {"u": "\u00e9", "v": 1e20},
                   "pid": 3.5, "ts_utc": "2024-03-01T10:00:00Z"}},
        {"kind": "detection", "rule_id": "r", "mitre": "T1", "event": {"message": "d2", "ts_utc": "bad"}},
        {"kind": "detection", "rule_id": "r", "mitre": [], "event": "notadict"},
        {"kind": "detection", "rule_id": "r", "mitre": ["T1003", "T1059.001"], "rule_name": "Mimikatz",
         "severity": "high", "event": {"message": "d3", "extra": None}},
        {"kind": "detection", "rule_id": "no event"},
        {"kind": "detection", "rule_id": "null event", "event": None},
        {"kind": "event", "message": "kind obj"} | {"kind": {"a": 1}},
        {"kind": "weird", "message": "w"},
        {"message": "no kind"},
        {"kind": "event", "artifact": "browser.history", "message": "cat", "source_file": "C:/x"},
        {"kind": "event", "artifact": "evtx.security.4624", "message": "cat2"},
        {"kind": "event", "artifact": " Prefetch ", "message": "cat3"},
    ]
    for i, v in enumerate(_floats(400)):
        rows.append({"kind": "event", "message": f"f{i}", "extra": {"v": v, "w": [v, -v]},
                     "pid": v if i % 5 == 0 else i})
    return rows


def _dump(con):
    ev = con.execute("SELECT * FROM events ORDER BY id").fetchall()
    det = con.execute("SELECT * FROM detections ORDER BY id").fetchall()
    return ev, det


def test_stored_values_match_the_row_by_row_loader(tmp_path):
    """Every stored value (ids, scalars, extra JSON with ensure_ascii, categories, detections) is
    what the old Python row-by-row path stored; malformed lines are skipped and counted the same."""
    f = tmp_path / "rows.jsonl"
    lines = _tricky_rows()
    lines[3:3] = ["{broken", "", "   ", "[1,2]", '"str"', "5", "null",
                  '{"kind":"event","message":"trail"} x', '{"kind":"event"} {"kind":"event"}']
    lines.append(json.dumps({"kind": "event", "message": "raw \u00e9 \u2028 \u0085 sep"}, ensure_ascii=False))
    _write_lines(f, lines)
    old = open_store(tmp_path / "old.duckdb")
    s_old: dict = {}
    n_old = legacy.load_rows(old, f, "E1", "step", s_old)
    new = open_store(tmp_path / "new.duckdb")
    s_new: dict = {}
    n_new = ld.load_rows(new, f, "E1", "step", s_new)
    assert (n_new, s_new["skipped"]) == (n_old, s_old["skipped"]) and s_new["surrogates"] == 0
    ev_old, det_old = _dump(old)
    ev_new, det_new = _dump(new)
    assert len(ev_new) == len(ev_old) == n_old
    for a, b in zip(ev_new, ev_old):
        assert a == b
    assert det_new == det_old


def test_host_is_normalised_and_the_original_kept_in_extra(tmp_path):
    """Plan H2 M1: HOST.domain.local and host -> HOST; extra.host_raw only when it differs."""
    f = tmp_path / "rows.jsonl"
    _write_lines(f, [
        {"kind": "event", "message": "fqdn", "host": "WS01.corp.local", "extra": {"k": 1}},
        {"kind": "event", "message": "lower", "host": "ws01"},
        {"kind": "event", "message": "same", "host": "WS01", "extra": {"k": 2}},
        {"kind": "event", "message": "ip4", "host": "10.1.2.3"},
        {"kind": "event", "message": "ip6", "host": "fe80::1", "extra": {"k": 3}},
        {"kind": "event", "message": "none"},
        {"kind": "event", "message": "uni", "host": "hé.example.com"},
        {"kind": "event", "message": "dot", "host": ".weird"},
        {"kind": "event", "message": "keeps parser host_raw", "host": "a.b", "extra": {"host_raw": "x"}},
        {"kind": "event", "message": "non-object extra", "host": "a.b", "extra": [1, 2]},
        {"kind": "event", "message": "odd float", "host": "f.g", "extra": {"v": 1e-7}},
        {"kind": "event", "message": "bad ts", "host": "t.u", "ts_utc": "nope"},
        {"kind": "detection", "rule_id": "r", "event": {"message": "det", "host": "dc01.corp.local"}},
    ])
    con = open_store(tmp_path / "c.duckdb")
    ld.load_rows(con, f, "E1", "s")
    got = {m: (h, x) for m, h, x in con.execute(
        "SELECT message, host, extra::VARCHAR FROM events").fetchall()}
    assert got["fqdn"] == ("WS01", '{"k":1,"host_raw":"WS01.corp.local"}')
    assert got["lower"] == ("WS01", '{"host_raw":"ws01"}')
    assert got["same"] == ("WS01", '{"k":2}')
    assert got["ip4"] == ("10.1.2.3", None)
    assert got["ip6"] == ("fe80::1", '{"k":3}')
    assert got["none"] == (None, None)
    assert got["uni"] == ("HÉ", '{"host_raw":"h\\u00e9.example.com"}')
    assert got["dot"] == (".weird", None)
    assert got["keeps parser host_raw"] == ("A", '{"host_raw":"x"}')
    assert got["non-object extra"] == ("A", "[1,2]")
    assert got["odd float"][0] == "F" and '"host_raw":"f.g"' in got["odd float"][1]
    assert got["bad ts"][0] == "T" and '"host_raw":"t.u"' in got["bad ts"][1] and "_ts_raw" in got["bad ts"][1]
    assert got["det"][0] == "DC01" and '"host_raw":"dc01.corp.local"' in got["det"][1]


def test_extra_json_is_ascii_and_compact(tmp_path):
    f = tmp_path / "rows.jsonl"
    _write_lines(f, [{"kind": "event", "message": "m", "extra": {"u": "\u00e9", "v": 1e20, "s": 1e-5}}])
    con = open_store(tmp_path / "c.duckdb")
    ld.load_rows(con, f, "E1", "s")
    assert con.execute("SELECT extra::VARCHAR FROM events").fetchone()[0] == '{"u":"\\u00e9","v":1e+20,"s":1e-05}'


def test_ids_follow_the_current_max_and_the_sequence_never_collides(tmp_path):
    f = tmp_path / "rows.jsonl"
    _write_lines(f, [{"kind": "event", "message": "a"}, "{bad",
                     {"kind": "detection", "rule_id": "r", "event": {"message": "b"}},
                     {"kind": "event", "message": "c"}])
    con = open_store(tmp_path / "c.duckdb")
    assert ld.load_rows(con, f, "E1", "p1") == 3
    assert [r[0] for r in con.execute("SELECT id FROM events ORDER BY id").fetchall()] == [1, 2, 3]
    assert con.execute("SELECT event_ids FROM detections").fetchone()[0] == [2]
    # an inserter relying on the column default never reuses an id the loader handed out
    con.execute("INSERT INTO events(message) VALUES ('by default')")
    assert con.execute("SELECT id FROM events WHERE message='by default'").fetchone()[0] == 4
    ld.load_rows(con, f, "E1", "p2")
    assert [r[0] for r in con.execute("SELECT id FROM events WHERE parser='p2' ORDER BY id").fetchall()] == [5, 6, 7]
    # ids of deleted rows are not handed out again (findings may still cite them)
    ld.delete_rows(con, "E1", "p2")
    ld.load_rows(con, f, "E1", "p2")
    assert [r[0] for r in con.execute("SELECT id FROM events WHERE parser='p2' ORDER BY id").fetchall()] == [8, 9, 10]
    con.execute("INSERT INTO detections(rule_id) VALUES ('d')")
    ids = [r[0] for r in con.execute("SELECT id FROM detections ORDER BY id").fetchall()]
    assert len(ids) == len(set(ids))


def test_events_are_stored_in_id_order(tmp_path):
    f = tmp_path / "rows.jsonl"
    _write_lines(f, [{"kind": "event", "message": f"m{i}"} for i in range(3000)])
    con = open_store(tmp_path / "c.duckdb")
    ld.load_rows(con, f, "E1", "p")
    ids = [r[0] for r in con.execute("SELECT id FROM events").fetchall()]
    assert ids == sorted(ids) == list(range(1, 3001))


def test_missing_rows_file_raises_and_rolls_back(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    with pytest.raises(Exception):
        ld.load_rows(con, tmp_path / "missing.jsonl", "E1", "t")
    assert con.execute("SELECT count(*) FROM events").fetchone()[0] == 0


# --- loader thread -------------------------------------------------------------------------

def _step_files(tmp_path):
    files = {}
    for eid, sid, n in (("E001", "a_step", 5), ("E001", "b_step", 3), ("E002", "a_step", 4),
                        ("E002", "c_step", 2)):
        p = tmp_path / f"{eid}_{sid}.jsonl"
        rows = []
        for i in range(n):
            rows.append({"kind": "event", "message": f"{sid}-{i}", "raw_ref": f"{eid}:{sid}:{i}"})
            if i == 1:
                rows.append({"kind": "detection", "rule_id": f"{sid}", "mitre": ["T1"],
                             "event": {"message": "det", "raw_ref": f"{eid}:{sid}:det"}})
        _write_lines(p, rows)
        files[(eid, sid)] = p
    return files


def _drain(rl, n, timeout=60):
    got = []
    end = time.monotonic() + timeout
    while len(got) < n and time.monotonic() < end:
        r = rl.get(0.2)
        if r is not None:
            got.append(r)
    assert len(got) == n, got
    return got


def _run_loader(tmp_path, db, order, files, keys):
    con = open_store(db)
    rl = ld.RowLoader(con, keys, tmp_dir=tmp_path / "tmp")
    try:
        loads = 0
        for key in order:
            if key in files:
                rl.submit(key, files[key])
                loads += 1
            else:
                rl.release(key)
        results = _drain(rl, loads)
    finally:
        rl.close()
    assert all(r.error is None for r in results), results
    ev = set(con.execute("SELECT id, evidence_id, parser, raw_ref FROM events").fetchall())
    det = set((r[0], tuple(r[1]), r[2]) for r in
              con.execute("SELECT id, event_ids, parser FROM detections").fetchall())
    con.close()
    return ev, det


def test_ids_identical_whatever_order_steps_finish(tmp_path):
    files = _step_files(tmp_path)
    keys = [("E001", "a_step"), ("E001", "b_step"), ("E001", "hash"), ("E002", "a_step"),
            ("E002", "c_step"), ("E002", "failed_step")]
    orders = [list(keys), list(reversed(keys))]
    for seed in (1, 2, 3):
        o = list(keys)
        random.Random(seed).shuffle(o)
        orders.append(o)
    results = [_run_loader(tmp_path, tmp_path / f"db{i}.duckdb", o, files, keys)
               for i, o in enumerate(orders)]
    assert all(r == results[0] for r in results[1:])
    ev, det = results[0]
    by_id = sorted(ev)
    assert [r[0] for r in by_id] == list(range(1, len(ev) + 1))  # small, dense, sequential
    # applied in step-key order: E001/a_step first, E002/c_step last
    assert by_id[0][1:3] == ("E001", "a_step") and by_id[-1][1:3] == ("E002", "c_step")
    det_events = {i: (e, p, ref) for i, e, p, ref in ev}
    assert all(det_events[eids[0]][2].endswith(":det") for _, eids, _ in det)


def test_a_failed_load_releases_its_slot_and_the_thread_survives(tmp_path):
    files = _step_files(tmp_path)
    con = open_store(tmp_path / "c.duckdb")
    keys = [("E001", "a_step"), ("E001", "b_step")]
    rl = ld.RowLoader(con, keys, tmp_dir=tmp_path / "tmp")
    try:
        rl.submit(("E001", "b_step"), files[("E001", "b_step")], token="b")
        rl.submit(("E001", "a_step"), tmp_path / "missing.jsonl", token="a")
        got = {r.key: r for r in _drain(rl, 2)}
        assert got[("E001", "a_step")].error and got[("E001", "a_step")].token == "a"
        assert got[("E001", "b_step")].error is None and got[("E001", "b_step")].rows == 4
        rl.submit(("E001", "a_step"), files[("E001", "a_step")])  # reloaded later: still served
        assert _drain(rl, 1)[0].rows == 6
    finally:
        rl.close()
    assert con.execute("SELECT count(*) FROM events").fetchone()[0] == 10


def test_resubmitted_step_replaces_its_rows(tmp_path):
    files = _step_files(tmp_path)
    con = open_store(tmp_path / "c.duckdb")
    key = ("E001", "a_step")
    rl = ld.RowLoader(con, [key], tmp_dir=tmp_path / "tmp")
    try:
        rl.submit(key, files[key])
        rl.submit(key, files[key])
        _drain(rl, 2)
        rl.submit(key, None)  # finished without a rows file: its old rows go
        assert _drain(rl, 1)[0].rows == 0
    finally:
        rl.close()
    assert con.execute("SELECT count(*) FROM events").fetchone()[0] == 0
    assert con.execute("SELECT count(*) FROM detections").fetchone()[0] == 0


def test_loader_connection_limits_and_temp_dir(tmp_path):
    con = open_store(tmp_path / "c.duckdb")
    tmp = tmp_path / "_system" / "tmp"
    rl = ld.RowLoader(con, [], tmp_dir=tmp, memory_limit="256MB")
    try:
        assert tmp.is_dir()
        lim = con.execute("SELECT current_setting('memory_limit')").fetchone()[0]
        assert lim.replace(" ", "").upper() in ("256.0MB", "256MB", "244.1MIB", "244.1MB")
        assert con.execute("SELECT current_setting('temp_directory')").fetchone()[0].replace("\\", "/") \
            == str(tmp).replace("\\", "/")
    finally:
        rl.close()


def test_unpaired_surrogate_lines_are_skipped_and_counted(tmp_path):
    f = tmp_path / "rows.jsonl"
    _write_lines(f, [{"kind": "event", "message": "ok \U0001f600"},
                     json.dumps({"kind": "event", "message": "bad \udc80 byte"}),
                     json.dumps({"kind": "event", "message": "lone high \ud83d!"}),
                     "{broken"])
    con = open_store(tmp_path / "c.duckdb")
    stats: dict = {}
    assert ld.load_rows(con, f, "E1", "s", stats) == 1
    assert stats == {"skipped": 3, "surrogates": 2}


def test_cancel_rolls_the_load_back(tmp_path):
    files = _step_files(tmp_path)
    con = open_store(tmp_path / "c.duckdb")
    ld.load_rows(con, files[("E001", "b_step")], "E001", "a_step")  # old rows of the key
    for after in (0, 1, 3, 6):  # cancelled before BEGIN, after the delete, mid-insert, ...
        calls = []

        def cancel():
            calls.append(1)
            return len(calls) > after
        with pytest.raises(ld.LoadCancelled):
            ld.replace_rows(con, files[("E001", "a_step")], "E001", "a_step", cancel=cancel)
        assert con.execute("SELECT count(*) FROM events").fetchone()[0] == 4  # old rows untouched
    assert ld.replace_rows(con, files[("E001", "a_step")], "E001", "a_step", cancel=lambda: False) == 6


def test_newer_submit_replaces_a_waiting_load(tmp_path):
    files = _step_files(tmp_path)
    con = open_store(tmp_path / "c.duckdb")
    keys = [("E001", "a_step"), ("E001", "b_step")]
    rl = ld.RowLoader(con, keys, tmp_dir=tmp_path / "tmp")
    try:
        rl.submit(("E001", "b_step"), files[("E001", "b_step")], token="old")  # waits for a_step
        rl.submit(("E001", "b_step"), None, token="new")  # the rerun: delete only
        rl.release(("E001", "a_step"))
        got = {r.token: r for r in _drain(rl, 2)}
        assert got["old"].error.startswith("superseded") and got["new"].error is None
    finally:
        rl.close()
    assert con.execute("SELECT count(*) FROM events").fetchone()[0] == 0


def test_loader_owns_its_connection_and_tolerates_bad_settings(tmp_path):
    files = _step_files(tmp_path)
    db = tmp_path / "c.duckdb"
    con = open_store(db)
    key = ("E001", "a_step")
    rl = ld.RowLoader(con, [key], tmp_dir=tmp_path / "tmp", memory_limit="lots", db_path=db)
    assert any("memory_limit" in e for e in rl.setup_errors)
    con.close()  # the caller's connection may go while the loader still works
    try:
        rl.submit(key, files[key])
        assert _drain(rl, 1)[0].rows == 6
    finally:
        rl.close()
    con = open_store(db)
    assert con.execute("SELECT count(*) FROM events").fetchone()[0] == 6


def test_abandon_cancels_a_running_load(tmp_path, monkeypatch):
    """close(abandon=True) while a load runs: it raises at its next statement and rolls back."""
    files = _step_files(tmp_path)
    con = open_store(tmp_path / "c.duckdb")
    key = ("E001", "a_step")
    started = threading.Event()
    real_insert = ld._insert

    def slow_insert(c, *a, **k):
        started.set()
        time.sleep(0.5)  # abandon lands here, between statements
        return real_insert(c, *a, **k)
    monkeypatch.setattr(ld, "_insert", slow_insert)
    rl = ld.RowLoader(con, [key], tmp_dir=tmp_path / "tmp")
    rl.submit(key, files[key])
    assert started.wait(10)
    rl.close(abandon=True)
    assert not rl.alive
    assert con.execute("SELECT count(*) FROM events").fetchone()[0] == 0
    assert rl.poll() == []


def test_abandoned_loader_stops_without_applying_waiting_loads(tmp_path):
    files = _step_files(tmp_path)
    con = open_store(tmp_path / "c.duckdb")
    keys = [("E001", "a_step"), ("E001", "b_step")]
    rl = ld.RowLoader(con, keys, tmp_dir=tmp_path / "tmp")
    rl.submit(("E001", "b_step"), files[("E001", "b_step")])  # waits for a_step, which never finishes
    rl.close(abandon=True)
    assert not rl.alive
    assert con.execute("SELECT count(*) FROM events").fetchone()[0] == 0
    assert not [t for t in threading.enumerate() if t.name.startswith("dfir-loader")]


def test_two_million_rows_stream_under_a_small_memory_limit(tmp_path):
    f = tmp_path / "big.jsonl"
    n = 2_000_000
    with open(f, "w", encoding="utf-8", newline="\n") as out:
        ev = '{"kind":"event","ts_utc":"2024-03-01T10:00:00Z","artifact":"evtx.security","pid":%d,"message":"m%d","extra":{"i":%d}}\n'
        det = '{"kind":"detection","rule_id":"r%d","mitre":["T1"],"event":{"message":"d%d","raw_ref":"x"}}\n'
        out.writelines(det % (i, i) if i % 1000 == 0 else ev % (i, i, i) for i in range(n))
    con = open_store(tmp_path / "c.duckdb")
    rl = ld.RowLoader(con, [("E1", "big")], tmp_dir=tmp_path / "_system" / "tmp", memory_limit="256MB")
    try:
        t0 = time.monotonic()
        rl.submit(("E1", "big"), f)
        r = _drain(rl, 1, timeout=600)[0]
        print(f"2M rows loaded in {time.monotonic() - t0:.1f}s")
    finally:
        rl.close()
    assert r.error is None and r.rows == n
    assert con.execute("SELECT count(*), min(id), max(id) FROM events").fetchone() == (n, 1, n)
    assert con.execute("SELECT count(*) FROM detections d JOIN events e ON e.id = d.event_ids[1] "
                       "WHERE e.message = 'd' || substr(d.rule_id, 2)").fetchone()[0] == n // 1000
    assert con.execute("SELECT pid FROM events WHERE id = 2").fetchone()[0] == 1
