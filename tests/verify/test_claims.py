import json

import pytest

from dfir.store.schema import open_store
from dfir.verify.claims import check_finding, extract_claims
from dfir.verify.deterministic import verify_findings


# --- extraction ---------------------------------------------------------------------------

def test_extract_ips():
    c = extract_claims("Beacon to 203.0.113.7 and 2001:db8::1, not 999.1.1.1 or 12:30:45.")
    assert set(c.ips) == {"203.0.113.7", "2001:db8::1"}


def test_extract_hashes_lowercased():
    md5 = "D41D8CD98F00B204E9800998ECF8427E"
    sha1 = "a" * 40
    sha256 = "0123456789abcdef" * 4
    c = extract_claims(f"{md5} {sha1} {sha256} deadbeef {'f' * 33}")
    assert set(c.hashes) == {md5.lower(), sha1, sha256}


def test_extract_paths():
    c = extract_claims(r"Ran C:\Windows\System32\cmd.exe from \\fs01\share\x.txt and /var/log/auth.log, not /tmp or n/a.")
    assert set(c.paths) == {"c:/windows/system32/cmd.exe", "/fs01/share/x.txt", "/var/log/auth.log"}


def test_extract_users_both_forms():
    c = extract_claims(r"Logon by CORP\Bob and alice@example.com")
    assert {"bob", "corp/bob", "alice", "alice@example.com"} <= set(c.users)


def test_extract_domains_skip_file_names():
    c = extract_claims("Contacted evil.example.com and bad.ru; dropped cmd.exe, run.dll and setup.v2.exe.")
    assert set(c.domains) == {"evil.example.com", "bad.ru"}


def test_extract_domain_not_from_email_or_path():
    c = extract_claims(r"alice@corp.com wrote C:\tools\a.b.txt")
    assert c.domains == []


def test_extract_timestamps():
    c = extract_claims("At 2024-01-01T00:00:03Z and 2024-01-02 10:00:00 but not 2024-01-03.")
    assert len(c.timestamps) == 2


# --- checking -----------------------------------------------------------------------------

@pytest.fixture
def con(tmp_path):
    con = open_store(tmp_path / "s.duckdb")
    rows = [
        ("2024-01-01T00:00:00Z", "H1", "CORP\\Bob", "cmd.exe", "10.0.0.5", "203.0.113.7",
         "C:\\Windows\\System32\\cmd.exe", "logon ok", {"hash": "D41D8CD98F00B204E9800998ECF8427E",
                                                        "dom": "Evil.Example.com"}),
        ("2024-01-01T01:00:00Z", "H1", "alice", "a.exe", "10.0.0.6", None, "/var/log/x", "m2", {}),
    ]
    for ts, host, user, proc, sip, dip, path, msg, extra in rows:
        con.execute("INSERT INTO events(ts_utc,host,\"user\",process,src_ip,dst_ip,object_path,message,extra) "
                    "VALUES (?,?,?,?,?,?,?,?,?)", [ts, host, user, proc, sip, dip, path, msg, json.dumps(extra)])
    yield con
    con.close()


def _f(narrative, ids=(1,), title="t"):
    return {"title": title, "narrative": narrative, "event_ids": list(ids)}


def test_correct_finding_all_supported(con):
    r = check_finding(con, _f(r"User bob (CORP\BOB) ran c:/windows/system32/CMD.EXE to 203.0.113.7 "
                              "hash d41d8cd98f00b204e9800998ecf8427e host evil.example.com"))
    assert r.unsupported == [] and r.checkable >= 5


def test_unsupported_ip_rejected_with_list(con):
    r = check_finding(con, _f("Connection to 198.51.100.9 and 203.0.113.7"))
    assert r.unsupported == ["198.51.100.9"] and "203.0.113.7" in r.supported


def test_ip_not_matched_as_substring(con):
    r = check_finding(con, _f("src 10.0.0.50"))
    assert r.unsupported == ["10.0.0.50"]


def test_no_checkable_claims(con):
    r = check_finding(con, _f("Suspicious activity observed"))
    assert r.checkable == 0 and r.unsupported == []


def test_timestamp_window(con):
    ok = check_finding(con, _f("Happened at 2024-01-01T00:00:45Z"))
    bad = check_finding(con, _f("Happened at 2024-01-01T00:05:00Z"))
    assert ok.unsupported == [] and ok.checkable == 1
    assert len(bad.unsupported) == 1


def test_user_bare_vs_domain_form(con):
    assert check_finding(con, _f(r"CORP\bob logged on")).unsupported == []
    assert check_finding(con, _f(r"CORP\mallory logged on")).unsupported != []


def test_only_cited_events_count(con):
    assert check_finding(con, _f("to 203.0.113.7", ids=[2])).unsupported == ["203.0.113.7"]


# --- verify_findings integration ----------------------------------------------------------

def _ins(con, title, narrative, ids):
    con.execute("INSERT INTO findings(agent,title,severity,confidence,mitre,narrative,event_ids,status) "
                "VALUES ('lead',?,?,?,?,?,?,'draft')", [title, "high", "high", [], narrative, ids])


def test_verify_findings_rejects_unsupported_claims(con):
    _ins(con, "bad", "Beacon to 198.51.100.9 hash " + "a" * 32, [1])
    _ins(con, "good", "Beacon to 203.0.113.7", [1])
    _ins(con, "plain", "Something odd", [1])
    s = verify_findings(con)
    assert (s.verified, s.rejected) == (2, 1)
    notes = dict(con.execute("SELECT title, verify_note FROM findings").fetchall())
    assert notes["bad"].startswith("claims not in cited events: ")
    assert "198.51.100.9" in notes["bad"] and "a" * 32 in notes["bad"]
    assert notes["plain"] == "no checkable claims"
    assert con.execute("SELECT status FROM findings WHERE title='bad'").fetchone()[0] == "rejected"


def test_verify_note_capped_to_ten(con):
    _ins(con, "many", " ".join(f"198.51.100.{i}" for i in range(1, 20)), [1])
    verify_findings(con)
    note = con.execute("SELECT verify_note FROM findings").fetchone()[0]
    assert note.count("198.51.100.") == 10
