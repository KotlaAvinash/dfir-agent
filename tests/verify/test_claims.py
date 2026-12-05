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


# --- fix round 1: false rejections ---------------------------------------------------------

def _ev(con, **cols):
    keys = ", ".join(f'"{k}"' for k in cols)
    con.execute(f"INSERT INTO events({keys}) VALUES ({', '.join('?' * len(cols))})", list(cols.values()))
    return con.execute("SELECT max(id) FROM events").fetchone()[0]


def test_ip_with_port_prefix_and_mapped(con):
    eid = _ev(con, message="conn from 10.0.0.5:443 then src:10.0.0.7 and ::ffff:10.0.0.8 ok")
    r = check_finding(con, _f("hosts 10.0.0.5, 10.0.0.7, 10.0.0.8", ids=[eid]))
    assert r.unsupported == [] and r.checkable == 3


def test_ip_prefix_still_not_matched(con):
    eid = _ev(con, message="from 10.0.0.15:80")
    assert check_finding(con, _f("10.0.0.1", ids=[eid])).unsupported == ["10.0.0.1"]


def test_ipv6_compressed_claim_vs_expanded_event(con):
    eid = _ev(con, message="peer 2001:0db8:0000:0000:0000:0000:0000:0001 connected")
    assert check_finding(con, _f("peer 2001:db8::1", ids=[eid])).unsupported == []
    eid2 = _ev(con, message="peer src:2001:db8::2 up")
    assert check_finding(con, _f("peer 2001:db8::2", ids=[eid2])).unsupported == []
    assert check_finding(con, _f("peer 2001:db8::3", ids=[eid2])).unsupported == ["2001:db8::3"]


def test_registry_and_relative_paths_are_not_users():
    c = extract_claims(r"Key HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run and System32\drivers and Temp\x "
                       r"HKEY_CURRENT_USER\Software\Foo")
    assert c.users == []
    assert "hklm/software/microsoft/windows/currentversion/run" in c.paths
    assert "hkcu/software/foo" in c.paths


def test_registry_key_supported_across_hive_spelling(con):
    eid = _ev(con, object_path=r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\evil")
    r = check_finding(con, _f(r"persisted via HKLM\Software\Microsoft\Windows\CurrentVersion\Run", ids=[eid]))
    assert r.unsupported == [] and r.checkable == 1


def test_domain_user_still_extracted_single_component():
    assert "corp/bob" in extract_claims(r"CORP\bob did it").users


def test_dotted_names_and_files_not_domains():
    c = extract_claims("System.Management.Automation, Microsoft.NET, main.cc, readme.me, x.sh, a.co and b.in")
    assert c.domains == []
    assert extract_claims("beacon to evil.com").domains == ["evil.com"]


def test_version_strings_not_ips():
    c = extract_claims("version 1.2.3.4, v1.2.3.4, build 10.0.19041.1, ver: 5.6.7.8 but host 8.8.4.4")
    assert c.ips == ["8.8.4.4"]


def test_hash_is_boundary_aware(con):
    sha256 = "0123456789abcdef" * 4
    eid = _ev(con, message=f"sha256={sha256}")
    r = check_finding(con, _f(f"md5 {sha256[:32]}", ids=[eid]))
    assert r.unsupported == [sha256[:32]]
    assert check_finding(con, _f(f"sha {sha256}", ids=[eid])).unsupported == []


def test_ok_note_with_supported_claims(con):
    _ins(con, "good", "Beacon to 203.0.113.7", [1])
    verify_findings(con)
    note = con.execute("SELECT verify_note FROM findings").fetchone()[0]
    assert note == "ok: 1 events, 1 claims supported"


# --- final-review fixes -------------------------------------------------------------------

def test_backticked_path_and_registry_key_verify(con):
    r = check_finding(con, _f(r"Ran `C:\Windows\System32\cmd.exe`. Also **C:\Windows\System32\cmd.exe**, "
                              r"and `HKLM\Software\Run`."))
    assert r.unsupported == ["hklm/software/run"]
    c = extract_claims(r"Ran `C:\Windows\Temp\evil.exe`. Key `HKCU\Software\X`.")
    assert set(c.paths) == {"c:/windows/temp/evil.exe", "hkcu/software/x"}


def test_underscore_emphasis_stripped_from_path():
    c = extract_claims(r"Ran _C:\Windows\Temp\evil.exe_ today")
    assert c.paths == ["c:/windows/temp/evil.exe"]


def test_non_ascii_value_in_extra_verifies(tmp_path):
    con = open_store(tmp_path / "u.duckdb")
    con.execute("INSERT INTO events(ts_utc,host,message,extra) VALUES (?,?,?,?)",
                ["2024-01-01T00:00:00Z", "H", "m", json.dumps({"image": r"C:\Users\Ünïcode\a.exe"})])
    r = check_finding(con, _f(r"Ran C:\Users\Ünïcode\a.exe", ids=[1]))
    assert r.unsupported == [] and r.checkable == 1
    con.close()


def test_url_host_with_unlisted_tld_is_a_domain_claim():
    c = extract_claims("Beacon to https://evil.cc:8443/x and host=c2.app, domain=bad.co, query=drop.zzz")
    assert {"evil.cc", "c2.app", "bad.co", "drop.zzz"} <= set(c.domains)
    assert "x" not in c.domains


def test_url_host_checked_against_events(tmp_path):
    con = open_store(tmp_path / "d.duckdb")
    con.execute("INSERT INTO events(ts_utc,host,message,extra) VALUES (?,?,?,?)",
                ["2024-01-01T00:00:00Z", "H", "GET http://good.cc/a", "{}"])
    assert check_finding(con, _f("Fetched http://evil.cc/a", ids=[1])).unsupported == ["evil.cc"]
    assert check_finding(con, _f("Fetched http://good.cc/a", ids=[1])).unsupported == []
    con.close()
