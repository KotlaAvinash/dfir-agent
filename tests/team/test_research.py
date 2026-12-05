import json
from pathlib import Path

import pytest

from dfir.activity import ActivityLog
from dfir.case import Case
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.store.loader import load_rows
from dfir.store.schema import open_agent_store, open_store
from dfir.team.records import TeamRecords
from dfir.team.research import CaseEntities, ResearchGate, case_entities, check_query


def _ev(i, host, user):
    return {"kind": "event", "ts_utc": f"2024-03-01T10:{i:02d}:00Z", "artifact": "evtx",
            "host": host, "user": user, "message": f"event {i}"}


@pytest.fixture
def case(tmp_path):
    return Case.open(tmp_path, "c1")


@pytest.fixture
def con(case):
    c = open_store(case.db_path)
    rows = [_ev(0, "WS01.corp.example", "CORP\\alice"), _ev(1, "WS01.corp.example", "bob@corp.example"),
            _ev(2, "WS01.corp.example", "SYSTEM"), _ev(3, None, "-")]
    f = case.dir / "rows.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in rows))
    load_rows(c, f, "E001", "test")
    c.close()
    con = open_agent_store(case.db_path)
    yield con
    con.close()


@pytest.fixture
def ents(con):
    return case_entities(con)


def ok(q, policy, ents):
    return check_query(q, policy, ents).allowed


def test_case_entities_collects_and_normalises(con):
    e = case_entities(con)
    assert {"ws01", "ws01.corp.example"} <= e.hosts
    assert {"alice", "bob"} <= e.users
    assert {"corp", "corp.example"} <= e.domains
    assert "system" not in e.users and "-" not in e.users


def test_case_entities_entities_table_and_manifest(con):
    con.execute("INSERT INTO entities(kind, value) VALUES ('host','SRV99'), ('user','carol'), "
                "('domain','lab.test'), ('ip','10.0.0.5')")
    item = EvidenceItem(evidence_id="E001", path=Path("/x/1.E01"), host="DC01.lab.test")
    e = case_entities(con, Manifest([item]))
    assert {"srv99", "dc01", "dc01.lab.test"} <= e.hosts
    assert "carol" in e.users and {"lab.test"} <= e.domains


def test_policy_a_allows_hash_attack_id_tool_name(ents):
    assert ok("a" * 64, "A", ents)
    assert ok("T1059.001 PowerShell", "A", ents)
    assert ok("psexesvc.exe service", "A", ents)
    assert ok("what does event id 4624 logon type 3 mean", "A", ents)


def test_blocks_hostname_any_case(ents):
    v = check_query("what is Ws01", "A", ents)
    assert not v.allowed and "ws01" not in v.reason.lower()


def test_blocks_user_from_domain_user_and_upn(ents):
    assert not ok("is ALICE an admin", "A", ents)
    assert not ok("who is bob", "B", ents)


def test_blocks_internal_domain_suffix(ents):
    assert not ok("lookup corp.example dns", "B", ents)
    assert not ok("srv.corp.example", "B", ents)


def test_blocks_private_ip_under_b(ents):
    for q in ("10.0.0.5", "192.168.1.1 scanner", "127.0.0.1", "169.254.1.1", "224.0.0.1"):
        assert not ok(q, "B", ents), q


def test_policy_a_blocks_public_ip_and_domain(ents):
    v = check_query("203.0.113.7", "A", ents)
    assert not v.allowed and v.reason == "policy A: no IPs or domains"
    assert check_query("evil.example.net", "A", ents).reason == "policy A: no IPs or domains"


def test_policy_b_allows_public_ip(ents):
    assert ok("203.0.113.7 reputation", "B", ents)
    assert ok("evil.example.net reputation", "B", ents)


def test_policy_c_blocks_everything(ents):
    v = check_query("T1059", "C", ents)
    assert not v.allowed and v.reason == "research policy C: offline"


def test_blocks_multiline_and_long_text(ents):
    assert check_query("a\nb", "A", ents).reason == "looks like case text"
    assert check_query("x" * 301, "A", ents).reason == "looks like case text"
    assert check_query("  ", "A", ents).reason == "looks like case text"
    assert ok("x" * 300, "A", ents)


def test_blocks_paths_and_email(ents):
    for q in ("C:\\Windows\\Temp\\a.exe", "\\\\fs01\\share", "/etc/passwd", "/home/x/.bashrc",
              "someone@gmail.com"):
        assert not ok(q, "B", ents), q


def test_builtin_accounts_not_entities(ents):
    assert ok("SYSTEM account privileges", "A", ents)


def test_gate_logs_every_lookup(case, ents):
    act = ActivityLog(case.dir, "r1")
    rec = TeamRecords(case.dir / "team", act)
    gate = ResearchGate("A", ents, activity=act, records=rec)
    blocked = gate.lookup("what is WS01", "researcher-1")
    assert blocked.startswith("blocked by research policy A: ") and "ws01" not in blocked.lower()
    allowed = gate.lookup("T1059.001", "researcher-1")
    assert allowed.startswith("no research backend")
    notes = rec.notes("research_lookup")
    assert [n["allowed"] for n in notes] == [False, True]
    assert notes[1]["source"] == "none" and notes[1]["policy"] == "A"
    lines = [json.loads(l) for l in (case.dir / "team" / "events.jsonl").read_text().splitlines()]
    assert len(lines) == 2 and lines[0]["kind"] == "research_lookup"
    acts = [json.loads(l) for l in (case.dir / "logs" / "activity.jsonl").read_text().splitlines()]
    acts = [a for a in acts if a.get("kind") == "research_lookup"]
    assert len(acts) == 2
    assert acts[0]["actor"] == "agent:researcher-1" and acts[0]["action"] == "web_lookup"
    assert acts[0]["details"]["allowed"] is False and acts[1]["details"]["allowed"] is True
    assert acts[0]["status"] == "done"


def test_gate_offline_message(ents):
    out = ResearchGate("A", ents).lookup("T1059", "r-1")
    assert out == ("no research backend is configured (offline in this version); "
                   "answer from general knowledge and say so")


def test_gate_backend_result_and_error(case, ents):
    class B:
        name = "fake"

        def search(self, query):
            if "boom" in query:
                raise RuntimeError("down")
            return "result " * 100

    act = ActivityLog(case.dir, "r1")
    rec = TeamRecords(case.dir / "team")
    gate = ResearchGate("A", ents, backend=B(), activity=act, records=rec)
    assert gate.lookup("T1059", "r-1").startswith("result")
    err = gate.lookup("boom tool", "r-1")
    assert "down" in err
    n = rec.notes("research_lookup")
    assert n[0]["source"] == "fake" and len(n[0]["result_summary"]) <= 300
    acts = [json.loads(l) for l in (case.dir / "logs" / "activity.jsonl").read_text().splitlines()]
    assert [a["status"] for a in acts if a.get("kind") == "research_lookup"] == ["done", "failed"]


def test_empty_entities_still_filters_shapes():
    assert not check_query("10.0.0.1", "B", CaseEntities(set(), set(), set())).allowed
