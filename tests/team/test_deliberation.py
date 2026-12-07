import json

import pytest

from dfir.case import Case
from dfir.llm.fake import FunctionModel
from dfir.llm.types import ToolCall, Turn
from dfir.settings import Settings
from dfir.store.loader import load_rows
from dfir.store.schema import open_agent_store, open_store
from dfir.team.board import TaskBoard
from dfir.team.budget import Budget
from dfir.team.config import TeamSettings
from dfir.team.deliberation import (DebateOutcome, case_conference, cited_rows, planning_meeting,
                                    proposal_from_db, run_debate)
from dfir.team.env import TeamEnv
from dfir.team.models import StaticModels
from dfir.team.records import TeamRecords
from dfir.team.roles import ROLES, specialist
from dfir.team.skills import SkillLibrary
from dfir.team.toolbox import TeamContext

USAGE = {"input_tokens": 10, "output_tokens": 5}
# (ts_utc, artifact, family, message, src_ip)
ROWS = [
    ("2024-03-01T10:00:00Z", "evtx", "eventlogs", "logon by alice from 203.0.113.5", "203.0.113.5"),
    ("2024-03-01T10:05:00Z", "evtx", "eventlogs", "service installed on WS01", None),
    ("2024-03-01T10:10:00Z", "edr", "edr", "process started by alice", None),
    ("2024-03-01T11:00:00Z", "proxy", "proxy", "outbound request", None),
    ("2024-03-01T12:00:00Z", "mft", "filesystem", "file created", None),
    ("2024-03-01T13:00:00Z", "history", "browser", "page visited", None),
]
FAMILIES = ("eventlogs", "edr", "proxy", "filesystem", "browser")


@pytest.fixture
def case(tmp_path):
    return Case.open(tmp_path, "c1")


@pytest.fixture
def con(case):
    c = open_store(case.db_path)
    f = case.dir / "rows.jsonl"
    f.write_text("\n".join(json.dumps({"kind": "event", "ts_utc": ts, "artifact": art, "host": "WS01",
                                       "user": "alice", "message": msg, "src_ip": ip})
                           for ts, art, _, msg, ip in ROWS))
    load_rows(c, f, "E001", "test")
    for i, (_, _, fam, _, _) in enumerate(ROWS, start=1):
        c.execute("UPDATE events SET family = ? WHERE id = ?", [fam, i])
    c.close()
    con = open_agent_store(case.db_path)
    yield con
    con.close()


def _env(case, con, models, token_limit=5_000_000, **team):
    rec = TeamRecords(case.dir / "team")
    roster = ([ROLES[n] for n in ("lead", "evidence_officer", "researcher", "reviewer")]
              + [specialist(f) for f in FAMILIES] + [ROLES["correlation_analyst"]])
    ctx = TeamContext(TaskBoard(rec), rec, SkillLibrary.load(), [r.name for r in roster])
    return TeamEnv(con, case, Settings(workers=1, tools={}), TeamSettings(**team), models, rec,
                   ctx.board, Budget(token_limit, 25.0, {}), ctx, roster)


def _router(**handlers):
    """FunctionModel answering by the `Role: <title>` first line of the system prompt."""
    def fn(state):
        first = state.system.split("\n", 1)[0]
        for key, h in handlers.items():
            if first.startswith("Role: " + key.replace("_", " ")):
                out = h(state)
                return out if isinstance(out, Turn) else Turn(out, [], "end", USAGE)
        return Turn("nothing to add", [], "end", USAGE)
    return FunctionModel(fn)


def _vote(decision, reason="because", usage=USAGE):
    return Turn(f"Reasoning.\n{json.dumps({'decision': decision, 'reason': reason})}", [], "end", usage)


def _reviewer(position="agree", argument="the rows show it"):
    return lambda s: f"Checked.\n{json.dumps({'position': position, 'argument': argument})}"


def _witness(position="neutral", argument="nothing in my family"):
    return lambda s: json.dumps({"position": position, "argument": argument})


def _finding(con, narrative="alice logged on to WS01 from 203.0.113.5", event_ids=(1,),
             title="Logon from external address"):
    return con.execute(
        "INSERT INTO findings(agent, title, severity, confidence, narrative, event_ids, status, round) "
        "VALUES ('specialist-eventlogs-1', ?, 'medium', 'medium', ?, ?, 'draft', 1) RETURNING id",
        [title, narrative, list(event_ids)]).fetchone()[0]


def _status(con, fid):
    return con.execute("SELECT status, confidence, verify_note FROM findings WHERE id = ?", [fid]).fetchone()


def _convs(model, title):
    return [c for c in model.conversations if c.system.startswith("Role: " + title)]


def _votes_file(case):
    p = case.dir / "team" / "votes.jsonl"
    return p.read_text(encoding="utf-8").splitlines() if p.exists() else []


def _proposal(env, fid, role="specialist-eventlogs"):
    return proposal_from_db(env.con, fid, f"{role}-1", env.role(role), ["eventlogs-triage"])


# ------------------------------------------------------------------ cited rows

def test_cited_rows_table_and_overflow(con):
    out = cited_rows(con, [3, 1, 2], limit=2)
    lines = out.splitlines()
    assert lines[0] == "| id | ts_utc | family | artifact | host | user | process | object_path | message |"
    assert lines[2].startswith("| 1 |") and lines[3].startswith("| 2 |")
    assert "(+1 more cited events not shown)" in out
    assert "(+" not in cited_rows(con, [1, 2])


# ------------------------------------------------------------ citation gate

def test_uncited_claim_rejected_before_debate(case, con):
    m = _router()
    env = _env(case, con, StaticModels(default=m))
    fid = _finding(con, narrative="alice logged on to WS01 from 203.0.113.99")
    out = run_debate(env, _proposal(env, fid))
    assert out.outcome == "rejected" and "203.0.113.99" in out.reason and out.discussion_id is None
    status, _, note = _status(con, fid)
    assert status == "rejected" and note.startswith("rejected before debate: ")
    assert _votes_file(case) == [] and m.conversations == []
    assert not (case.dir / "team" / "discussions.jsonl").exists()
    assert env.records.decisions()[0]["decision"]["outcome"] == "rejected"


def test_missing_event_id_rejected(case, con):
    m = _router()
    env = _env(case, con, StaticModels(default=m))
    fid = _finding(con, event_ids=(1, 999))
    out = run_debate(env, _proposal(env, fid))
    assert out.outcome == "rejected" and "999" in out.reason
    assert _status(con, fid)[0] == "rejected" and m.conversations == []


def test_single_family_correlation_rejected(case, con):
    m = _router(Reviewer=_reviewer(), Specialist=_witness(), Voter=lambda s: _vote("supported"))
    env = _env(case, con, StaticModels(default=m))
    fid = _finding(con, narrative="alice logged on to WS01 and a service was installed", event_ids=(1, 2))
    out = run_debate(env, _proposal(env, fid, "correlation_analyst"))
    assert (out.outcome, out.reason) == ("rejected", "single-family correlation")
    assert _status(con, fid)[2] == "rejected before debate: single-family correlation"
    assert out.family is None and m.conversations == []
    fid2 = _finding(con, narrative="alice logged on to WS01, then a process started", event_ids=(1, 3))
    assert run_debate(env, _proposal(env, fid2, "correlation_analyst")).outcome == "supported"


# ------------------------------------------------------------------ debates

def test_supported_finding_gets_vote_confidence(case, con):
    m = _router(Reviewer=_reviewer("agree"), Specialist=_witness(), Voter=lambda s: _vote("supported"))
    env = _env(case, con, StaticModels(default=m))
    fid = _finding(con)
    out = run_debate(env, _proposal(env, fid))
    assert (out.outcome, out.confidence, out.basis) == ("supported", "high", "3/3 supported")
    assert _status(con, fid)[:2] == ("draft", "high")
    assert out.family == "eventlogs" and out.proposed_by == "specialist-eventlogs-1"
    assert out.confirmed_by == ["voter-1", "voter-2", "voter-3", "reviewer-1"]
    msgs = env.records.messages(out.discussion_id)
    assert msgs[0].instance == "specialist-eventlogs-1" and msgs[0].cited_event_ids == [1]
    assert "Logon from external address" in msgs[0].text
    dec = env.records.decisions()
    assert len(dec) == 1 and dec[0]["subject"] == f"F{fid}"
    assert dec[0]["decision"]["skills_used"] == ["eventlogs-triage"]
    assert [json.loads(x)["subject"] for x in _votes_file(case)] == [f"F{fid}"] * 3
    disc = [json.loads(x) for x in (case.dir / "team" / "discussions.jsonl").read_text().splitlines()]
    assert disc[0]["kind"] == "debate" and disc[-1]["status"] == "closed"


def test_refuted_finding_rejected_with_basis(case, con):
    m = _router(Reviewer=_reviewer("disagree", "admin activity"), Specialist=_witness(),
                Voter=lambda s: _vote("refuted", "benign admin logon"))
    env = _env(case, con, StaticModels(default=m))
    fid = _finding(con)
    out = run_debate(env, _proposal(env, fid))
    assert out.outcome == "refuted" and out.confirmed_by == [] and out.confidence is None
    status, _, note = _status(con, fid)
    assert status == "rejected" and note == "refuted by team vote (3/3 refuted): benign admin logon"
    assert {"instance": "reviewer-1", "role": "reviewer", "position": "disagree",
            "argument": "admin activity"} in out.positions


def test_needs_more_work_second_round_then_contested(case, con):
    votes = iter(["needs_more_work"] * 3 + ["supported", "refuted", "needs_more_work"])
    m = _router(Reviewer=_reviewer("uncertain", "which logon type?"),
                Specialist=lambda s: ("REPLY-MARKER logon type 10" if "challenged" in s.user_text
                                      else json.dumps({"position": "neutral", "argument": "n/a"})),
                Voter=lambda s: _vote(next(votes)))
    env = _env(case, con, StaticModels(default=m))
    fid = _finding(con)
    out = run_debate(env, _proposal(env, fid))
    assert out.outcome == "contested" and out.basis == "1/1/1 split"
    assert _status(con, fid)[0] == "contested" and _status(con, fid)[2] == "contested (1/1/1 split)"
    reviewers = _convs(m, "Reviewer")
    assert len(reviewers) == env.team.max_debate_rounds == 2
    assert "REPLY-MARKER" not in reviewers[0].calls[0]["user_text"]
    assert "REPLY-MARKER" in reviewers[1].calls[0]["user_text"]
    tasks = env.board.list()
    assert [(t.title, t.status, t.assigned_role, t.created_by) for t in tasks] == [
        (f"Answer challenge on F{fid}", "done", "specialist-eventlogs", "orchestrator")]
    assert any("REPLY-MARKER" in x.text for x in env.records.messages(out.discussion_id))
    assert len(_votes_file(case)) == 6


def test_challenger_does_not_see_proposer_transcript(case, con):
    call = ToolCall("t1", "propose_finding", {
        "title": "Logon from external address", "severity": "medium", "confidence": "medium",
        "narrative": "alice logged on to WS01 from 203.0.113.5", "event_ids": [1]})

    def proposer(state):
        if state.step == 1:
            return Turn("SECRET-REASONING-MARKER thinking", [call], "tool_use", USAGE)
        return Turn("SECRET-REASONING-MARKER: I am sure", [], "end", USAGE)

    pm = FunctionModel(proposer)
    m = _router(Reviewer=_reviewer(), Specialist=_witness(), Voter=lambda s: _vote("supported"))
    env = _env(case, con, StaticModels(by_role={"specialist-eventlogs": pm}, default=m))
    run = env.run_role(env.role("specialist-eventlogs"), "analyse")
    assert "SECRET-REASONING-MARKER" in run.result.final_text
    fid = run.toolbox.proposed_findings[0]
    out = run_debate(env, proposal_from_db(con, fid, run.instance, run.role, run.toolbox.skills_used))
    task = _convs(m, "Reviewer")[0].calls[0]["user_text"]
    assert "alice logged on to WS01 from 203.0.113.5" in task and "<evidence_data" in task
    assert "SECRET-REASONING-MARKER" not in task
    assert all("SECRET-REASONING-MARKER" not in x.text for x in env.records.messages(out.discussion_id))


def test_witnesses_bounded(case, con):
    m = _router(Reviewer=_reviewer(), Specialist=_witness("for", "edr shows the process"),
                Voter=lambda s: _vote("supported"))
    env = _env(case, con, StaticModels(default=m), max_witnesses=2)
    out = run_debate(env, _proposal(env, _finding(con)))
    witnesses = _convs(m, "Specialist")
    assert len(witnesses) == 2
    assert all("(eventlogs)" not in w.system.split("\n", 1)[0] for w in witnesses)
    roles = [p["role"] for p in out.positions if p["role"] != "reviewer"]
    assert len(roles) == 2 and "specialist-eventlogs" not in roles
    assert "edr shows the process" in _convs(m, "Voter")[0].calls[0]["user_text"]


def test_budget_exhausted_mid_debate_contested(case, con):
    m = _router(Reviewer=_reviewer("uncertain"), Specialist=_witness(),
                Voter=lambda s: _vote("needs_more_work", usage={"input_tokens": 1000}))
    env = _env(case, con, StaticModels(default=m), token_limit=2500)
    fid = _finding(con)
    out = run_debate(env, _proposal(env, fid))
    assert (out.outcome, out.reason) == ("contested", "cost limit reached")
    assert _status(con, fid)[0] == "contested"
    assert len(_convs(m, "Reviewer")) == 1 and env.board.list() == []
    assert "cost limit reached: no new work started" in env.notes


def test_position_json_malformed_falls_back_to_reply_text(case, con):
    rev = '{"position": "agree", "argument": null}'
    wit = '{"position": ["for"], "argument": "x"}'
    m = _router(Reviewer=lambda s: rev, Specialist=lambda s: wit, Voter=lambda s: _vote("supported"))
    env = _env(case, con, StaticModels(default=m), max_witnesses=1)
    out = run_debate(env, _proposal(env, _finding(con)))
    assert out.positions[0]["position"] == "agree" and out.positions[0]["argument"] == rev
    assert out.positions[1]["position"] == "neutral" and out.positions[1]["argument"] == wit
    m2 = _router(Reviewer=lambda s: '{"position": "disagree", "argument": 42}', Voter=lambda s: _vote("supported"))
    env2 = _env(case, con, StaticModels(default=m2), max_witnesses=1)
    out2 = run_debate(env2, _proposal(env2, _finding(con)))
    assert out2.positions[0] == {"instance": "reviewer-1", "role": "reviewer", "position": "disagree",
                                 "argument": '{"position": "disagree", "argument": 42}'}


def test_budget_exhausted_by_challenger_stops_before_witnesses_and_vote(case, con):
    m = _router(Reviewer=lambda s: Turn(json.dumps({"position": "uncertain", "argument": "a"}), [], "end",
                                        {"input_tokens": 10_000}),
                Specialist=_witness(), Voter=lambda s: _vote("supported"))
    env = _env(case, con, StaticModels(default=m), token_limit=5000)
    fid = _finding(con)
    out = run_debate(env, _proposal(env, fid))
    assert (out.outcome, out.reason, out.basis) == ("contested", "cost limit reached", "no vote")
    assert _status(con, fid)[0] == "contested" and _status(con, fid)[2] == "contested (no vote): cost limit reached"
    assert _convs(m, "Specialist") == [] and _convs(m, "Voter") == [] and _votes_file(case) == []


def test_failed_proposer_answer_blocks_task(case, con):
    from dfir.llm.types import ModelError
    votes = iter(["needs_more_work"] * 3 + ["supported", "refuted", "needs_more_work"])
    m = _router(Reviewer=_reviewer("uncertain"), Specialist=_witness(), Voter=lambda s: _vote(next(votes)))
    broken = FunctionModel(lambda s: ModelError("proposer down"))
    env = _env(case, con, StaticModels(by_role={"specialist-eventlogs": broken}, default=m))
    fid = _finding(con)
    out = run_debate(env, _proposal(env, fid))
    assert out.outcome == "contested"
    [t] = env.board.list()
    assert t.status == "blocked" and "model_error" in t.reason
    assert "(no reply: model_error)" in _convs(m, "Reviewer")[1].calls[0]["user_text"]


# ------------------------------------------------------------ planning meeting

DRAFT = {"plan": "Look at logons", "hypotheses": ["Initial access via RDP"],
         "tasks": [{"title": "Check logons", "detail": "4624 type 10", "assigned_role": "specialist-eventlogs"}],
         "objections_not_adopted": []}
FINAL = {"plan": "Look at logons and processes", "hypotheses": ["H1: Initial access via RDP", "Persistence via service"],
         "tasks": [{"title": "Check logons", "detail": "4624 type 10", "assigned_role": "specialist-eventlogs"},
                   {"title": "Check processes", "detail": "", "assigned_role": "specialist-edr"}],
         "objections_not_adopted": ["Image the whole disk again"]}


def _lead(final=FINAL, draft=DRAFT):
    def h(state):
        obj = final if "Revise" in state.user_text else draft
        return obj if isinstance(obj, str) else "Plan.\n" + json.dumps(obj)
    return h


def test_planning_meeting_creates_tasks_and_records_comments(case, con):
    m = _router(Lead=_lead(), Evidence_Officer=lambda s: "EO: disk image is enough",
                Specialist=lambda s: "SPEC: my artifacts can test this",
                Researcher=lambda s: "RES: RDP brute force pattern")
    env = _env(case, con, StaticModels(default=m))
    res = planning_meeting(env, "Was WS01 compromised?", "events: 6")
    assert res.fallback is False and res.plan == "Look at logons and processes"
    assert res.hypotheses == ["H1: Initial access via RDP", "H2: Persistence via service"]
    assert res.objections_not_adopted == ["Image the whole disk again"]
    assert [(t.title, t.assigned_role, t.status, t.created_by) for t in res.tasks] == [
        ("Check logons", "specialist-eventlogs", "open", "lead-2"),
        ("Check processes", "specialist-edr", "open", "lead-2")]
    msgs = env.records.messages(res.discussion_id)
    assert [x.role for x in msgs] == (["lead", "evidence_officer"] + [f"specialist-{f}" for f in FAMILIES]
                                      + ["researcher", "lead"])
    leads = _convs(m, "Lead")
    draft_prompt, final_prompt = leads[0].calls[0]["user_text"], leads[1].calls[0]["user_text"]
    assert "Trusted analyst input" in draft_prompt and "Was WS01 compromised?" in draft_prompt
    assert '<evidence_data untrusted="true" tool="case_overview">\nevents: 6' in draft_prompt
    assert "EO: disk image is enough" in final_prompt and "RES: RDP brute force pattern" in final_prompt
    eo = _convs(m, "Evidence Officer")[0].calls[0]["user_text"]
    assert "Look at logons" in eo and "can and cannot answer" in eo
    dec = env.records.decisions()[-1]
    assert dec["subject"] == "plan" and dec["decision"]["hypotheses"] == res.hypotheses


def test_planning_fallback_on_garbage(case, con):
    m = _router(Lead=lambda s: "I cannot produce JSON today")
    env = _env(case, con, StaticModels(default=m))
    res = planning_meeting(env, "", "events: 6")
    assert res.fallback is True and res.plan == "Default plan: analyse each data family against the brief"
    assert res.hypotheses == [] and res.objections_not_adopted == []
    assert [(t.title, t.assigned_role) for t in res.tasks] == [
        (f"Analyse {f} data against the brief", f"specialist-{f}") for f in FAMILIES]
    assert env.records.notes("plan_fallback")


def test_planning_uses_draft_when_final_unparseable(case, con):
    m = _router(Lead=_lead(final="garbage"))
    env = _env(case, con, StaticModels(default=m))
    res = planning_meeting(env, "brief", "overview")
    assert res.fallback is False and res.plan == "Look at logons"
    assert [t.created_by for t in res.tasks] == ["lead-1"]


@pytest.mark.parametrize("plan,tasks,hypotheses,objections", [
    ({"plan": "x", "tasks": 3}, [], [], []),
    ({"plan": "x", "tasks": True, "hypotheses": "h", "objections_not_adopted": 5}, [], [], []),
    ({"plan": "x", "tasks": [1, None, {"title": 5, "assigned_role": "specialist-edr"},
                             {"title": "ok", "assigned_role": None}, {"title": "ok", "assigned_role": ["a"]},
                             {"title": "Keep", "assigned_role": "specialist-edr", "detail": 7}],
      "hypotheses": [None, 3, True, "H2: ", " h7 - ", "Real one"],
      "objections_not_adopted": [{"a": 1}, False, "Kept objection"]},
     [("Keep", "specialist-edr", "")], ["H1: Real one"], ["Kept objection"]),
])
def test_planning_malformed_json_types(case, con, plan, tasks, hypotheses, objections):
    m = _router(Lead=_lead(final=plan, draft=plan))
    env = _env(case, con, StaticModels(default=m))
    res = planning_meeting(env, "brief", "overview")
    assert res.fallback is False and res.plan == "x"
    assert [(t.title, t.assigned_role, t.detail) for t in res.tasks] == tasks
    assert res.hypotheses == hypotheses and res.objections_not_adopted == objections


def test_planning_task_for_absent_role_blocked(case, con):
    final = dict(FINAL, tasks=[{"title": "Reverse the binary", "detail": "", "assigned_role": "malware_analyst"}])
    m = _router(Lead=_lead(final=final))
    env = _env(case, con, StaticModels(default=m))
    res = planning_meeting(env, "brief", "overview")
    assert [(t.assigned_role, t.status, t.reason) for t in res.tasks] == [
        ("malware_analyst", "blocked", "role not on roster")]


# ------------------------------------------------------------ case conference

def _supported(fid, title):
    return DebateOutcome(fid, title, "supported", "high", "3/3 supported", None, "specialist-eventlogs-1",
                         "eventlogs", ["voter-1"], [], [], "")


def test_conference_recheck_and_reconsider(case, con):
    a = _finding(con, narrative="alice logged on to WS01", event_ids=(2,), title="Service install")
    b = _finding(con)
    outcomes = [_supported(a, "Service install"), _supported(b, "Logon from external address")]
    con.execute("DELETE FROM events WHERE id = 2")
    votes = iter(["supported", "refuted", "needs_more_work"])
    m = _router(Lead=lambda s: json.dumps({"story": "alice came in over RDP", "reconsider": [b, a, 999]}),
                Voter=lambda s: _vote(next(votes)))
    env = _env(case, con, StaticModels(default=m))
    res = case_conference(env, outcomes)
    assert res.story == "alice came in over RDP" and res.reconsidered == [outcomes[1]]
    assert outcomes[0].outcome == "rejected" and "failed citation re-check at conference" in outcomes[0].reason
    assert _status(con, a)[0] == "rejected" and "failed citation re-check at conference" in _status(con, a)[2]
    assert outcomes[1].outcome == "contested" and _status(con, b)[0] == "contested"
    # confidence rule: rejected / contested outcomes carry none; the DB column is left as it was
    assert outcomes[0].confidence is None and outcomes[1].confidence is None
    assert _status(con, a)[1] == "medium" and _status(con, b)[1] == "medium"
    assert len(_convs(m, "Voter")) == 3
    table = _convs(m, "Lead")[0].calls[0]["user_text"]
    assert f"| F{b} |" in table and "<evidence_data" in table
    subjects = [d["subject"] for d in env.records.decisions()]
    assert subjects == [f"F{a}", f"F{b}"]
    msgs = env.records.messages(res.discussion_id)
    assert msgs and msgs[0].role == "lead"


def test_reconsider_voters_never_see_earlier_votes(case, con):
    fid = _finding(con)
    o = DebateOutcome(fid, "Logon from external address", "supported", "medium", "2/3 supported", None,
                      "specialist-eventlogs-1", "eventlogs", ["voter-1", "voter-2"],
                      [{"instance": "voter-3", "model": "m", "decision": "refuted", "reason": "EARLIER-BALLOT-REASON"}],
                      [{"instance": "reviewer-1", "role": "reviewer", "position": "agree", "argument": "POSITION-ARG"}],
                      "")
    m = _router(Lead=lambda s: json.dumps({"story": "s", "reconsider": [fid]}),
                Voter=lambda s: _vote("supported"))
    env = _env(case, con, StaticModels(default=m))
    case_conference(env, [o])
    voters = _convs(m, "Voter")
    assert len(voters) == 3
    for v in voters:
        text = v.calls[0]["user_text"]
        assert "POSITION-ARG" in text
        for leak in ("2/3 supported", "EARLIER-BALLOT-REASON", "voter-1", "voter-3", "Earlier team vote"):
            assert leak not in text


@pytest.mark.parametrize("reply,story", [
    ({"story": 5, "reconsider": "1"}, ""),
    ({"story": ["x"], "reconsider": 3}, ""),
    ({"story": "s", "reconsider": [True, 1.5, None, {"a": 1}, [2], "F{b}"]}, "s"),
])
def test_conference_malformed_json_types(case, con, reply, story):
    b = _finding(con)
    reply = {k: ([x.format(b=b) if isinstance(x, str) else x for x in v] if isinstance(v, list) else v)
             for k, v in reply.items()}
    m = _router(Lead=lambda s: json.dumps(reply), Voter=lambda s: _vote("supported"))
    env = _env(case, con, StaticModels(default=m))
    outcomes = [_supported(b, "Logon from external address")]
    res = case_conference(env, outcomes)
    assert res.story == story
    expected = [outcomes[0]] if isinstance(reply["reconsider"], list) else []
    assert res.reconsidered == expected and outcomes[0].outcome == "supported"


def test_conference_unparseable_story_empty(case, con):
    m = _router(Lead=lambda s: "no json")
    env = _env(case, con, StaticModels(default=m))
    fid = _finding(con)
    outcomes = [_supported(fid, "Logon from external address")]
    res = case_conference(env, outcomes)
    assert res.story == "" and res.reconsidered == [] and outcomes[0].outcome == "supported"
