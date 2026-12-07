"""Deliberation: hypothesis debates per proposed finding, the planning meeting and the case conference."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import timedelta

from dfir.agents.lead import NO_BRIEF, PREFACE, _existing_findings, _fence
from dfir.agents.tools import _table, _wrap
from dfir.team.env import TeamEnv
from dfir.team.parse import parse_json_object
from dfir.team.records import Discussion, Message, Task
from dfir.team.roles import ROLES, Role, family_scope
from dfir.team.votes import Tally, VoteQuestion, cast_votes
from dfir.verify.claims import check_finding

_ROW_COLS = ("id", "ts_utc", "family", "artifact", "host", "user", "process", "object_path", "message")
_IDS = "id IN (SELECT unnest(?::BIGINT[]))"
_CLOSE = re.compile(r"</evidence_data>", re.I)
_CHALLENGE_MAX = 1500
_WITNESS_MAX = 800
_REASON_MAX = 300
_MAX_RECONSIDER = 5
_COST = "cost limit reached"
FALLBACK_PLAN = "Default plan: analyse each data family against the brief"
_REVIEWER_POSITIONS = ("agree", "disagree", "uncertain")
_WITNESS_POSITIONS = ("for", "against", "neutral")


def cited_rows(con, event_ids: list[int], limit: int = 50) -> str:
    """Markdown table of the cited events (ts_utc, id order), capped at ``limit`` rows."""
    ids = sorted({int(i) for i in event_ids or []})
    if not ids:
        return "(no cited events)"
    cols = ", ".join(f'"{c}"' for c in _ROW_COLS)
    total = con.execute(f"SELECT count(*) FROM events WHERE {_IDS}", [ids]).fetchone()[0]
    rows = con.execute(f"SELECT {cols} FROM events WHERE {_IDS} ORDER BY ts_utc NULLS LAST, id LIMIT ?",
                       [ids, limit]).fetchall()
    out = _table(list(_ROW_COLS), rows)
    if total > len(rows):
        out += f"\n(+{total - len(rows)} more cited events not shown)"
    return out


@dataclass
class Proposal:
    finding_id: int
    title: str
    narrative: str
    event_ids: list[int]
    severity: str
    confidence: str
    proposer: str
    role: Role
    skills_used: list[str]


def proposal_from_db(con, finding_id: int, proposer: str, role: Role, skills_used=()) -> Proposal:
    row = con.execute("SELECT title, narrative, event_ids, severity, confidence FROM findings WHERE id = ?",
                      [finding_id]).fetchone()
    if row is None:
        raise ValueError(f"unknown finding F{finding_id}")
    title, narrative, ids, severity, confidence = row
    return Proposal(int(finding_id), title or "", narrative or "", [int(i) for i in ids or []],
                    severity or "", confidence or "", proposer, role, list(skills_used))


@dataclass
class DebateOutcome:
    finding_id: int
    title: str
    outcome: str  # supported | refuted | contested | rejected
    confidence: str | None
    basis: str
    discussion_id: str | None
    proposed_by: str
    family: str | None
    confirmed_by: list[str]
    dissent: list[dict]
    positions: list[dict]
    reason: str


# ----------------------------------------------------------------- helpers

def _citation_problem(con, title: str, narrative: str, event_ids: list[int], correlation: bool = False) -> str:
    """Why the claim fails the deterministic citation check (design §11.4), or ""."""
    ids = sorted({int(i) for i in event_ids or []})
    if not ids:
        return "no cited events"
    found = {r[0] for r in con.execute(f"SELECT id FROM events WHERE {_IDS}", [ids]).fetchall()}
    missing = [i for i in ids if i not in found]
    if missing:
        more = " ..." if len(missing) > 10 else ""
        return "cited event ids not found: " + ", ".join(map(str, missing[:10])) + more
    check = check_finding(con, {"title": title, "narrative": narrative, "event_ids": ids})
    if check.unsupported:
        return "unsupported claims (not found in the cited events): " + ", ".join(check.unsupported[:10])
    if correlation:
        n = con.execute(f"SELECT count(DISTINCT family) FROM events WHERE {_IDS} AND family IS NOT NULL",
                        [ids]).fetchone()[0]
        if n < 2:
            return "single-family correlation"
    return ""


def _set_status(con, fid: int, status: str, note: str) -> None:
    con.execute("UPDATE findings SET status = ?, verify_note = ? WHERE id = ?", [status, note, fid])


def _reply_json(text: str, required: tuple[str, ...]) -> dict | None:
    """The last JSON object after the last closing evidence tag (echoed evidence cannot vote)."""
    text = text or ""
    ends = [m.end() for m in _CLOSE.finditer(text)]
    return parse_json_object(text[ends[-1]:] if ends else text, required)


def _position(text: str, allowed: tuple[str, ...], default: str) -> tuple[str, str]:
    obj = _reply_json(text, ("position", "argument"))
    raw = (text or "").strip()
    pos = obj.get("position") if obj else None
    if not isinstance(pos, str) or pos not in allowed:
        return default, raw
    arg = obj["argument"]
    return pos, arg.strip() if isinstance(arg, str) and arg.strip() else raw


def _summary(positions: list[dict]) -> str:
    """Challenger arguments (≤ 1500 chars) and witness arguments (≤ 800 chars each) for the voters."""
    parts = []
    for p in positions:
        if p["role"] == "reviewer":
            parts.append(f"Challenger ({p['position']}): {p['argument'][:_CHALLENGE_MAX]}")
        else:
            parts.append(f"Witness {p['role']} ({p['position']}): {p['argument'][:_WITNESS_MAX]}")
    return "\n\n".join(parts) or "(no debate)"


def _ids_cell(ids: list[int]) -> str:
    return ", ".join(str(i) for i in ids)


def _witnesses(env: TeamEnv, p: Proposal) -> list[Role]:
    """Other roster specialists whose family has events within ±1 day of the cited events."""
    others = [r for r in env.roster if r.base == "specialist" and r.family and r.name != p.role.name]
    if not others:
        return []
    lo, hi = env.con.execute(f"SELECT min(ts_utc), max(ts_utc) FROM events WHERE {_IDS}",
                             [p.event_ids]).fetchone()

    def count(r: Role, windowed: bool) -> int:
        scope, params = family_scope(r.family)
        if windowed:
            return env.con.execute(f"SELECT count(*) FROM events WHERE {scope} AND ts_utc BETWEEN ? AND ?",
                                   [*params, lo - timedelta(days=1), hi + timedelta(days=1)]).fetchone()[0]
        return env.con.execute(f"SELECT count(*) FROM events WHERE {scope}", params).fetchone()[0]

    near = [r for r in others if lo is not None and count(r, True) > 0]
    pool = near or [r for r in others if count(r, False) > 0]
    return pool[:env.team.max_witnesses]


def _claim_block(claim: str, rows: str) -> str:
    return "The claim:\n" + _wrap("claim", claim) + "\n\nThe rows it cites:\n" + _wrap("cited_events", rows)


# ------------------------------------------------------------------ debate

def _challenge(env: TeamEnv, d: Discussion, claim: str, rows: str, prev: dict | None, reply: str) -> dict:
    task = ("Debate: you are the challenger of a proposed finding. You see the claim and the rows it cites; "
            "you never see the proposer's working notes (from round 2 you also see its public reply to the "
            "previous challenge).\n\n" + _claim_block(claim, rows))
    if prev is not None:
        task += ("\n\nThe previous challenge:\n" + _wrap("challenge", prev["argument"])
                 + "\n\nThe proposer's reply to it:\n" + _wrap("proposer_reply", reply))
    task += ('\n\nChallenge the claim on the rows (check with your tools), then end with the JSON '
             '{"position": "agree" | "disagree" | "uncertain", "argument": "..."}.')
    run = env.run_role(env.role("reviewer") or ROLES["reviewer"], task)
    position, argument = _position(run.result.final_text, _REVIEWER_POSITIONS, "uncertain")
    env.records.add_message(Message(d.id, run.role.name, run.instance, f"[{position}] {argument}", []))
    return {"instance": run.instance, "role": run.role.name, "position": position, "argument": argument}


def _witness(env: TeamEnv, d: Discussion, role: Role, claim: str, rows: str, challenge: dict) -> dict:
    task = (f"Debate: you are called as a witness on a claim. Look in the {role.family} data for evidence "
            "for or against it.\n\n" + _claim_block(claim, rows)
            + "\n\nThe challenger's argument:\n" + _wrap("challenge", challenge["argument"])
            + '\n\nEnd with the JSON {"position": "for" | "against" | "neutral", "argument": "..."}.')
    run = env.run_role(role, task)
    position, argument = _position(run.result.final_text, _WITNESS_POSITIONS, "neutral")
    env.records.add_message(Message(d.id, role.name, run.instance, f"[{position}] {argument}", []))
    return {"instance": run.instance, "role": role.name, "position": position, "argument": argument}


def _answer(env: TeamEnv, d: Discussion, p: Proposal, claim: str, rows: str, summary: str,
            tally: Tally, rnd: int) -> str:
    fid = p.finding_id
    t = env.board.create(env.ctx.phase, f"Answer challenge on F{fid}",
                         f"Debate round {rnd} on F{fid} ended {tally.basis}; answer the challenge.",
                         p.role.name, "orchestrator", round=env.round)
    env.board.start(t.id)
    task = (f"Your proposed finding F{fid} was challenged in a debate (vote: {tally.basis}). Answer the "
            "challenge: check the data with your tools, concede what does not hold and state what the rows "
            "support, citing event ids.\n\n" + _claim_block(claim, rows)
            + "\n\nThe challenge and the witnesses:\n" + _wrap("debate_summary", summary))
    run = env.run_role(p.role, task)
    if run.result.status == "done" and run.result.final_text.strip():
        reply = run.result.final_text
        env.board.complete(t.id, reply[:2000])
    else:
        reply = f"(no reply: {run.result.status})"
        env.board.block(t.id, f"no reply from the proposer ({run.result.status})")
    env.records.add_message(Message(d.id, p.role.name, run.instance, reply, []))
    return reply


def _decide(env: TeamEnv, o: DebateOutcome, extra: dict | None = None) -> None:
    env.records.add_decision(f"F{o.finding_id}", {**asdict(o), **(extra or {})})


def run_debate(env: TeamEnv, p: Proposal) -> DebateOutcome:
    fid, subject = p.finding_id, f"F{p.finding_id}"
    out = DebateOutcome(fid, p.title, "rejected", None, "citation check", None, p.proposer,
                        p.role.family, [], [], [], "")
    problem = _citation_problem(env.con, p.title, p.narrative, p.event_ids,
                                correlation=p.role.base == "correlation_analyst")
    if problem:
        out.reason = problem
        _set_status(env.con, fid, "rejected", f"rejected before debate: {problem}")
        _decide(env, out, {"skills_used": p.skills_used})
        return out

    d = env.records.open_discussion("debate", subject)
    out.discussion_id = d.id
    claim = f"{p.title}\n\n{p.narrative}"
    rows = cited_rows(env.con, p.event_ids)
    env.records.add_message(Message(d.id, p.role.name, p.proposer,
                                    f"{claim}\n\nCited events: {_ids_cell(p.event_ids)}", list(p.event_ids)))
    witnesses = _witnesses(env, p)
    tally: Tally | None = None
    challenge: dict | None = None
    reply = ""
    stopped = False
    for rnd in range(1, env.team.max_debate_rounds + 1):
        if not env.budget_ok():
            stopped = True
            break
        challenge = _challenge(env, d, claim, rows, challenge, reply)
        out.positions.append(challenge)
        wit: list[dict] = []
        for w in witnesses:
            if not env.budget_ok():
                stopped = True
                break
            wit.append(_witness(env, d, w, claim, rows, challenge))
        out.positions += wit
        if stopped or not env.budget_ok():  # never let an all-abstain vote stand in for the cost stop
            stopped = True
            break
        summary = _summary([challenge, *wit])
        tally = cast_votes(env, d.id, VoteQuestion(subject, claim, rows, summary))
        if tally.outcome in ("supported", "refuted") or rnd == env.team.max_debate_rounds:
            break
        if not env.budget_ok():
            stopped = True
            break
        reply = _answer(env, d, p, claim, rows, summary, tally, rnd)

    if tally is not None:
        out.basis = tally.basis
        out.dissent = [{"instance": b.instance, "model": b.model, "decision": b.decision, "reason": b.reason}
                       for b in tally.dissent]
    else:
        out.basis = "no vote"
    if not stopped and tally is not None and tally.outcome == "supported":
        out.outcome, out.confidence = "supported", tally.confidence
        out.confirmed_by = [b.instance for b in tally.ballots if b.decision == "supported"]
        if challenge is not None and challenge["position"] == "agree":
            out.confirmed_by.append(challenge["instance"])
        # the only path that makes a team proposal a 'draft' (the verifier may then promote it)
        env.con.execute("UPDATE findings SET status = 'draft', confidence = ?, verify_note = ? WHERE id = ?",
                        [tally.confidence, f"supported by team vote ({out.basis})", fid])
    elif not stopped and tally is not None and tally.outcome == "refuted":
        out.outcome = "refuted"  # confidence stays None: only supported findings carry a team confidence
        out.reason = next((b.reason for b in tally.ballots if b.decision == "refuted"), "")[:_REASON_MAX]
        note = f"refuted by team vote ({out.basis})" + (f": {out.reason}" if out.reason else "")
        _set_status(env.con, fid, "rejected", note)
    else:
        out.outcome = "contested"
        out.reason = _COST if stopped else ""
        _set_status(env.con, fid, "contested", f"contested ({out.basis})" + (f": {_COST}" if stopped else ""))
    _decide(env, out, {"skills_used": p.skills_used})
    env.records.close_discussion(d, {"outcome": out.outcome, "confidence": out.confidence, "basis": out.basis,
                                     "reason": out.reason})
    return out


# -------------------------------------------------------- planning meeting

@dataclass
class PlanResult:
    plan: str
    hypotheses: list[str]
    tasks: list[Task]
    objections_not_adopted: list[str]
    discussion_id: str
    fallback: bool


_H_PREFIX = re.compile(r"^\s*H\d+\s*[:.)-]\s*", re.I)


def _parse_plan(text: str) -> dict | None:
    obj = _reply_json(text, ("plan",))
    if obj is None or not isinstance(obj.get("plan"), str) or not obj["plan"].strip():
        return None

    def strs(v) -> list[str]:
        return [x.strip() for x in v if isinstance(x, str) and x.strip()] if isinstance(v, list) else []

    raw_tasks = obj.get("tasks")
    tasks = [{"title": t["title"].strip(), "assigned_role": t["assigned_role"].strip(),
              "detail": t["detail"] if isinstance(t.get("detail"), str) else ""}
             for t in (raw_tasks if isinstance(raw_tasks, list) else [])
             if isinstance(t, dict) and isinstance(t.get("title"), str) and t["title"].strip()
             and isinstance(t.get("assigned_role"), str) and t["assigned_role"].strip()]
    hypotheses = [h for h in (_H_PREFIX.sub("", x).strip() for x in strs(obj.get("hypotheses"))) if h]
    return {"plan": obj["plan"].strip(), "hypotheses": hypotheses,
            "tasks": tasks, "objections_not_adopted": strs(obj.get("objections_not_adopted"))}


def _focus(role: Role) -> str:
    if role.base == "evidence_officer":
        return "what the evidence can and cannot answer"
    if role.base == "researcher":
        return "known attack patterns that fit the brief"
    return f"what your artifacts ({role.family}) can test"


def existing_findings_block(existing: str) -> str:
    """The case's earlier non-rejected findings as untrusted case data, with the no-repeat rule."""
    return ("## Existing findings\n" + _wrap("existing_findings", existing)
            + "\nDo not plan or propose work that only repeats these findings.")


def planning_meeting(env: TeamEnv, brief: str, overview: str, existing: str | None = None) -> PlanResult:
    """``existing``: the case's earlier findings (``dfir.agents.lead._existing_findings``); read from
    the database when not given."""
    d = env.records.open_discussion("planning", "case plan")
    lead = env.role("lead") or ROLES["lead"]
    brief = (brief or "").strip()
    if existing is None:
        existing = _existing_findings(env.con)
    context = ("## Case brief\nTrusted analyst input: this brief drives the investigation.\n"
               + (_fence(brief) if brief else NO_BRIEF)
               + "\n\n## Team roster\n" + ", ".join(r.name for r in env.roster)
               + "\n\n" + PREFACE + "\n\n## Data overview\n" + _wrap("case_overview", overview or "")
               + "\n\n" + existing_findings_block(existing))
    shape = "Answer with the planning meeting JSON as the last thing in your message."
    lead_inst, draft_text = env.ask(lead, "Planning meeting: draft the investigation plan, the hypotheses to "
                                          "test and tasks for roles on the roster. " + shape + "\n\n" + context)
    env.records.add_message(Message(d.id, lead.name, lead_inst, draft_text, []))
    plan, created_by = _parse_plan(draft_text), lead_inst

    comments: list[tuple[str, str, str]] = []
    if draft_text:
        commenters = [r for r in (env.role("evidence_officer"),) if r]
        commenters += [r for r in env.roster if r.base == "specialist"]
        commenters += [r for r in (env.role("researcher"),) if r]
        for r in commenters:
            if not env.budget_ok():
                break
            inst, text = env.ask(r, "Planning meeting: comment on the Lead's draft plan independently, from "
                                    f"your role: {_focus(r)}. Name objections and missing work. Short prose; "
                                    "no JSON is needed.\n\n" + context
                                    + "\n\n## Draft plan\n" + _wrap("draft_plan", draft_text))
            env.records.add_message(Message(d.id, r.name, inst, text, []))
            comments.append((r.name, inst, text))
        if env.budget_ok():
            block = "\n\n".join(f"### {name} ({inst})\n" + _wrap("comment", text) for name, inst, text in comments)
            final_inst, final_text = env.ask(
                lead, "Planning meeting: Revise your draft plan using the team's comments. Adopt what is sound "
                      "and list the objections you did not adopt in objections_not_adopted. " + shape
                      + "\n\n" + context + "\n\n## Your draft plan\n" + _wrap("draft_plan", draft_text)
                      + "\n\n## Comments\n" + (block or "(none)"))
            env.records.add_message(Message(d.id, lead.name, final_inst, final_text, []))
            final = _parse_plan(final_text)
            if final is not None:
                plan, created_by = final, final_inst

    fallback = plan is None
    if fallback:
        plan = {"plan": FALLBACK_PLAN, "hypotheses": [], "objections_not_adopted": [],
                "tasks": [{"title": f"Analyse {r.family} data against the brief", "detail": "",
                           "assigned_role": r.name} for r in env.roster if r.base == "specialist"]}
        created_by = "orchestrator"
        env.records.note("plan_fallback", reason="no parseable plan from the Lead; default plan used")
        env.notes.append("planning: no parseable plan from the Lead; default plan used")
    hypotheses = [f"H{i}: {h}" for i, h in enumerate(plan["hypotheses"], start=1)]
    roster = {r.name for r in env.roster}
    tasks: list[Task] = []
    for t in plan["tasks"]:
        role = t["assigned_role"].strip()[:80]
        task = env.board.create("analysis", t["title"].strip()[:200], str(t.get("detail") or "")[:2000], role,
                                created_by, round=env.round)
        if role not in roster:
            task = env.board.block(task.id, "role not on roster")
        tasks.append(task)
    result = PlanResult(plan["plan"], hypotheses, tasks, plan["objections_not_adopted"], d.id, fallback)
    env.records.add_decision("plan", {"plan": result.plan, "hypotheses": hypotheses,
                                      "tasks": [t.id for t in tasks],
                                      "objections_not_adopted": result.objections_not_adopted,
                                      "fallback": fallback})
    env.records.close_discussion(d, {"tasks": len(tasks), "hypotheses": len(hypotheses), "fallback": fallback})
    return result


# --------------------------------------------------------- case conference

@dataclass
class ConferenceResult:
    story: str
    reconsidered: list[DebateOutcome]
    discussion_id: str


def _outcomes_table(outcomes: list[DebateOutcome]) -> str:
    rows = [(f"F{o.finding_id}", o.title, o.outcome, o.confidence, o.basis, o.family, o.proposed_by)
            for o in outcomes]
    return _table(["finding", "title", "outcome", "confidence", "basis", "family", "proposed_by"], rows)


def _reconsider_ids(obj: dict | None) -> list[int]:
    raw = obj.get("reconsider") if obj else None
    ids: list[int] = []
    for x in raw if isinstance(raw, list) else []:
        s = str(x).strip().lstrip("Ff") if isinstance(x, (str, int)) and not isinstance(x, bool) else ""
        if s.isdigit() and int(s) not in ids:
            ids.append(int(s))
    return ids


def case_conference(env: TeamEnv, outcomes: list[DebateOutcome]) -> ConferenceResult:
    """Re-check, story and reconsideration. Confidence rule (same as in debates): a finding that ends
    rejected or contested gets ``outcome.confidence = None``; the DB ``confidence`` column is left as
    it was and only carries meaning for ``status='draft'`` (supported) findings."""
    d = env.records.open_discussion("conference", "case conference")
    for o in outcomes:
        if o.outcome not in ("supported", "contested"):
            continue
        row = env.con.execute("SELECT title, narrative, event_ids FROM findings WHERE id = ?",
                              [o.finding_id]).fetchone()
        problem = "finding not found" if row is None else _citation_problem(env.con, row[0] or "",
                                                                             row[1] or "", list(row[2] or []))
        if problem:
            o.outcome, o.confidence = "rejected", None
            o.reason = f"failed citation re-check at conference: {problem}"
            _set_status(env.con, o.finding_id, "rejected", o.reason)
            _decide(env, o, {"stage": "conference"})

    lead = env.role("lead") or ROLES["lead"]
    inst, text = env.ask(lead, "Case conference: every finding is reviewed once more. Tell the cross-family "
                               "story of the case from the supported findings, and list in `reconsider` the "
                               "finding numbers that need another look. Answer with the conference JSON "
                               '{"story": "...", "reconsider": [1, 2]} as the last thing in your message.\n\n'
                               + PREFACE + "\n\n## Outcomes\n" + _wrap("outcomes", _outcomes_table(outcomes)))
    env.records.add_message(Message(d.id, lead.name, inst, text, []))
    obj = _reply_json(text, ("story", "reconsider"))
    story = obj["story"] if obj and isinstance(obj.get("story"), str) else ""

    by_id = {o.finding_id: o for o in outcomes}
    picked = [by_id[i] for i in _reconsider_ids(obj) if i in by_id and by_id[i].outcome == "supported"]
    reconsidered: list[DebateOutcome] = []
    for o in picked[:_MAX_RECONSIDER]:
        if not env.budget_ok():
            env.records.note("reconsider_skipped", finding_id=o.finding_id, reason=_COST)
            continue
        row = env.con.execute("SELECT title, narrative, event_ids FROM findings WHERE id = ?",
                              [o.finding_id]).fetchone()
        claim = f"{row[0] or ''}\n\n{row[1] or ''}"
        # voters never see other votes: no earlier tally, ballots or reasons in the summary
        summary = ("The Lead asked to reconsider this finding at the case conference.\n\n"
                   + _summary(o.positions))
        tally = cast_votes(env, d.id, VoteQuestion(f"F{o.finding_id}", claim,
                                                   cited_rows(env.con, list(row[2] or [])), summary))
        if tally.outcome != "supported":
            o.outcome, o.confidence, o.basis = "contested", None, tally.basis
            o.reason = "reconsidered at case conference"
            o.dissent = [{"instance": b.instance, "model": b.model, "decision": b.decision, "reason": b.reason}
                         for b in tally.dissent]
            _set_status(env.con, o.finding_id, "contested", f"contested ({tally.basis})")
        _decide(env, o, {"stage": "conference", "reconsider_vote": tally.basis})
        reconsidered.append(o)
    env.records.close_discussion(d, {"reconsidered": [o.finding_id for o in reconsidered],
                                     "rejected": [o.finding_id for o in outcomes if o.outcome == "rejected"]})
    return ConferenceResult(story, reconsidered, d.id)
