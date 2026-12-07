"""Independent self-consistency votes: the same question asked n times to fresh, tool-less conversations."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from dfir.agents.tools import _wrap
from dfir.llm.types import ModelError
from dfir.team.budget import MeteredModel
from dfir.team.env import TeamEnv
from dfir.team.parse import parse_json_object
from dfir.team.records import Vote
from dfir.team.roles import load_voter_prompt

DECISIONS = ("supported", "refuted", "needs_more_work")
_REASON_MAX = 2000
_CLOSE = re.compile(r"</evidence_data>", re.I)


@dataclass
class Ballot:
    instance: str
    model: str
    decision: str | None  # None = abstain
    reason: str
    error: str = ""


@dataclass
class Tally:
    outcome: str  # supported | refuted | needs_more_work | contested
    confidence: str | None  # high | medium | None
    counts: dict[str, int]
    n: int
    ballots: list[Ballot]

    @property
    def dissent(self) -> list[Ballot]:
        return [b for b in self.ballots if b.decision is not None and b.decision != self.outcome]

    @property
    def basis(self) -> str:
        if self.outcome == "contested":
            c = self.counts
            text = f"{c['supported']}/{c['refuted']}/{c['needs_more_work']} split"
            abstained = self.n - sum(c.values())
            return text + (f" ({abstained} abstained)" if abstained else "")
        return f"{self.counts[self.outcome]}/{self.n} {self.outcome}"


def tally(ballots: list[Ballot], n: int) -> Tally:
    counts = {d: sum(1 for b in ballots if b.decision == d) for d in DECISIONS}
    majority = n // 2 + 1
    outcome, confidence = "contested", None
    for d in ("supported", "refuted"):
        if counts[d] == n:
            outcome, confidence = d, "high"
            break
        if counts[d] >= majority:
            outcome, confidence = d, "medium"
            break
    else:
        if counts["needs_more_work"] >= majority:
            outcome = "needs_more_work"
    return Tally(outcome, confidence, counts, n, list(ballots))


@dataclass
class VoteQuestion:
    subject: str
    claim: str
    cited_rows: str
    summary: str


def _prompt(q: VoteQuestion) -> str:
    return "\n\n".join([
        f"Subject: {q.subject}",
        "The claim:\n" + _wrap("claim", q.claim),
        "The rows it cites:\n" + _wrap("cited_events", q.cited_rows),
        "Debate summary:\n" + _wrap("debate_summary", q.summary),
        'Answer with one paragraph of reasoning, then the JSON {"decision": "supported" | "refuted" '
        '| "needs_more_work", "reason": "..."} as the last thing in your message.',
    ])


def _parse(reply: str) -> tuple[str | None, str, str]:
    """(decision, reason, error) from the text after the last closing evidence tag."""
    ends = [m.end() for m in _CLOSE.finditer(reply)]
    text = reply[ends[-1]:] if ends else reply
    obj = parse_json_object(text, ("decision", "reason"))
    if obj is None:
        return None, "", "no valid vote JSON in the reply"
    decision = obj["decision"]
    reason = str(obj["reason"])[:_REASON_MAX]
    if decision not in DECISIONS:
        return None, reason, f"invalid decision {str(decision)[:60]!r}"
    return decision, reason, ""


def cast_votes(env: TeamEnv, discussion_id: str, q: VoteQuestion) -> Tally:
    n = env.team.votes
    voters = env.models.voters("reviewer")
    prompt = _prompt(q)
    ballots: list[Ballot] = []
    for i in range(n):
        instance = env.records.next_instance("voter")
        path = env._transcript(instance)
        base = voters[i % len(voters)]
        name = base.name
        decision, reason, error = None, "", ""

        def log(direction: str, text: str) -> None:
            with path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps({"direction": direction, "text": text}, ensure_ascii=False) + "\n")

        if not env.budget_ok():
            error = "cost limit reached: vote not cast"
            log("error", error)
        else:
            try:
                conv = MeteredModel(base, env.budget, instance).start(load_voter_prompt(), [])
                log("user", prompt)
                turn = conv.step(user_text=prompt)
                name = getattr(conv, "model_name", None) or name
                log("assistant", turn.text)
                if turn.stop == "refusal":
                    error = "model refused the request"
                else:
                    decision, reason, error = _parse(turn.text)
            except ModelError as e:
                error = str(e)
                log("error", error)
            except Exception as e:  # noqa: BLE001 - one broken voter must not stop the vote
                error = f"{type(e).__name__}: {e}"
                log("error", error)
        ballot = Ballot(instance, name, decision, reason, error)
        ballots.append(ballot)
        env.records.add_vote(Vote(discussion_id, q.subject, instance, name, decision, reason, error))
    return tally(ballots, n)
