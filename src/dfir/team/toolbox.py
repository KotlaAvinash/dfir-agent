"""Per-role toolbox for team agents: the H1 ToolBox plus team tools, filtered to the role's tool list."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta

from dfir.agents.tools import ToolBox, _ArgError, _like_escape, _obj, _parse_ts, _table
from dfir.llm.types import ToolCall, ToolResult, ToolSpec
from dfir.team.board import BoardError, TaskBoard
from dfir.team.records import TeamRecords
from dfir.team.research import ResearchGate
from dfir.team.roles import Role, family_scope
from dfir.team.skills import SkillLibrary

_FINDING_ID = re.compile(r"^recorded finding F(\d+)")
_STR = {"type": "string"}
AWAITING_DEBATE = "awaiting team debate"  # verify_note of a proposal no debate has decided yet


@dataclass
class TeamContext:
    board: TaskBoard
    records: TeamRecords
    skills: SkillLibrary
    roster: list[str]
    research: ResearchGate | None = None
    overview: str = ""
    register: str = ""
    steps: str = ""
    checklist: str = ""
    phase: str = "analysis"


class TeamToolBox(ToolBox):
    def __init__(self, con, settings, role: Role, instance: str, ctx: TeamContext, *,
                 round: int = 1, activity=None, case=None):
        super().__init__(con, settings, instance, round=round, activity=activity, case=case)
        self.role = role
        self.instance = instance
        self.ctx = ctx
        self.skills_used: list[str] = []
        self.proposed_findings: list[int] = []
        self.proposed_tasks: list[str] = []
        self._skill_body: str | None = None
        self._specs += self._team_specs()
        self._handlers.update({
            "case_overview": lambda: self.ctx.overview,
            "evidence_register": lambda: self.ctx.register,
            "step_results": lambda: self.ctx.steps,
            "gate_checklist": lambda: self.ctx.checklist,
            "task_board": self._task_board,
            "findings": self._findings,
            "load_skill": self._load_skill,
            "propose_task": self._propose_task,
            "create_task": self._create_task,
            "decide_task": self._decide_task,
            "propose_finding": self._propose_finding,
            "web_lookup": self._web_lookup,
        })
        keep = set(role.tools)
        self._specs = [s for s in self._specs if s.name in keep]
        self._handlers = {k: v for k, v in self._handlers.items() if k in keep}

    # ------------------------------------------------------------------ specs
    def _team_specs(self) -> list[ToolSpec]:
        task_props = {"title": _STR, "detail": _STR,
                      "assigned_role": {"type": "string", "description": "Role name from the roster."}}
        status = {"type": "string", "description": "Optional status filter."}
        base = next(s for s in self._specs if s.name == "record_finding")
        return [
            ToolSpec("case_overview", "The case brief and data overview.", _obj({}, [])),
            ToolSpec("evidence_register", "The evidence register (items, hashes, status).", _obj({}, [])),
            ToolSpec("step_results", "Results of the processing steps per evidence item.", _obj({}, [])),
            ToolSpec("gate_checklist", "The quality checklist for the current phase gate.", _obj({}, [])),
            ToolSpec("task_board", "The task board, optionally filtered by status.",
                     _obj({"status": status}, [])),
            ToolSpec("findings", "Findings recorded so far with their status and latest team decision.",
                     _obj({"status": status}, [])),
            ToolSpec("load_skill", "Load a playbook from your skill catalog by name.",
                     _obj({"name": _STR}, ["name"])),
            ToolSpec("propose_task", "Propose a task for the Lead to accept or decline. "
                     "assigned_role must be one of the roster: " + ", ".join(self.ctx.roster) + ".",
                     _obj(task_props, ["title", "detail", "assigned_role"])),
            ToolSpec("create_task", "Lead only: create an open task.",
                     _obj(task_props, ["title", "detail", "assigned_role"])),
            ToolSpec("decide_task", "Lead only: accept or decline a proposed task.",
                     _obj({"task_id": _STR, "accept": {"type": "boolean"}, "reason": _STR},
                          ["task_id", "accept", "reason"])),
            ToolSpec("propose_finding",
                     "Propose a draft finding for team review. " + base.description.split(". ", 1)[-1],
                     base.input_schema),
            ToolSpec("web_lookup", "Look up public information (policy filtered and audited).",
                     _obj({"query": _STR}, ["query"])),
        ]

    # ------------------------------------------------------------------- call
    def call(self, call: ToolCall) -> ToolResult:
        self._skill_body = None
        res = super().call(call)
        if call.name == "load_skill" and not res.is_error and self._skill_body is not None:
            name = call.arguments["name"]
            return ToolResult(call.id, self._truncate(f"Skill {name}:\n{self._skill_body}"))
        return res

    # ------------------------------------------------------------- team tools
    def _task_board(self, status=None):
        self._str("status", status, optional=True)
        return self.ctx.board.render(status)

    def _findings(self, status=None):
        self._str("status", status, optional=True)
        sql = "SELECT id, title, severity, confidence, status, agent, event_ids FROM findings"
        params: list = []
        if status is not None:
            sql += " WHERE status = ?"
            params.append(status)
        cols, rows = self._run(sql + " ORDER BY id LIMIT ?", params + [self.settings.sql_row_cap])
        latest: dict[str, str] = {}
        for d in self.ctx.records.decisions():
            dec = d.get("decision")
            latest[str(d.get("subject"))] = (dec.get("outcome") or dec.get("decision") or "") \
                if isinstance(dec, dict) else str(dec)
        rows = [(*r, latest.get(f"F{r[0]}", latest.get(str(r[0]), ""))) for r in rows]
        return _table(cols + ["team_decision"], rows)

    def _load_skill(self, name):
        self._str("name", name)
        catalog = self.ctx.skills.catalog(self.role.name, self.role.family)
        allowed = {s.name: s for s in self.ctx.skills.for_role(self.role.name, self.role.family)}
        skill = allowed.get(name)
        if skill is None:
            raise _ArgError(f"unknown skill {name!r}; your catalog:\n{catalog}")
        if name not in self.skills_used:
            self.skills_used.append(name)
        self._skill_body = skill.body
        return skill.body

    def _check_role(self, assigned_role):
        self._str("assigned_role", assigned_role)
        if assigned_role not in self.ctx.roster:
            raise _ArgError(f"unknown role {assigned_role!r}; roster: {', '.join(self.ctx.roster)}")

    def _propose_task(self, title, detail, assigned_role):
        self._str("title", title)
        self._str("detail", detail, allow_empty=True)
        self._check_role(assigned_role)
        try:
            t = self.ctx.board.propose(self.ctx.phase, title, detail, assigned_role, self.instance,
                                       round=self.round)
        except BoardError as e:
            raise _ArgError(str(e)) from None
        self.proposed_tasks.append(t.id)
        return f"proposed task {t.id} (awaiting the Lead)"

    def _create_task(self, title, detail, assigned_role):
        self._str("title", title)
        self._str("detail", detail, allow_empty=True)
        self._check_role(assigned_role)
        try:
            t = self.ctx.board.create(self.ctx.phase, title, detail, assigned_role, self.instance,
                                      round=self.round)
        except BoardError as e:
            raise _ArgError(str(e)) from None
        return f"created task {t.id}"

    def _decide_task(self, task_id, accept, reason):
        self._str("task_id", task_id)
        self._str("reason", reason, allow_empty=True)
        if not isinstance(accept, bool):
            raise _ArgError("invalid arguments: accept must be a boolean")
        try:
            if accept:
                t = self.ctx.board.accept(task_id, self.instance, reason)
            else:
                t = self.ctx.board.decline(task_id, self.instance, reason)
        except BoardError as e:
            raise _ArgError(str(e)) from None
        return f"task {t.id} is now {t.status}"

    def _propose_finding(self, title, severity, confidence, narrative, event_ids, mitre=None):
        msg = self._record_finding(title, severity, confidence, narrative, event_ids, mitre)
        m = _FINDING_ID.match(msg)
        if m:
            fid = int(m.group(1))
            # fail closed: only a debate that supports it makes a proposal a 'draft' the verifier
            # may promote; a run killed before then leaves it out of the report
            self.con.execute("UPDATE findings SET status = 'unreviewed', verify_note = ? WHERE id = ?",
                             [AWAITING_DEBATE, fid])
            self.proposed_findings.append(fid)
            self.ctx.records.note("finding_proposed", finding_id=fid, instance=self.instance,
                                  skills_used=list(self.skills_used))
        return msg.replace("recorded finding", "proposed finding", 1)

    def _web_lookup(self, query):
        self._str("query", query)
        if self.ctx.research is None:
            return "research is not available"
        return self.ctx.research.lookup(query, self.instance)

    # ----------------------------------------------------------- family scope
    # The two overrides below mirror ToolBox._search / ToolBox._timeline
    # (src/dfir/agents/tools.py) and only add the family condition (`family = ?`, or for
    # specialist-other `family IS NULL OR family NOT IN (<FAMILIES>)`); the parity test in
    # tests/team/test_toolbox.py keeps them in step with the parent.
    def _search(self, text, artifact=None, limit=50):
        if not self.role.family:
            return super()._search(text, artifact, limit)
        self._str("text", text)
        self._str("artifact", artifact, optional=True)
        limit = self._int("limit", limit, 1, self.settings.sql_row_cap)
        pat = f"%{_like_escape(text)}%"
        sql = ("SELECT id, ts_utc, artifact, host, user, message FROM events "
               "WHERE (message ILIKE ? ESCAPE '\\' OR object_path ILIKE ? ESCAPE '\\')")
        params: list = [pat, pat]
        if artifact is not None:
            sql += " AND artifact = ?"
            params.append(artifact)
        scope, scope_params = family_scope(self.role.family)
        sql += f" AND {scope} ORDER BY ts_utc, id LIMIT ?"
        params += [*scope_params, limit]
        return _table(*self._run(sql, params))

    def _timeline(self, around, minutes=30, host=None, limit=100):
        if not self.role.family:
            return super()._timeline(around, minutes, host, limit)
        self._str("around", around)
        self._str("host", host, optional=True)
        minutes = self._int("minutes", minutes, 0, 60 * 24 * 365)
        limit = self._int("limit", limit, 1, self.settings.sql_row_cap)
        t = _parse_ts(around)
        lo, hi = t - timedelta(minutes=minutes), t + timedelta(minutes=minutes)
        sql = ("SELECT id, ts_utc, artifact, host, user, message FROM events "
               "WHERE ts_utc BETWEEN ? AND ?")
        params: list = [lo, hi]
        if host is not None:
            sql += " AND host = ?"
            params.append(host)
        scope, scope_params = family_scope(self.role.family)
        sql += f" AND {scope} ORDER BY ts_utc, id LIMIT ?"
        params += [*scope_params, limit]
        return _table(*self._run(sql, params))
