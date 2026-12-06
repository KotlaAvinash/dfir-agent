"""Team environment: starts role instances and single tool-less calls for debates, gates and the orchestrator."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dfir.activity import OutputFile, describe_file
from dfir.agents.lead import _schema
from dfir.agents.loop import AgentResult, run_agent
from dfir.case import Case
from dfir.llm.types import ModelError
from dfir.settings import Settings
from dfir.team.board import TaskBoard
from dfir.team.budget import Budget, MeteredModel
from dfir.team.config import TeamSettings
from dfir.team.models import TeamModels
from dfir.team.records import TeamRecords
from dfir.team.roles import Role, load_prompt
from dfir.team.toolbox import TeamContext, TeamToolBox


@dataclass
class RoleRun:
    instance: str
    role: Role
    result: AgentResult
    toolbox: TeamToolBox


@dataclass
class TeamEnv:
    con: Any
    case: Case
    settings: Settings
    team: TeamSettings
    models: TeamModels
    records: TeamRecords
    board: TaskBoard
    budget: Budget
    ctx: TeamContext
    roster: list[Role]
    activity: Any = None
    round: int = 1
    notes: list[str] = field(default_factory=list)
    # per-run folders (the orchestrator sets them); None = case.agents_dir/"team" and case.analysis_dir/"qa"
    team_dir: Path | None = None
    qa_dir: Path | None = None
    _transcripts: set = field(default_factory=set, init=False, repr=False)

    def role(self, name: str) -> Role | None:
        return next((r for r in self.roster if r.name == name), None)

    def budget_ok(self) -> bool:
        if not self.budget.exhausted():
            return True
        msg = "cost limit reached: no new work started"
        if msg not in self.notes:
            self.notes.append(msg)
        return False

    def _transcript(self, instance: str):
        d = self.team_dir or self.case.agents_dir / "team"
        d.mkdir(parents=True, exist_ok=True)
        p = d / f"{instance}.jsonl"
        self._transcripts.add(p)
        return p

    def declare_transcripts(self) -> list[OutputFile]:
        outs = [describe_file(p, "jsonl") for p in sorted(self._transcripts) if p.is_file()]
        if self.activity is not None and outs:
            self.activity.event("analysis", "artifact_written", "system:team", "transcripts", outputs=outs)
        return outs

    def run_role(self, role: Role, task_text: str, *, max_steps: int | None = None) -> RoleRun:
        instance = self.records.next_instance(role.name)
        toolbox = TeamToolBox(self.con, self.settings, role, instance, self.ctx,
                              round=self.round, activity=self.activity)
        transcript = self._transcript(instance)
        try:
            model = MeteredModel(self.models.model(role.name), self.budget, instance)
            system = (load_prompt(role) + "\n\n# Skills you can load\n"
                      + self.ctx.skills.catalog(role.name, role.family) + "\n\n" + _schema(self.con))
            result = run_agent(model, system, task_text, toolbox,
                               max_steps or self.team.steps_for(role.name), transcript,
                               activity=self.activity, agent_name=instance)
        except ModelError as e:
            result = AgentResult("model_error", "", 0, str(e))
        except Exception as e:  # noqa: BLE001 - a role run must never take the team down
            result = AgentResult("model_error", "", 0, f"{type(e).__name__}: {e}")
        self.records.note("role_run", instance=instance, role=role.name, status=result.status,
                          steps=result.steps, error=result.error, skills_used=list(toolbox.skills_used),
                          proposed_findings=list(toolbox.proposed_findings),
                          transcript=str(transcript) if transcript.is_file() else None)
        return RoleRun(instance, role, result, toolbox)

    def ask(self, role: Role, prompt: str, *, system: str | None = None) -> tuple[str, str]:
        instance = self.records.next_instance(role.name)
        path = self._transcript(instance)

        def log(direction: str, text: str) -> None:
            with path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps({"direction": direction, "text": text}, ensure_ascii=False) + "\n")

        text = ""
        error = ""
        try:
            model = MeteredModel(self.models.model(role.name), self.budget, instance)
            conv = model.start(system or load_prompt(role), [])
            log("user", prompt)
            turn = conv.step(user_text=prompt)
            log("assistant", turn.text)
            if turn.stop == "refusal":
                error = "model refused the request"
            else:
                text = turn.text
        except ModelError as e:
            error = str(e)
        except Exception as e:  # noqa: BLE001
            error = f"{type(e).__name__}: {e}"
        if error:
            self.records.note("ask_failed", instance=instance, role=role.name, error=error)
        return instance, text
