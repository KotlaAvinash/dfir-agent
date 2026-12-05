"""Lead-controlled task board over the team records."""
from __future__ import annotations

from dataclasses import replace

from dfir.team.records import Task, TeamRecords


class BoardError(Exception):
    pass


_TRANSITIONS = {
    "proposed": {"open", "declined"},
    "open": {"working", "blocked"},
    "working": {"done", "blocked"},
}


def _is_lead(who: str) -> bool:
    return who.startswith("lead-") or who == "orchestrator"


class TaskBoard:
    def __init__(self, records: TeamRecords) -> None:
        self.records = records
        self._tasks: dict[str, Task] = {t.id: t for t in records.tasks()}

    def _new(self, status: str, phase, title, detail, assigned_role, created_by, parent_task, round) -> Task:
        t = Task(self.records.new_id("T"), phase, title, detail, assigned_role, created_by, status,
                 parent_task=parent_task, round=round)
        self._tasks[t.id] = t
        self.records.write_task(t)
        return t

    def create(self, phase: str, title: str, detail: str, assigned_role: str, created_by: str,
               parent_task: str | None = None, round: int = 1) -> Task:
        if not _is_lead(created_by):
            raise BoardError(f"only the Lead may create tasks (got {created_by!r}); use propose()")
        return self._new("open", phase, title, detail, assigned_role, created_by, parent_task, round)

    def propose(self, phase: str, title: str, detail: str, assigned_role: str, created_by: str,
                parent_task: str | None = None, round: int = 1) -> Task:
        return self._new("proposed", phase, title, detail, assigned_role, created_by, parent_task, round)

    def get(self, task_id: str) -> Task:
        try:
            return self._tasks[task_id]
        except KeyError:
            raise BoardError(f"unknown task {task_id!r}") from None

    def _move(self, task_id: str, status: str, **changes) -> Task:
        t = self.get(task_id)
        if status not in _TRANSITIONS.get(t.status, set()):
            raise BoardError(f"task {task_id}: cannot go from {t.status} to {status}")
        t = replace(t, status=status, **changes)
        self._tasks[task_id] = t
        self.records.write_task(t)
        return t

    def accept(self, task_id: str, by: str, reason: str = "") -> Task:
        if not _is_lead(by):
            raise BoardError(f"only the Lead may accept tasks (got {by!r})")
        return self._move(task_id, "open", reason=reason)

    def decline(self, task_id: str, by: str, reason: str) -> Task:
        if not _is_lead(by):
            raise BoardError(f"only the Lead may decline tasks (got {by!r})")
        return self._move(task_id, "declined", reason=reason)

    def start(self, task_id: str) -> Task:
        return self._move(task_id, "working")

    def complete(self, task_id: str, result: str) -> Task:
        return self._move(task_id, "done", result=result)

    def block(self, task_id: str, reason: str) -> Task:
        return self._move(task_id, "blocked", reason=reason)

    def list(self, status: str | None = None, role: str | None = None) -> list[Task]:
        return [t for t in self._tasks.values()
                if (status is None or t.status == status) and (role is None or t.assigned_role == role)]

    def render(self, status: str | None = None) -> str:
        def cell(s: str) -> str:
            return " ".join(str(s).split()).replace("|", "\\|")

        rows = ["| id | phase | status | assigned role | title | created_by |",
                "|---|---|---|---|---|---|"]
        for t in self.list(status=status):
            rows.append("| " + " | ".join(cell(x) for x in (
                t.id, t.phase, t.status, t.assigned_role, t.title, t.created_by)) + " |")
        return "\n".join(rows)
