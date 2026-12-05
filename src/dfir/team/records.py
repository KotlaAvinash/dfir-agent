"""Append-only team records (JSONL) under the case's team directory."""
from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dfir.activity import OutputFile, describe_file


@dataclass
class Task:
    id: str
    phase: str
    title: str
    detail: str
    assigned_role: str
    created_by: str
    status: str
    result: str = ""
    parent_task: str | None = None
    round: int = 1
    reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Discussion:
    id: str
    kind: str
    subject: str
    status: str = "open"
    outcome: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Message:
    discussion_id: str
    role: str
    instance: str
    text: str
    cited_event_ids: list[int]
    ts: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Vote:
    discussion_id: str
    subject: str
    instance: str
    model: str
    decision: str | None
    reason: str
    error: str = ""
    ts: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


_FILES = ("tasks", "discussions", "messages", "votes", "decisions", "events")


class TeamRecords:
    def __init__(self, dir: Path, activity: Any = None) -> None:
        self.dir = Path(dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.activity = activity
        self._lock = threading.RLock()
        self._instances: dict[str, int] = {}
        self._ids: dict[str, int] = {}
        self._tasks: dict[str, Task] = {}
        self._discussions: dict[str, Discussion] = {}
        self._messages: list[Message] = []
        self._votes: list[Vote] = []
        self._decisions: list[dict] = []
        self._notes: list[dict] = []

    def _path(self, name: str) -> Path:
        return self.dir / f"{name}.jsonl"

    def _append(self, name: str, rec: dict) -> str:
        ts = _now()
        line = json.dumps({"ts": ts, **{k: v for k, v in rec.items() if k != "ts"}},
                          ensure_ascii=False, default=str)
        with self._lock, self._path(name).open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(line + "\n")
            fh.flush()
        return ts

    def next_instance(self, role: str) -> str:
        with self._lock:
            n = self._instances.get(role, 0) + 1
            self._instances[role] = n
            return f"{role}-{n}"

    def new_id(self, prefix: str) -> str:
        with self._lock:
            n = self._ids.get(prefix, 0) + 1
            self._ids[prefix] = n
            return f"{prefix}{n}"

    # tasks
    def write_task(self, task: Task) -> None:
        with self._lock:
            self._append("tasks", task.to_dict())
            self._tasks[task.id] = Task(**task.to_dict())  # dict keeps first-insertion (creation) order

    def tasks(self) -> list[Task]:
        with self._lock:
            return [Task(**t.to_dict()) for t in self._tasks.values()]

    # discussions
    def open_discussion(self, kind: str, subject: str) -> Discussion:
        with self._lock:
            d = Discussion(self.new_id("D"), kind, subject)
            self._discussions[d.id] = d
            self._append("discussions", d.to_dict())
            return d

    def close_discussion(self, d: Discussion, outcome: dict) -> None:
        with self._lock:
            d.status = "closed"
            d.outcome = outcome
            self._append("discussions", d.to_dict())

    def add_message(self, msg: Message) -> None:
        with self._lock:
            msg.ts = self._append("messages", msg.to_dict())
            self._messages.append(msg)

    def messages(self, discussion_id: str) -> list[Message]:
        with self._lock:
            return [m for m in self._messages if m.discussion_id == discussion_id]

    def add_vote(self, v: Vote) -> None:
        with self._lock:
            v.ts = self._append("votes", v.to_dict())
            self._votes.append(v)

    def votes(self, discussion_id: str | None = None) -> list[Vote]:
        with self._lock:
            return [v for v in self._votes if discussion_id is None or v.discussion_id == discussion_id]

    def add_decision(self, subject: str, decision: dict) -> None:
        with self._lock:
            rec = {"subject": subject, "decision": decision}
            ts = self._append("decisions", rec)
            self._decisions.append({"ts": ts, **rec})

    def decisions(self) -> list[dict]:
        with self._lock:
            return list(self._decisions)

    def note(self, kind: str, **data: Any) -> None:
        with self._lock:
            # caller keys that collide with the fixed keys are kept under a "data_" prefix
            extra = {(f"data_{k}" if k in ("ts", "kind") else k): v for k, v in data.items()}
            rec = {"kind": kind, **extra}
            ts = self._append("events", rec)
            self._notes.append(json.loads(json.dumps({"ts": ts, **rec}, default=str)))

    def notes(self, kind: str | None = None) -> list[dict]:
        with self._lock:
            return [n for n in self._notes if kind is None or n.get("kind") == kind]

    def finalize(self) -> list[OutputFile]:
        with self._lock:
            outs = []
            for p in sorted(self.dir.glob("*.jsonl")):
                with p.open("rb") as fh:
                    rows = sum(1 for _ in fh)
                outs.append(describe_file(p, "jsonl", rows=rows))
            if self.activity is not None:
                self.activity.event("analysis", "artifact_written", "system:team", "records", outputs=outs)
            return outs
