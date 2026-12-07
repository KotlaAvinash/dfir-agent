"""Incremental, read-only index over a case's ``logs/activity.jsonl``.

A run may be appending while we read, so only bytes up to the last ``\\n`` are consumed: a
half-written line is left for the next refresh. A file that shrank was replaced, so it is re-read
from the start. The index never writes anything.
"""
from __future__ import annotations

import bisect
import json
import threading
from pathlib import Path


class ActivityIndex:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._reset()

    def _reset(self) -> None:
        self._offset = 0
        self._records: list[dict] = []
        self._seqs: list[int] = []
        self._runs_first: dict[str, int] = {}  # run_id -> position of first appearance

    # -- reading ------------------------------------------------------------
    def refresh(self) -> None:
        with self._lock:
            self._refresh()

    def _refresh(self) -> None:
        try:
            size = self.path.stat().st_size
        except OSError:
            if self._offset or self._records:
                self._reset()
            return
        if size < self._offset:
            self._reset()
        if size == self._offset:
            return
        try:
            with self.path.open("rb") as fh:
                fh.seek(self._offset)
                data = fh.read()
        except OSError:
            return
        end = data.rfind(b"\n")
        if end < 0:
            return  # only a partial line so far
        self._offset += end + 1
        for raw in data[:end].split(b"\n"):
            self._add(raw)

    def _add(self, raw: bytes) -> None:
        line = raw.decode("utf-8", errors="replace").strip()
        if not line:
            return
        try:
            rec = json.loads(line)
        except ValueError:
            return
        if not isinstance(rec, dict):
            return
        seq = rec.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool):
            return
        if not self._seqs or seq >= self._seqs[-1]:
            self._seqs.append(seq)
            self._records.append(rec)
        else:
            i = bisect.bisect_right(self._seqs, seq)
            self._seqs.insert(i, seq)
            self._records.insert(i, rec)
        run = rec.get("run_id")
        if isinstance(run, str) and run not in self._runs_first:
            self._runs_first[run] = len(self._runs_first)

    # -- queries ------------------------------------------------------------
    def records(self) -> list[dict]:
        with self._lock:
            return list(self._records)

    def last_seq(self) -> int:
        with self._lock:
            return self._seqs[-1] if self._seqs else 0

    def runs(self) -> list[str]:
        with self._lock:
            return sorted(self._runs_first, key=self._runs_first.__getitem__, reverse=True)

    def latest_run(self) -> str | None:
        runs = self.runs()
        return runs[0] if runs else None

    def after(self, seq: int, limit: int | None = None) -> list[dict]:
        with self._lock:
            i = bisect.bisect_right(self._seqs, seq)
            out = self._records[i:]
            return list(out if limit is None else out[:max(limit, 0)])

    def page(self, *, after_seq: int = 0, limit: int = 200, phase=None, actor=None, evidence_id=None,
             kind=None, status=None, run_id=None) -> dict:
        want = {"phase": phase, "actor": actor, "evidence_id": evidence_id, "kind": kind,
                "status": status, "run_id": run_id}
        want = {k: v for k, v in want.items() if v}
        with self._lock:
            matching = [r for r in self._records if all(r.get(k) == v for k, v in want.items())]
        rest = [r for r in matching if r["seq"] > after_seq]
        records = rest[:max(limit, 0)]
        more = len(rest) > len(records) and bool(records)
        return {"records": records, "next_after_seq": records[-1]["seq"] if more else None,
                "total": len(matching)}

    def run_of_seq(self, seq: int) -> str | None:
        with self._lock:
            i = bisect.bisect_left(self._seqs, seq)
            if i < len(self._seqs) and self._seqs[i] == seq:
                run = self._records[i].get("run_id")
                return run if isinstance(run, str) else None
            return None


class IndexCache:
    """One ActivityIndex per resolved case dir, refreshed on every ``get``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._indexes: dict[Path, ActivityIndex] = {}

    def get(self, case_dir: Path) -> ActivityIndex:
        key = Path(case_dir).resolve()
        with self._lock:
            idx = self._indexes.get(key)
            if idx is None:
                idx = self._indexes[key] = ActivityIndex(key / "logs" / "activity.jsonl")
        idx.refresh()
        return idx
