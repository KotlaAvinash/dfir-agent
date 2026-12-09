"""The console's JSON API: routing and every endpoint, with no HTTP plumbing.

``Api.handle`` takes a parsed ``Request`` and returns a ``Response`` (or None for a non-API path).
A case id from the URL is resolved only through ``caseread.resolve_case``. The only write inside a
case folder is an analyst answer (``POST .../questions/<id>/answer``), made by the same function as
``dfir answer`` (``questions.answer_question``, under ``questions.lock``).
"""
from __future__ import annotations

import json
import re

import duckdb
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote

from dfir import questions as qmod
from dfir.case import Case
from dfir.console import caseread, coverage, db, derive, openin, runs as runs_mod
from dfir.console.index import ActivityIndex, IndexCache
from dfir.console.runs import RunManager, StartError

ACTIVITY_DEFAULT_LIMIT = 200
ACTIVITY_MAX_LIMIT = 1000
TIMELINE_DEFAULT_PAGE_SIZE = 100
TIMELINE_MAX_PAGE_SIZE = 500
TRAIL_PAGE = 50
DETECTIONS_DEFAULT_PAGE_SIZE = 100
DETECTIONS_MAX_PAGE_SIZE = 500
MAX_BODY = 1_000_000
MAX_ANSWER = 4096
_FALSE = ("false", "0", "no", "off")

_MAX_INT = 2**62
_MAX_FINDING_ID_LEN = 30
_PAGE_OFFSET_CAP = 10**9  # (page - 1) * page_size stays far below DuckDB's 2**62 limit
_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_INT_PREFIX = re.compile(r"^\s*([+-]?\d+)")
BUSY_DETAIL = "the case database is in use by the running case; try again when the run finishes"
UNREADABLE_DETAIL = "the case database could not be read: "


@dataclass
class Request:
    method: str
    path: str  # already split from the query, still percent-encoded
    query: dict[str, str]  # first value of each key
    headers: dict[str, str]  # lower-case names
    body: bytes = b""


@dataclass
class Response:
    status: int
    body: object = None
    headers: dict[str, str] = field(default_factory=dict)
    file: Path | None = None


def _err(status: int, detail: str) -> Response:
    return Response(status, {"detail": detail})


def _int_param(value, default: int, lo: int, hi: int) -> int:
    """Like the mock's intParam: a missing or unparseable value gives the default, else clamp."""
    if not isinstance(value, str):
        return default
    m = _INT_PREFIX.match(value)
    if not m:
        return default
    digits = m.group(1)
    if len(digits.lstrip("+-")) > 18:  # saturate; int() refuses very long digit runs
        return lo if digits.startswith("-") else hi
    return min(hi, max(lo, int(digits)))


def _disposition(name: str) -> str:
    ascii_name = re.sub(r"[^\w.-]", "_", name, flags=re.ASCII)
    return f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{quote(name, safe="")}'


def _json_body(req: Request) -> dict | Response:
    if len(req.body) > MAX_BODY:
        return _err(413, "request body too large")
    try:
        body = json.loads(req.body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return _err(400, "body must be JSON")
    if not isinstance(body, dict):
        return _err(400, "body must be a JSON object")
    return body


_logged_problems: set[str] = set()


def default_settings(config: Path | None) -> tuple[object, str | None]:
    """``(settings, problem)``: the settings of ``dfir console --config`` (default: doctor's config
    dir); when they cannot be loaded, built-in defaults and a one-line problem, logged once to
    stderr (the console still works, but artifact_engine / tools_dir may not be the analyst's)."""
    import sys
    from types import SimpleNamespace

    from dfir.eztools.catalog import DEFAULT_ARTIFACT_ENGINE
    from dfir.settings import load_settings
    path = None
    try:
        if config is None:
            from dfir import doctor
            config = doctor.default_config_dir()
        path = Path(config) / "settings.yaml"
        return load_settings(path), None
    except Exception as exc:  # noqa: BLE001
        reason = " ".join(str(exc).split()) or type(exc).__name__
        problem = (f"{path or 'settings.yaml'} could not be loaded ({type(exc).__name__}: {reason[:200]}); "
                   f"the console uses built-in defaults")
        if problem not in _logged_problems:
            _logged_problems.add(problem)
            print(f"warning: {problem}", file=sys.stderr, flush=True)
        return SimpleNamespace(artifact_engine=dict(DEFAULT_ARTIFACT_ENGINE), dissect_plugin_groups={},
                               tools_dir=None, user_tools_dir=None), problem


class Api:
    def __init__(self, root: Path, runs: RunManager, cache: IndexCache | None = None, *,
                 settings=None, settings_problem: str | None = None) -> None:
        self.root = Path(root)
        self.runs = runs
        self._cache = cache or IndexCache()
        self._settings = settings
        self.settings_problem = settings_problem
        self.launcher = openin._popen

    @property
    def config(self) -> Path | None:
        return getattr(self.runs, "config", None)

    @property
    def settings(self):
        if self._settings is None:
            self._settings, self.settings_problem = default_settings(self.config)
        return self._settings

    # -- public ----------------------------------------------------------------
    def stream_case(self, case_id: str) -> tuple[Path, ActivityIndex] | None:
        case_dir = caseread.resolve_case(self.root, case_id)
        if case_dir is None:
            return None
        return case_dir, self._cache.get(case_dir)

    def detail(self, case_dir: Path, case_id: str) -> dict:
        idx, records, run_id, run_ids, live = self._current(case_dir)
        run_recs = derive.run_records(records, run_id)
        manifest = caseread.read_manifest_items(case_dir)
        phases = derive.phase_states(run_recs, live, manifest)
        agent_list = derive.agents(records, case_dir, run_id if live else None)
        questions = caseread.read_questions(case_dir)
        findings_n, events_n = self._counts(case_dir, records, run_recs, live)
        status = derive.run_status(run_recs, live, runs_mod.lock_supported())
        if live and not run_recs:  # a run that has not written its first record yet
            status = "running"
        return {
            "id": case_id,
            "status": status,
            "phase": derive.current_phase(phases),
            "started": derive.run_started_ts(run_recs),
            "evidence_count": len(manifest),
            "finding_count": findings_n,
            "event_count": events_n,
            "run_id": run_id,
            "runs": run_ids,
            "has_activity_log": (Path(case_dir) / "logs" / "activity.jsonl").is_file(),
            "elapsed_s": derive.elapsed_s(run_recs, live),
            "brief": caseread.read_brief(case_dir),
            "phases": phases,
            "agents_active": derive.agents_active(agent_list),
            "tools_running": derive.tools_running(run_recs, live),
            "last_seq": idx.last_seq(),
            "open_questions": caseread.open_question_count(questions),
            "case_dir": str(Path(case_dir).resolve()),
            "analysis": derive.analysis_status(run_recs),
            "settings_problem": self._settings_problem(),
            "evidence_paths": derive.evidence_paths(run_recs),
        }

    def _settings_problem(self) -> str | None:
        _ = self.settings  # loads them (and any problem) on first use
        return self.settings_problem

    def handle(self, req: Request) -> Response | None:
        segs = req.path.split("/")
        if segs and segs[0] == "":
            segs = segs[1:]
        if segs and segs[-1] == "":
            segs = segs[:-1]
        if not segs or segs[0] != "api":
            return None
        if _BAD_PERCENT.search(req.path):
            return _err(400, "malformed percent-encoding in the path")
        try:
            segs = [unquote(s, errors="strict") for s in segs]
        except ValueError:
            return _err(400, "malformed percent-encoding in the path")
        method = req.method.upper()
        if len(segs) >= 2 and segs[1] == "keys":
            from dfir.console import keys
            return keys.handle(method, segs[2:], req, getattr(self.runs, "config", None))
        if len(segs) < 2 or segs[1] != "cases":
            return _err(404, "unknown endpoint")
        if len(segs) == 2:
            if method == "GET":
                return self._list()
            if method == "POST":
                return self._create(req)
            return _err(405, "method not allowed")
        case_id = segs[2]
        case_dir = caseread.resolve_case(self.root, case_id)
        if case_dir is None:
            return _err(404, "case not found")
        rest = segs[3:]
        return self._route(method, req, case_dir, case_id, rest)

    # -- routing ---------------------------------------------------------------
    def _route(self, method: str, req: Request, case_dir: Path, case_id: str, rest: list[str]) -> Response:
        q = req.query
        name = rest[0] if rest else ""
        n = len(rest)
        if n == 0:
            get = lambda: Response(200, self.detail(case_dir, case_id))  # noqa: E731
        elif n == 1 and name == "stop":
            return self._stop(case_dir) if method == "POST" else _err(405, "method not allowed")
        elif n == 1 and name == "open":
            return self._open(case_dir, req) if method == "POST" else _err(405, "method not allowed")
        elif n == 3 and name == "questions" and rest[2] == "answer":
            return self._answer(case_dir, rest[1], req) if method == "POST" else _err(405, "method not allowed")
        elif n == 1 and name in self._SIMPLE:
            get = lambda: getattr(self, self._SIMPLE[name])(case_dir, q)  # noqa: E731
        elif n == 2 and name == "timeline" and rest[1] == "facets":
            get = lambda: self._facets(case_dir)  # noqa: E731
        elif n == 2 and name == "findings":
            get = lambda: self._finding_detail(case_dir, rest[1])  # noqa: E731
        elif n == 2 and name == "phase-logs":
            get = lambda: self._phase_log(case_dir, rest[1], q)  # noqa: E731
        elif n == 3 and name == "agents" and rest[2] == "trail":
            get = lambda: self._trail(case_dir, rest[1], q)  # noqa: E731
        else:
            return _err(404, "unknown endpoint")
        if method != "GET":
            return _err(405, "method not allowed")
        return get()

    _SIMPLE = {
        "activity": "_activity", "evidence": "_evidence", "steps": "_steps", "agents": "_agents",
        "findings": "_findings", "timeline": "_timeline", "custody": "_custody",
        "questions": "_questions", "files": "_files", "coverage": "_coverage", "detections": "_detections",
    }

    # -- case list and creation --------------------------------------------------
    def _list(self) -> Response:
        out = []
        for case_dir in caseread.list_case_dirs(self.root):
            try:
                d = self.detail(case_dir, case_dir.name)
            except Exception:  # one unreadable case must not fail the whole list
                continue
            out.append({k: d[k] for k in ("id", "status", "phase", "started", "evidence_count",
                                          "finding_count", "event_count", "analysis")})
        return Response(200, out)

    def _create(self, req: Request) -> Response:
        body = _json_body(req)
        if isinstance(body, Response):
            return body
        case = body.get("case")
        try:
            if not isinstance(case, str):
                raise ValueError
            case_dir = Case.validate_id(self.root, case)
        except ValueError:
            return _err(400, "invalid case id")
        paths = body.get("evidence_paths")
        if (not isinstance(paths, list) or not paths
                or not all(isinstance(p, str) and p.strip() and "\x00" not in p for p in paths)):
            return _err(400, "evidence_paths must be a non-empty list of paths")
        brief = body.get("brief")
        if not isinstance(brief, str):
            return _err(400, "brief must be text")
        evidence: list[Path] = []
        for p in paths:
            try:
                resolved = Path(p).resolve()
                exists = resolved.exists()
            except (OSError, ValueError, RuntimeError):
                exists = False
            if not exists:
                return _err(400, f"evidence path not found: {p}")
            evidence.append(resolved)
        if case_dir.exists() and body.get("resume") is not True:
            return _err(409, "case already exists")
        try:
            run_id = self.runs.start(case_dir, case, evidence, brief)
        except StartError as exc:
            return _err(exc.status, exc.detail)
        return Response(201, {"id": case, "run_id": run_id})

    def _stop(self, case_dir: Path) -> Response:
        try:
            self.runs.stop(case_dir)
        except StartError as exc:
            return _err(exc.status, exc.detail)
        return Response(200, {"ok": True})

    # -- helpers ---------------------------------------------------------------
    def _current(self, case_dir: Path) -> tuple[ActivityIndex, list[dict], str | None, list[str], bool]:
        """The run the views describe: the latest in the log, or the live run that has not written yet.

        A live holder whose run_id is not in the log yet (a console-started run before its first
        record) gets an empty record list, so the previous run is never shown as live. A holder
        without a run_id (a registry child) keeps the latest run from the log.
        """
        idx = self._cache.get(case_dir)
        records = idx.records()
        run_ids = idx.runs()
        holder = self.runs.live(case_dir)
        live = holder is not None
        held = holder.get("run_id") if live else None
        if isinstance(held, str) and held and held not in run_ids:
            return idx, records, held, [held] + run_ids, live
        return idx, records, (run_ids[0] if run_ids else None), run_ids, live

    def _db_usable(self, case_dir: Path, live: bool | None = None) -> bool:
        """The one gate before any DuckDB access: never open the DB while a run holds the case.

        ``dfir run`` closes and reopens case.duckdb between stages; a read-only console connection
        open at that moment makes the run's read-write open fail.
        """
        if live is None:
            live = self.runs.live(case_dir) is not None
        return not live

    def _counts(self, case_dir: Path, records: list[dict], run_recs: list[dict],
                live: bool | None = None) -> tuple[int, int]:
        got = None
        if self._db_usable(case_dir, live):
            try:
                got = db.counts(case_dir)
            except (db.DbBusy, duckdb.Error):
                got = None
        if got is not None:
            events, findings = got
            return findings, events
        events = 0
        for r in run_recs:
            if r.get("phase") == "examination" and r.get("kind") == "step_finished":
                det = r.get("details")
                rows = det.get("rows_loaded") if isinstance(det, dict) else None
                if isinstance(rows, int) and not isinstance(rows, bool):
                    events += rows
        return len(derive.activity_findings(records)), events

    def _has_db(self, case_dir: Path) -> bool:
        return (Path(case_dir) / "_system" / "case.duckdb").is_file()

    # -- per-case endpoints ------------------------------------------------------
    def _activity(self, case_dir: Path, q: dict) -> Response:
        idx = self._cache.get(case_dir)
        page = idx.page(
            after_seq=_int_param(q.get("after_seq"), 0, 0, _MAX_INT),
            limit=_int_param(q.get("limit"), ACTIVITY_DEFAULT_LIMIT, 1, ACTIVITY_MAX_LIMIT),
            phase=q.get("phase"), actor=q.get("actor"), evidence_id=q.get("evidence_id"),
            kind=q.get("kind"), status=q.get("status"), run_id=q.get("run_id"))
        return Response(200, page)

    def _evidence(self, case_dir: Path, q: dict) -> Response:
        return Response(200, derive.evidence_items(caseread.read_manifest_items(case_dir),
                                                   self._step_list(case_dir)))

    def _latest_run_records(self, case_dir: Path) -> tuple[ActivityIndex, list[dict], str | None, bool]:
        idx, records, run_id, _run_ids, live = self._current(case_dir)
        return idx, records, run_id, live

    def _step_list(self, case_dir: Path) -> list[dict]:
        _idx, records, run_id, live = self._latest_run_records(case_dir)
        return derive.steps(derive.run_records(records, run_id), case_dir, live, settings=self.settings)

    def _steps(self, case_dir: Path, q: dict) -> Response:
        return Response(200, self._step_list(case_dir))

    def _coverage(self, case_dir: Path, q: dict) -> Response:
        return Response(200, coverage.coverage(case_dir, caseread.read_manifest_items(case_dir),
                                               self._step_list(case_dir), self.settings))

    def _db_call(self, case_dir: Path, fn) -> Response:
        """Run a DB read behind the busy gate: 503 while a run holds the case or the DB is unreadable."""
        if self._has_db(case_dir) and not self._db_usable(case_dir):
            return _err(503, BUSY_DETAIL)
        try:
            return Response(200, fn())
        except db.BadParam as exc:
            return _err(400, str(exc))
        except db.DbBusy:
            return _err(503, BUSY_DETAIL)
        except duckdb.Error as exc:
            return _err(503, f"{UNREADABLE_DETAIL}{db.short_reason(exc)}")

    def _facets(self, case_dir: Path) -> Response:
        return self._db_call(case_dir, lambda: db.facets(case_dir))

    def _detections(self, case_dir: Path, q: dict) -> Response:
        page_size = _int_param(q.get("page_size"), DETECTIONS_DEFAULT_PAGE_SIZE, 1, DETECTIONS_MAX_PAGE_SIZE)
        page = _int_param(q.get("page"), 1, 1, _PAGE_OFFSET_CAP // page_size + 1)
        return self._db_call(case_dir, lambda: db.detections(case_dir, parser=q.get("parser"), page=page,
                                                             page_size=page_size))

    def _open(self, case_dir: Path, req: Request) -> Response:
        body = _json_body(req)
        if isinstance(body, Response):
            return body
        tool, path = body.get("tool"), body.get("path")
        if not isinstance(tool, str) or not isinstance(path, str):
            return _err(400, "tool and path must be text")
        try:
            openin.open_in(case_dir, tool, path, self.settings, launcher=self.launcher)
        except openin.OpenError as exc:
            return _err(exc.status, exc.detail)
        return Response(200, {"ok": True})

    def _answer(self, case_dir: Path, qid: str, req: Request) -> Response:
        if not qmod.QID_RE.fullmatch(qid or ""):
            return _err(400, "invalid question id")
        body = _json_body(req)
        if isinstance(body, Response):
            return body
        value = body.get("value")
        if not isinstance(value, str):
            return _err(400, "value must be text")
        if len(value) > MAX_ANSWER or "\x00" in value:
            return _err(400, "value is too long or contains a NUL")
        try:
            q = qmod.answer_question(case_dir, qid, value, config_dir=self.config)
        except qmod.UnknownQuestion:
            return _err(404, "question not found")
        except qmod.AnswerError as exc:  # (an archive answer is never validated, so never echoed)
            return _err(400, str(exc))
        except OSError as exc:  # PermissionError, a locked or read-only questions.json / secret file
            return _err(409, f"the case folder cannot be written: {type(exc).__name__}")
        except ValueError as exc:  # an unusable case layout or profile set: says what is wrong
            return _err(400, " ".join(str(exc).split()) or type(exc).__name__)
        except Exception:  # noqa: BLE001 - never a traceback (or the value) in the response
            return _err(500, "the answer could not be recorded")
        return Response(200, {"ok": True, "id": q.get("id"), "kind": q.get("kind"),
                              "answer": qmod.shown_answer(q), "status": q.get("status")})

    def _agent_list(self, case_dir: Path) -> list[dict]:
        _idx, records, run_id, live = self._latest_run_records(case_dir)
        return derive.agents(records, case_dir, run_id if live else None)

    def _agents(self, case_dir: Path, q: dict) -> Response:
        return Response(200, self._agent_list(case_dir))

    def _trail(self, case_dir: Path, name: str, q: dict) -> Response:
        _idx, records, latest, live = self._latest_run_records(case_dir)
        run_id = q.get("run_id") or None
        if run_id is None:
            agent = next((a for a in derive.agents(records, case_dir, latest if live else None)
                          if a["name"] == name), None)
            if agent is None or agent.get("run_id") is None:
                return _err(404, "agent not found")
            run_id = agent["run_id"]
        page = derive.trail(records, name, run_id, _int_param(q.get("after"), 0, 0, _MAX_INT), TRAIL_PAGE)
        if page is None:
            return _err(404, "agent not found")
        return Response(200, page)

    def _findings(self, case_dir: Path, q: dict) -> Response:
        records = self._cache.get(case_dir).records()
        if self._has_db(case_dir) and self._db_usable(case_dir):
            try:
                return Response(200, db.findings(case_dir, records))
            except (db.DbBusy, duckdb.Error):
                pass
        return Response(200, derive.activity_findings(records))

    def _finding_detail(self, case_dir: Path, fid: str) -> Response:
        not_found = _err(404, "finding not found")
        if len(fid) > _MAX_FINDING_ID_LEN:
            return not_found
        records = self._cache.get(case_dir).records()
        if self._has_db(case_dir):
            if not self._db_usable(case_dir):
                return _err(503, BUSY_DETAIL)
            try:
                found = db.finding_detail(case_dir, records, fid)
            except db.DbBusy:
                return _err(503, BUSY_DETAIL)
            except duckdb.Error as exc:
                return _err(503, f"{UNREADABLE_DETAIL}{db.short_reason(exc)}")
            return Response(200, found) if found is not None else not_found
        n = db.parse_finding_id(fid)
        if n is None:
            return not_found
        for f in derive.activity_findings(records):
            if f["id"] == f"F{n}":
                return Response(200, {**f, "cited_events": []})
        return not_found

    def _timeline(self, case_dir: Path, q: dict) -> Response:
        page_size = _int_param(q.get("page_size"), TIMELINE_DEFAULT_PAGE_SIZE, 1, TIMELINE_MAX_PAGE_SIZE)
        page = _int_param(q.get("page"), 1, 1, _PAGE_OFFSET_CAP // page_size + 1)
        has_ts = (q.get("has_ts") or "").strip().lower() not in _FALSE
        return self._db_call(case_dir, lambda: db.timeline(
            case_dir, from_=q.get("from"), to=q.get("to"), host=q.get("host"), user=q.get("user"),
            artifact=q.get("artifact"), q=q.get("q"), family=q.get("family"), parser=q.get("parser"),
            has_ts=has_ts, page=page, page_size=page_size))

    def _custody(self, case_dir: Path, q: dict) -> Response:
        idx = self._cache.get(case_dir)
        return Response(200, caseread.read_custody(case_dir, idx.run_of_seq))

    def _questions(self, case_dir: Path, q: dict) -> Response:
        return Response(200, caseread.read_questions(case_dir))

    def _files(self, case_dir: Path, q: dict) -> Response:
        try:
            path = caseread.safe_case_file(case_dir, q.get("path") or "")
        except caseread.BadPath:
            return _err(400, "invalid path")
        except FileNotFoundError:
            return _err(404, "file not found")
        return Response(200, headers={"Content-Type": "application/octet-stream",
                                      "Content-Disposition": _disposition(path.name)}, file=path)

    def _phase_log(self, case_dir: Path, phase: str, q: dict) -> Response:
        raw = q.get("offset")
        offset = None
        if isinstance(raw, str) and re.fullmatch(r"\s*\d{1,18}\s*", raw):
            offset = int(raw)
        out = caseread.phase_log(case_dir, phase, offset)
        if out is None:
            return _err(404, "phase not found")
        return Response(200, out)
