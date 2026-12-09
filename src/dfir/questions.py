"""Analyst questions: raised after identification, answered with ``dfir answer``, picked up live.

State is ``_system/state/questions.json`` (``{"questions": [...]}``); ``QUESTIONS.md`` in the case
folder is the readable copy (design 5.4) and exists only while a question is open. Ids (``Q1``,
``Q2`` ...) are never reused. Nothing here blocks a run: an unanswered question only leaves the source
parsed with the best available guess.

An answer is first only *recorded* (``record_answer``: status ``answered``, ``applied`` false). It is
*applied* (``apply_answers``) by the next intake, or while a run is going by ``AnswerWatcher``: the
answer is written to ``item.answered`` (it then beats re-scoring on every later run, see
``log_sources._build``) and the item's fields change; an item whose rows depend on the answer is
reported as changed once, so it is parsed again once.

Archive passwords are never written to ``questions.json`` or any log: ``record_answer`` puts the text
in a one-time file ``_system/state/secrets/<id>``, intake reads it into memory, uses it for the unpack
and deletes the file (``load_secrets`` / ``consume_secrets``); ``redact`` scrubs it from messages.
"""
from __future__ import annotations

import gzip
import os
import re
import time
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from dfir.activity import OutputFile, describe_file
from dfir.case import Case
from dfir.intake.identify import detect_encoding
from dfir.intake.log_sources import (EVTX_PROFILE, FTK_PROFILE, SOURCE_KIND, check_tz, check_year,
                                     parse_context)
from dfir.intake.manifest import EvidenceItem, Manifest
from dfir.logs.profiles import Profile, Profiles, load_profiles
from dfir.logs.score import identify_log

KINDS = ("log_type", "confirm_log_type", "timezone", "year", "host", "archive")
_SAMPLES, _SAMPLE_CHARS = 5, 200
_PW_DONE = "[password given: not stored]"
_ARCHIVE_NOTE = "archive not unpacked: "
_LOG_TYPE_KEYS = ("log_type", "log_type_text", "confirm_log_type")


class AnswerError(ValueError):
    """The answer cannot be recorded (unknown id, bad value)."""


class UnknownQuestion(AnswerError):
    """No answerable question has this id."""


QID_RE = re.compile(r"Q[1-9][0-9]{0,8}")


@dataclass
class Applied:
    evidence_id: str
    reason: str  # why the item's rows are stale (empty when only its settings changed)


class AppliedList(list):
    """The stale items (``Applied``); ``questions`` is every answered question applied by the call
    (copies, with the answer text: never an archive password)."""
    questions: list
    errors: list




# ---- state ------------------------------------------------------------------------------------


def state_path(case: Case) -> Path:
    return case.state_dir / "questions.json"


def secrets_dir(case: Case) -> Path:
    return case.state_dir / "secrets"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_state(case: Case) -> dict:
    """The questions state; tolerant of a missing, corrupt or older (flat list) file."""
    import json
    try:
        data = json.loads(state_path(case).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"questions": []}
    if isinstance(data, list):
        data = {"questions": data}
    qs = data.get("questions") if isinstance(data, dict) else None
    if not isinstance(qs, list):
        return {"questions": []}
    out = {"questions": [q for q in qs if isinstance(q, dict)]}
    if isinstance(data.get("max_open"), int):
        out["max_open"] = data["max_open"]
    return out


def _save(case: Case, state: dict) -> None:
    case.save_state("questions", state)


@contextmanager
def _locked(case: Case, timeout: float = 10.0):
    """A lock file around read-modify-write of questions.json (the CLI answer and a running run
    both write it). A stale lock (30 s) is broken; after ``timeout`` we go on without it rather
    than hang a run."""
    case.state_dir.mkdir(parents=True, exist_ok=True)
    lock = case.state_dir / "questions.lock"
    fd = None
    deadline = time.monotonic() + timeout
    while True:
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > 30:
                    lock.unlink()
                    continue
            except OSError:
                pass
            if time.monotonic() > deadline:
                break
            time.sleep(0.05)
        except OSError:
            break
    try:
        yield
    finally:
        if fd is not None:
            os.close(fd)
            try:
                lock.unlink()
            except OSError:
                pass


def _next_id(qs: list[dict]) -> str:
    nums = [int(q["id"][1:]) for q in qs
            if isinstance(q.get("id"), str) and q["id"][:1] == "Q" and q["id"][1:].isdigit()]
    return f"Q{1 + max(nums, default=0)}"


def redact(text: str, secrets) -> str:
    """``text`` with every secret replaced by ``[redacted]``."""
    for s in secrets or ():
        if s:
            text = text.replace(s, "[redacted]")
    return text


# ---- what needs asking ------------------------------------------------------------------------


def _profile(it: EvidenceItem, profiles: Profiles) -> Profile | None:
    return profiles.by_name.get(it.log_type or "")


def _archive_reason(it: EvidenceItem) -> str | None:
    if it.kind != "archive" or it.parent_evidence:
        return None
    for n in it.notes:
        if n.startswith(_ARCHIVE_NOTE):
            return n[len(_ARCHIVE_NOTE):]
    return None


def needs(it: EvidenceItem, profiles: Profiles) -> list[str]:
    """The question kinds this item needs now (in raise order)."""
    if it.status == "merged":
        return []
    if _archive_reason(it):
        return ["archive"]
    if it.kind != SOURCE_KIND:
        return []
    ans = it.answered or {}
    prof = _profile(it, profiles)
    out: list[str] = []
    if not any(k in ans for k in _LOG_TYPE_KEYS):
        if it.log_status == "unknown":
            out.append("log_type")
        elif it.log_status == "tentative":
            out.append("confirm_log_type")
    if prof is not None and prof.naive_ts and not it.log_tz and "timezone" not in ans:
        out.append("timezone")
    if prof is not None and prof.ts_spec == "rfc3164" and not it.log_year and "year" not in ans:
        out.append("year")
    carries_host = prof is not None and (prof.fields.get("host") is not None or prof.format == "evtx"
                                         or prof.name in (EVTX_PROFILE, FTK_PROFILE))
    if not it.host and "host" not in ans and not carries_host:
        out.append("host")
    return out


def _clip(s: str, n: int = _SAMPLE_CHARS) -> str:
    s = "".join(c if c.isprintable() else " " for c in s).strip()
    return s[:n]


def _sniff(path: Path) -> tuple[str | None, bool]:
    """(encoding, gzipped) of a member, from its first bytes."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None, False
    gz = head[:2] == b"\x1f\x8b"
    if gz:
        try:
            with gzip.open(path, "rb") as fh:
                head = fh.read(4096)
        except (OSError, EOFError, zlib.error):
            return None, True
    return detect_encoding(head), gz


def samples_of(it: EvidenceItem) -> list[str]:
    """The first non-empty lines of the source (<= 5 x <= 200 characters)."""
    for m in it.members or [it.path]:
        m = Path(m)
        if not m.is_file():
            continue
        enc, gz = _sniff(m)
        try:
            with (gzip.open(m, "rb") if gz else open(m, "rb")) as fh:
                head = fh.read(65536)
        except (OSError, EOFError, zlib.error):
            continue
        text = head.decode(enc or "utf-8", errors="replace").lstrip("﻿")
        lines = [_clip(ln) for ln in text.splitlines() if ln.strip()]
        return lines[:_SAMPLES]
    return []


def _guesses(it: EvidenceItem, kind: str) -> list[dict]:
    out: list[dict] = []
    if kind == "confirm_log_type" and it.log_type:
        out.append({"profile": it.log_type, "score": round(it.log_score or 0.0, 2)})
    if it.log_runner_up:
        out.append({"profile": it.log_runner_up, "score": round(it.log_runner_up_score or 0.0, 2)})
    return out


def _guess_text(gs: list[dict]) -> str:
    return ", ".join(f"{g['profile']} ({g['score']:.2f})" for g in gs)


def _text(kind: str, it: EvidenceItem, guesses: list[dict], reason: str = "") -> str:
    label = it.label or it.evidence_id
    where = (f"{len(it.members)} file(s) under {it.path}" if len(it.members) != 1 else str(it.members[0])) \
        if it.members else str(it.path)
    best = f" Best guesses: {_guess_text(guesses)}." if guesses else ""
    if kind == "log_type":
        return (f"{label} ({where}) could not be identified.{best} What is this log? Answer with a "
                "profile name, or a short description (for example \"Palo Alto traffic log\"), or the "
                "original folder it was collected from.")
    if kind == "confirm_log_type":
        return (f"{label} ({where}) is probably {it.log_type} ({(it.log_score or 0):.2f}); that is not "
                f"certain.{best} Answer yes to keep it, a profile name, or a short description.")
    if kind == "timezone":
        return (f"{label}: the timestamps in {it.log_type} carry no timezone and are read as UTC. In "
                "which timezone were they logged? Answer UTC, +HH:MM or an IANA name (for example "
                "Europe/Berlin).")
    if kind == "year":
        return (f"{label}: the timestamps in {it.log_type} have no year; it is taken from the file's "
                "modification time. Which year are they from? Answer YYYY (1990-2100).")
    if kind == "host":
        return (f"{label} ({where}): the events do not say which host they come from. Which host "
                "(computer name) wrote this log?")
    return (f"{it.path.name} could not be unpacked: {reason}. "
            + ("Answer with the password (it is used once for this unpack and never stored; "
               "note that it is passed to 7-Zip on its command line and may be visible to process "
               "monitoring such as Sysmon or an EDR while unpacking)."
               if "password" in reason else
               "Fix that (for example install 7-Zip) and run again; any answer just retries the unpack."))


def _new_question(qid: str, kind: str, it: EvidenceItem, reason: str = "") -> dict:
    guesses = _guesses(it, kind) if kind in ("log_type", "confirm_log_type") else []
    sample = samples_of(it) if kind != "archive" else []
    return {"id": qid, "kind": kind, "evidence_id": it.evidence_id,
            "label": it.label or it.evidence_id, "text": _text(kind, it, guesses, reason),
            "samples": sample, "guesses": guesses, "status": "open", "answer": None,
            "answered_utc": None, "applied": False}


def raise_questions(case: Case, manifest: Manifest, settings, profiles: Profiles | None = None
                    ) -> list[dict]:
    """Raise the questions the manifest needs (one per evidence item and kind, ever), settle the ones
    that no longer apply, roll up those above ``settings.max_open_questions``, and write
    ``questions.json`` and ``QUESTIONS.md``. Returns the new questions."""
    profiles = profiles or load_profiles(getattr(settings, "log_profiles_dir", None))
    new: list[dict] = []
    with _locked(case):
        state = load_state(case)
        qs = state["questions"]
        qs[:] = [q for q in qs if q.get("kind") != "summary"]  # rebuilt below
        by_key = {(q.get("evidence_id"), q.get("kind")): q for q in qs}
        wanted: set[tuple] = set()
        for it in manifest.items:
            for kind in needs(it, profiles):
                key = (it.evidence_id, kind)
                wanted.add(key)
                reason = _archive_reason(it) or ""
                q = by_key.get(key)
                if q is None:
                    q = _new_question(_next_id(qs), kind, it, reason)
                    qs.append(q)
                    by_key[key] = q
                    new.append(q)
                elif kind == "archive" and q.get("status") == "answered" and q.get("applied"):
                    # the archive failed again after the answer was used (wrong password ...)
                    q.update(status="open", answer=None, answered_utc=None, applied=False,
                             text=_text(kind, it, [], reason))
        for key, q in by_key.items():
            if q.get("status") == "open" and key not in wanted:  # a hint, a later run or the user settled it
                q.update(status="answered", answer="resolved: no longer needed", answered_utc=_now(),
                         applied=True)
        state["max_open"] = int(getattr(settings, "max_open_questions", 10))
        _rebalance(qs, state["max_open"])
        _save(case, state)
    write_questions_md(case)
    return new


def _rebalance(qs: list[dict], cap: int) -> None:
    """Open questions beyond ``cap`` are flagged ``rolled_up`` and listed in one ``summary`` entry;
    each stays answerable by id. The summary is dropped when nothing is rolled up."""
    qs[:] = [q for q in qs if q.get("kind") != "summary"]
    open_q = [q for q in qs if q.get("status") == "open"]
    for q in qs:
        q.pop("rolled_up", None)
    rolled = open_q[max(cap, 0):]
    for q in rolled:
        q["rolled_up"] = True
    if rolled:
        lines = "; ".join(f"{q['id']} ({q['kind']}, {q.get('label')})" for q in rolled)
        qs.append({"id": "summary", "kind": "summary", "evidence_id": None,
                   "label": "", "status": "open", "answer": None, "answered_utc": None,
                   "applied": False, "samples": [], "guesses": [],
                   "text": f"{len(rolled)} more question(s) not shown in full: {lines}. Answer each "
                           "by id with `dfir answer`."})


# ---- QUESTIONS.md -----------------------------------------------------------------------------


def write_questions_md(case: Case) -> OutputFile | None:
    """Rewrite QUESTIONS.md from the open questions, or delete it when none is open. Returns the
    declared file, None when removed or on failure (never raises)."""
    path = case.questions_path
    try:
        qs = [q for q in load_state(case)["questions"] if q.get("status") == "open"]
        if not qs:
            path.unlink(missing_ok=True)
            return None
        out = ["# Questions for the analyst", "",
               "Nothing is blocked: every source is parsed with its best guess until it is answered. "
               "Answer with `dfir answer --case-dir <case folder> <ID> \"<answer>\"` "
               "(`--tz` for a timezone); the next run, or the one in progress, applies it.", ""]
        for q in qs:
            if q.get("rolled_up"):
                continue
            head = f"## {q['id']} - {q.get('label') or q.get('evidence_id') or 'case'}"
            out += [head, "", str(q.get("text", "")), ""]
            if q.get("guesses"):
                out += [f"Best guesses: {_guess_text(q['guesses'])}", ""]
            if q.get("samples"):
                out += ["Sample lines:", "", "```text"]
                out += [s.replace("```", "'''") for s in q["samples"]]
                out += ["```", ""]
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text("\n".join(out), encoding="utf-8")
        os.replace(tmp, path)
        f = describe_file(path, "md")
        f.point_in_time = True  # rewritten whenever a question is raised or answered
        return f
    except Exception:  # noqa: BLE001
        return None


# ---- answering --------------------------------------------------------------------------------


def _canonical_profile(value: str, profiles: Profiles) -> Profile | None:
    low = value.strip().lower()
    for name, p in profiles.by_name.items():
        if name.lower() == low:
            return p
    return None


def record_answer(case: Case, qid: str, value: str, profiles: Profiles, *, tz_alias: bool = False
                  ) -> dict:
    """Validate and record an answer (not yet applied). Raises AnswerError. Returns the question."""
    value = "" if value is None else str(value)
    with _locked(case):
        state = load_state(case)
        q = next((x for x in state["questions"] if x.get("id") == qid), None)
        if q is None or q.get("kind") == "summary":
            raise UnknownQuestion(f"unknown question {qid!r}")
        kind = q["kind"]
        if tz_alias and kind != "timezone":
            raise AnswerError(f"{qid} is a {kind} question, not a timezone question")
        text = value.strip()
        if not text:
            raise AnswerError("the answer is empty")
        stored = text
        secret: str | None = None
        try:
            if kind == "timezone":
                stored = check_tz(text)
            elif kind == "year":
                stored = str(check_year(text))
            elif kind == "host":
                if len(text) > 255 or any(not c.isprintable() for c in text):
                    raise ValueError("a host name must be printable text of at most 255 characters")
            elif kind in ("log_type", "confirm_log_type"):
                prof = _canonical_profile(text, profiles)
                if prof is not None:
                    if prof.format == "evtx":
                        raise ValueError(f"{prof.name} is for .evtx files, not for text logs")
                    stored = prof.name
                elif kind == "confirm_log_type" and text.lower() in ("yes", "y"):
                    stored = "yes"
            elif kind == "archive":
                secret, stored = value, _PW_DONE  # the password is exactly what was typed
        except ValueError as e:
            raise AnswerError(f"{qid}: {e}") from None
        if secret is not None:
            sd = secrets_dir(case)
            sd.mkdir(parents=True, exist_ok=True)
            (sd / qid).write_text(secret, encoding="utf-8")
        q.update(status="answered", answer=stored, answered_utc=_now(), applied=False)
        q.pop("rolled_up", None)
        _rebalance(state["questions"], state.get("max_open", 10))
        _save(case, state)
    write_questions_md(case)
    return dict(q)


def profiles_dir(config: Path) -> Path:
    """The log profiles folder the settings in ``config`` name (default: ``config/log_profiles``)."""
    try:
        from dfir.settings import load_settings
        d = load_settings(Path(config) / "settings.yaml").log_profiles_dir
    except Exception:  # noqa: BLE001 - the caller reports an unusable settings file itself
        d = None
    return Path(d) if d else Path(config) / "log_profiles"


def answer_question(case_dir: Path, qid: str, value: str, *, config_dir: Path | None = None,
                    tz_alias: bool = False) -> dict:
    """The one answer path of ``dfir answer`` and the console: check the case folder, load the log
    profiles of ``config_dir`` (default: doctor's config dir) and ``record_answer`` under
    ``questions.lock``. Raises AnswerError (UnknownQuestion for an unknown id); ValueError/OSError
    for an unusable case folder. A run in progress picks the answer up (``AnswerWatcher``)."""
    folder = Path(case_dir).expanduser().resolve()
    if not (folder / "case.json").is_file():
        raise AnswerError(f"{folder} is not a case folder (no case.json)")
    if config_dir is None:
        from dfir import doctor
        config_dir = doctor.default_config_dir()
    the_case = Case.at(folder)
    profiles = load_profiles(profiles_dir(config_dir))
    return record_answer(the_case, qid, value, profiles, tz_alias=tz_alias)


def shown_answer(q: dict) -> str:
    """The answer as it may be displayed: never an archive password."""
    return _PW_DONE if q.get("kind") == "archive" else str(q.get("answer"))


# ---- secrets (archive passwords) --------------------------------------------------------------


def load_secrets(case: Case) -> dict[str, str]:
    """``evidence_id -> password`` from the one-time files (read into memory only)."""
    out: dict[str, str] = {}
    sd = secrets_dir(case)
    if not sd.is_dir():
        return out
    by_id = {q.get("id"): q for q in load_state(case)["questions"]}
    for f in sorted(sd.iterdir()):
        q = by_id.get(f.name)
        if not f.is_file():
            continue
        if q is None or q.get("applied") or q.get("status") != "answered":
            try:  # an orphan (unknown or already used question): never leave a password behind
                f.unlink()
            except OSError:
                pass
            continue
        try:
            out[str(q["evidence_id"])] = f.read_text(encoding="utf-8")
        except OSError:
            continue
    return out


def consume_secrets(case: Case) -> AppliedList:
    """Delete every one-time secret file after its use and mark its question applied. Returns an
    ``AppliedList`` (no stale items) whose ``questions`` are those answers, for the activity log."""
    sd = secrets_dir(case)
    done: list[str] = []
    res = AppliedList()
    res.questions = []
    if not sd.is_dir():
        return res
    for f in sorted(sd.iterdir()):
        try:
            f.unlink()
            done.append(f.name)
        except OSError:
            pass
    try:
        sd.rmdir()
    except OSError:
        pass
    if done:
        with _locked(case):
            state = load_state(case)
            for q in state["questions"]:
                if q.get("id") in done:
                    q["applied"] = True
                    res.questions.append(dict(q))
            _save(case, state)
    return res


# ---- applying ---------------------------------------------------------------------------------


def _rescore(it: EvidenceItem, text: str, profiles: Profiles) -> str | None:
    """Re-score the source's first members with ``text`` added to the path: the profile that wins
    ``identified`` (most members), else None."""
    group = (it.source_key or "").rpartition("|")[0]
    votes: dict[str, int] = {}
    for m in [Path(x) for x in (it.members or [it.path])][:5]:
        if not m.is_file():
            continue
        enc, gz = _sniff(m)
        try:
            lid = identify_log(m, enc, gz, profiles, f"{group}/{m.name} {text}", None)
        except Exception:  # noqa: BLE001
            continue
        prof = profiles.by_name.get(lid.profile)
        if lid.status == "identified" and prof is not None and not prof.generic and prof.format != "evtx":
            votes[lid.profile] = votes.get(lid.profile, 0) + 1
    return max(votes, key=votes.get) if votes else None


def _set_profile(it: EvidenceItem, prof: Profile) -> bool:
    """Make ``prof`` the source's profile; True when that changes how its rows are made."""
    changed = it.log_type != prof.name
    it.log_type, it.log_status = prof.name, "identified"
    it.log_naive_ts = prof.naive_ts
    it.playbook = "log_source"
    it.answered["log_type"] = prof.name
    return changed


def _apply_one(it: EvidenceItem, q: dict, profiles: Profiles) -> tuple[bool, str]:
    """Apply one answered question to ``it``. Returns (rows are stale, why)."""
    kind, ans = q["kind"], str(q.get("answer") or "")
    prof_before = _profile(it, profiles)
    before_ctx = parse_context(prof_before, it.log_tz, it.log_year)
    before_host = it.host
    if kind in ("log_type", "confirm_log_type"):
        if kind == "confirm_log_type" and ans == "yes":
            it.answered["confirm_log_type"] = "yes"
            it.log_status = "identified"
            return False, ""
        prof = profiles.by_name.get(ans)
        if prof is not None:
            return _set_profile(it, prof), f"log type answered: {prof.name}"
        winner = _rescore(it, ans, profiles)
        it.answered["log_type_text"] = ans
        it.title = it.answered["title"] = ans
        if winner is not None:
            return _set_profile(it, profiles.by_name[winner]), f"log type answered: {ans} -> {winner}"
        return False, ""
    if kind == "timezone":
        it.answered["timezone"] = ans
        it.log_tz = ans
    elif kind == "year":
        it.answered["year"] = ans
        it.log_year = int(ans)
    elif kind == "host":
        it.answered["host"] = ans
        it.host = ans
    prof_now = _profile(it, profiles)
    stale = (parse_context(prof_now, it.log_tz, it.log_year) != before_ctx) or it.host != before_host
    return stale, f"{kind} answered: {ans}"


def _recorded(it: EvidenceItem, q: dict) -> bool:
    """The answer is already in ``item.answered`` (``applied`` in questions.json is only advisory:
    it may be missing after a crash, or set by an older run)."""
    kind, ans, a = q.get("kind"), str(q.get("answer") or ""), it.answered or {}
    if kind in ("timezone", "year", "host"):
        return str(a.get(kind)) == ans
    return ans in (a.get("log_type"), a.get("log_type_text")) or (ans == "yes" and a.get("confirm_log_type") == "yes")


def mark_applied(case: Case, manifest: Manifest) -> list[str]:
    """Set ``applied`` on every answered question whose answer is in the manifest items. Call it
    only after the manifest is saved: a crash before that leaves ``applied`` false, and the next
    run applies the answer again."""
    marked: list[str] = []
    with _locked(case):
        state = load_state(case)
        by_id = {i.evidence_id: i for i in manifest.items}
        for q in state["questions"]:
            it = by_id.get(q.get("evidence_id"))
            if (q.get("status") == "answered" and not q.get("applied")
                    and q.get("kind") not in ("summary", "archive") and it is not None
                    and _recorded(it, q)):
                q["applied"] = True
                marked.append(q["id"])
        if marked:
            _save(case, state)
    if marked:
        write_questions_md(case)
    return marked


def apply_answers(case: Case, manifest: Manifest, settings, profiles: Profiles | None = None
                  ) -> AppliedList:
    """Apply every answered question whose answer is not yet in its item's ``answered`` (in place;
    ``applied`` is only advisory). Returns the items whose rows are now stale (one entry per item):
    they must be parsed again once. Nothing is marked applied here: save the manifest, then call
    ``mark_applied``. ``errors`` lists answers that could not be applied."""
    profiles = profiles or load_profiles(getattr(settings, "log_profiles_dir", None))
    stale: dict[str, str] = {}
    done: list[dict] = []
    errors: list[str] = []
    with _locked(case):
        state = load_state(case)
        for q in state["questions"]:
            if q.get("status") != "answered" or q.get("kind") in ("summary", "archive"):
                continue
            it = next((i for i in manifest.items if i.evidence_id == q.get("evidence_id")), None)
            if it is None or _recorded(it, q):
                continue
            try:
                is_stale, why = _apply_one(it, q, profiles)
            except Exception as e:  # noqa: BLE001  a bad answer never stops the run
                errors.append(f"answer {q.get('id')} not applied: {type(e).__name__}: {e}")
                continue
            done.append(dict(q))
            if is_stale:
                stale.setdefault(it.evidence_id, why)
    out = AppliedList(Applied(e, w) for e, w in stale.items())
    out.questions = done
    out.errors = errors
    return out


class AnswerWatcher:
    """Live pickup for the runner: ``poll()`` applies answers recorded since the last look (it
    checks the mtime of questions.json first, so a poll without news costs one ``stat``) and returns
    the evidence ids whose parse steps are now stale."""

    def __init__(self, case: Case, manifest: Manifest, settings, profiles: Profiles | None = None,
                 on_applied=None, on_error=None):
        self.case, self.manifest, self.settings = case, manifest, settings
        self.profiles = profiles or load_profiles(getattr(settings, "log_profiles_dir", None))
        self.on_applied = on_applied  # callable(list[Applied]) for the activity/custody records
        self.on_error = on_error  # callable(str): a failed apply or manifest save (a limitation)
        self._seen = None  # the first poll applies whatever was answered before the run started
        self._pending_save = False  # answers applied in memory, manifest save failed: retry it

    def _stat(self):
        try:
            st = state_path(self.case).stat()
            return st.st_mtime_ns, st.st_size
        except OSError:
            return None

    def _report(self, msg: str) -> None:
        if self.on_error is not None:
            try:
                self.on_error(msg)
            except Exception:  # noqa: BLE001
                pass

    def poll(self) -> list[str]:
        now = self._stat()
        if now == self._seen and not self._pending_save:
            return []
        self._seen = now  # taken before applying: an answer landing meanwhile shows at the next poll
        applied = apply_answers(self.case, self.manifest, self.settings, self.profiles)
        for msg in applied.errors:
            self._report(msg)
        if applied.questions or self._pending_save:
            # the answers are in the in-memory manifest; they are marked applied only once saved
            try:
                self.manifest.save(self.case.manifest_path)
            except Exception as e:  # noqa: BLE001
                self._report(f"manifest not saved after an analyst answer: {type(e).__name__}: {e}")
                self._pending_save = True  # retried at the next poll; `applied` stays false meanwhile
                return [a.evidence_id for a in applied]
            self._pending_save = False
        mark_applied(self.case, self.manifest)
        if not applied.questions:
            return []
        if self.on_applied is not None:
            try:
                self.on_applied(applied)
            except Exception:  # noqa: BLE001  logging never raises into a run
                pass
        return [a.evidence_id for a in applied]
