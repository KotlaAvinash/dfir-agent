"""`dfir` command line: `dfir run` (intake -> pipeline -> lead -> verify -> report) and `dfir doctor`.

Progress goes to stderr (one line per stage / step); stdout carries only the
report path.  Evidence is only ever read.  After the case is opened, a failing
stage is recorded (custody + report limitation) and the run continues, so a
report is always attempted.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Callable, List, Optional

import typer

from dfir import deps
from dfir.activity import PHASE_DIRS, ActivityLog, Action, describe_file, new_run_id
from dfir.activity_export import (export_csv, export_md, inventory_undeclared, logged_paths,
                                  read_activity, zip_phase_logs)
from dfir.agents.lead import run_lead
from dfir.agents.loop import AgentResult
from dfir.case import Case, CaseBusy, CaseLock
from dfir.case_folder import (check_case_folder, default_case_folder, default_cases_root,
                              repo_root)
from dfir.custody import Custody, anchor_state, check_anchor, verify_custody
from dfir.reverify import bind_step_inputs, reverify_manifest
from dfir.deps import fix_missing
from dfir import questions as qmod
from dfir.export.readme import write_case_readme
from dfir.export.parsed import (export_detections, export_parsed, export_timeline,
                                write_parsed_index, prune_stale_exports)
from dfir.doctor import run_doctor
from dfir.intake.hashing import hash_files
from dfir.intake.acquisition import acquisition_limitations, attach_acquisition, copy_acquisition_files
from dfir.intake.archives import expand_archives
from dfir.intake.labels import assign_labels
from dfir.intake.log_sources import (Hints, apply_log_sources, check_tz, check_year,
                                     load_log_hints, parse_hint_flags)
from dfir.intake.manifest import DISK_KINDS, Manifest, apply_os_routing, build_manifest
from dfir.intake.probe import needs_probe, note_gave_up, probe_disk, record_probe
from dfir.intake.register import write_member_lists, write_register
from dfir import keys_cli
from dfir.keys_cli import keys_app
from dfir.logs.profiles import load_profiles
from dfir.llm import credentials as model_credentials
from dfir.llm.router import Router
from dfir.pipeline.runner import StepRecord, forget_evidence, recheck_outputs, run_pipeline
from dfir.report.markdown import write_report
from dfir.settings import load_settings
from dfir.store.loader import delete_evidence_rows
from dfir.store.schema import open_agent_store, open_store
from dfir.verify.deterministic import verify_findings

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  pretty_exceptions_show_locals=False,  # a crash must never print a key held in a local
                  help="Autonomous DFIR agent: process evidence and write a cited report.")
app.add_typer(keys_app, name="keys")


def make_router(config_dir: Path) -> Router:
    """Model router for the run (tests monkeypatch this to inject fake models)."""
    st = load_settings(Path(config_dir) / "settings.yaml")
    return Router(Path(config_dir) / "models.yaml", max_retries=st.llm_max_retries,
                  model_defaults=st.llm_model_defaults())


def _say(msg: str) -> None:
    typer.echo(msg, err=True)


def _model_credentials_ok(config: Path, activity) -> bool:
    """Before intake: does any configured model provider have credentials? If none does, say so once
    and record it (the lead stage is then skipped). Only variable names are used, never a key."""
    try:
        ok = model_credentials.any_usable(model_credentials.router_status(make_router(config)))
    except Exception:  # noqa: BLE001 - an unusable models.yaml is reported by the lead stage itself
        return True
    if not ok:
        _say("warning: no model credentials: the AI analysis stage will be skipped "
             "(run `dfir keys set`, or set ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN; see README Install)")
        activity.event("analysis", "model_credentials_missing", _ACTOR, "model_credentials",
                       status="skipped", message=model_credentials.MISSING_EVENT_MESSAGE)
    return ok


def _offer_api_key(config: Path) -> None:
    """Interactive run with no model credentials at all: ask for the Anthropic key before anything
    else happens (hidden input; saved to the credential store or kept in memory for this run)."""
    try:
        statuses = model_credentials.router_status(make_router(config))
    except Exception:  # noqa: BLE001 - an unusable models.yaml is reported by the lead stage itself
        return
    if model_credentials.any_usable(statuses) or not any(s.provider == "anthropic" for s in statuses):
        return
    keys_cli.prompt_for_key("anthropic", _say)


def _data_fingerprint(con, records: list[StepRecord], brief: str) -> str:
    """Digest of what the lead would see: step outcomes, loaded rows (counts and id ranges,
    so a reload under new ids counts as new data) and the brief."""
    import hashlib
    import json

    rows = con.execute(
        "SELECT evidence_id, parser, count(*), min(id), max(id) FROM events "
        "GROUP BY evidence_id, parser ORDER BY evidence_id, parser").fetchall()
    dets = con.execute("SELECT count(*), max(id) FROM detections").fetchone()
    data = {"steps": sorted([r.evidence_id, r.step_id, r.status] for r in records),
            "events": [list(map(str, r)) for r in rows], "detections": list(map(str, dets)),
            "brief": brief}
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()


def _tool_version() -> str:
    try:
        from importlib.metadata import version
        return version("dfir")
    except Exception:  # noqa: BLE001
        return "unknown"


def _hints_from_meta(meta: dict) -> Hints:
    """The command-line log hints saved in case.json (bad entries are ignored)."""
    raw = meta.get("log_hints")
    if not isinstance(raw, dict):
        return Hints()
    out = Hints()
    for field_, check, target in (("profiles", str, out.profiles), ("timezones", check_tz, out.timezones),
                                  ("years", check_year, out.years)):
        sec = raw.get(field_)
        for k, v in (sec.items() if isinstance(sec, dict) else ()):
            try:
                target[str(k)] = check(v)
            except ValueError:
                continue
    return out


def _write_case_json(the_case: Case, case: str, evidence, investigator: str | None,
                     hints: Hints | None = None) -> Path:
    """New case: write case.json. Resume: keep it, union the evidence inputs, merge the log hints
    (a flag given again wins over the saved value; an omitted flag keeps it), rewrite."""
    from datetime import datetime, timezone
    meta = the_case.meta()
    inputs = [str(Path(p).resolve()) for p in evidence]
    meta.setdefault("layout", 2)
    meta.setdefault("case", case)
    meta.setdefault("created_utc", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    meta.setdefault("tool_version", _tool_version())
    if investigator or "investigator" not in meta:
        meta["investigator"] = investigator or ""
    old = meta.get("evidence_inputs") or []
    meta["evidence_inputs"] = old + [p for p in inputs if p not in old]
    if hints is not None or "log_hints" in meta:
        merged = _hints_from_meta(meta).merged(hints or Hints())
        if merged.profiles or merged.timezones or merged.years:
            meta["log_hints"] = {"profiles": merged.profiles, "timezones": merged.timezones,
                                 "years": merged.years}
    the_case.write_meta(meta)
    return the_case.meta_path


_STAGE_PHASE = {"case": "system", "deps": "system", "intake": "identification",
                "hash": "preservation", "pipeline": "examination", "export": "examination", "lead": "analysis",
                "verify": "reporting", "report": "reporting", "verify_evidence": "preservation"}
_ACTOR = "system:dfir"


def _existing_run_ids(path: Path) -> set[str]:
    ids: set[str] = set()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                try:
                    r = json.loads(ln)
                except ValueError:
                    continue
                if isinstance(r, dict) and isinstance(r.get("run_id"), str):
                    ids.add(r["run_id"])
    except OSError:
        pass
    return ids


def _interactive() -> bool:
    try:
        return bool(sys.stdin.isatty())
    except (AttributeError, ValueError):
        return False


def _evidence_bytes(paths: list[Path]) -> int:
    total = 0
    for p in paths:
        try:
            if p.is_dir():
                for root, _dirs, files in os.walk(p):
                    for f in files:
                        try:
                            total += os.path.getsize(os.path.join(root, f))
                        except OSError:
                            pass
            else:
                total += p.stat().st_size
        except OSError:
            pass
    return total


def _fail(msg: str) -> "typer.Exit":
    _say(f"error: {msg}")
    return typer.Exit(2)


@app.command()
def run(
    evidence: list[Path] = typer.Argument(..., help="Evidence files or directories (read-only)."),
    case_dir: Optional[Path] = typer.Option(None, "--case-dir", help="Case folder (created if missing)."),
    case: Optional[str] = typer.Option(None, "--case", help="Case name (folder under --cases-dir)."),
    brief: Optional[Path] = typer.Option(None, "--brief", help="Markdown brief copied into the case."),
    cases_dir: Optional[Path] = typer.Option(None, "--cases-dir", help="Root directory for --case."),
    investigator: Optional[str] = typer.Option(None, "--investigator", help="Investigator name (case.json)."),
    config: Optional[Path] = typer.Option(
        None, "--config", help="Directory with settings.yaml and models.yaml "
                               "(default: the repo's config/, else ./config)."),
    log_hint: Optional[List[str]] = typer.Option(
        None, "--log-hint", help="SUBSTRING=PROFILE: logs whose input-relative path contains "
                                 "SUBSTRING are that profile (repeatable; longest match wins)."),
    log_tz: Optional[List[str]] = typer.Option(
        None, "--log-tz", help="SUBSTRING=TZ: timezone (UTC, +HH:MM or IANA) for naive "
                               "timestamps of matching log sources (repeatable)."),
    log_year: Optional[List[str]] = typer.Option(
        None, "--log-year", help="SUBSTRING=YYYY: year for year-less timestamps of matching "
                                 "log sources (repeatable)."),
    no_prompt: bool = typer.Option(
        False, "--no-prompt", help="Do not ask for a missing model API key (the AI analysis stage "
                                   "is then skipped with a warning)."),
) -> None:
    """Run the whole investigation for EVIDENCE and write <case folder>/07_reports/final/report.md."""
    from dfir import doctor as _doctor
    config = Path(config) if config is not None else _doctor.default_config_dir()
    missing = [p for p in evidence if not p.exists()]
    if missing:
        for p in missing:
            _say(f"error: evidence path not found: {p}")
        raise typer.Exit(2)
    if brief is not None and not brief.is_file():
        _say(f"error: brief file not found: {brief}")
        raise typer.Exit(2)
    try:
        flag_hints = _hint_flags(log_hint, log_tz, log_year, config)
    except ValueError as e:
        raise _fail(str(e))
    try:
        settings = load_settings(config / "settings.yaml")
        brief_text = brief.read_text(encoding="utf-8") if brief is not None else None
    except Exception as e:  # noqa: BLE001
        _say(f"error: {type(e).__name__}: {e}")
        raise typer.Exit(1)

    interactive = _interactive()
    if interactive and not no_prompt:
        _offer_api_key(config)  # before intake: never ask hours into a run
    root = Path(cases_dir) if cases_dir is not None else default_cases_root(settings)
    if case_dir is not None:
        folder = Path(case_dir).expanduser().resolve()
        case = case or folder.name
    elif case is not None:
        try:
            folder = Case.validate_id(root, case)
        except ValueError as e:
            raise _fail(str(e))
    elif interactive:
        case = typer.prompt("Case name", default=evidence[0].stem)
        try:
            Case.validate_id(root, case)
        except ValueError as e:
            raise _fail(str(e))
        folder = Path(typer.prompt("Where should this case be saved?",
                                   default=str(default_case_folder(settings, case)))).expanduser().resolve()
        investigator = investigator or typer.prompt("Investigator (optional)", default="") or None
    else:
        raise _fail("no case folder given \u2014 pass --case-dir")

    check = check_case_folder(folder, list(evidence), repo_root(), _evidence_bytes(list(evidence)))
    errors = list(check.errors)
    for w in check.warnings:
        if interactive:
            if not typer.confirm(f"warning: {w}. Continue?", default=False):
                errors.append(f"declined: {w}")
        elif check.in_repo and w is check.warnings[0]:  # the repo warning is always first
            errors.append(w)
        else:
            _say(f"warning: {w}")
    if errors:
        for e in errors:
            _say(f"error: {e}")
        raise typer.Exit(2)
    try:
        the_case = Case.at(folder)
        the_case.meta()
        # One run per case: taken before anything else is written for this run.
        run_id = new_run_id(_existing_run_ids(the_case.activity_path))
        lock = CaseLock(the_case.dir, run_id)
        lock.acquire()
    except CaseBusy as e:
        raise _fail(str(e))
    except ValueError as e:  # LayoutError, corrupt case.json (JSONDecodeError)
        raise _fail(f"{folder}: {e}")
    except OSError as e:  # permission denied, path too long, ...
        raise _fail(f"cannot create the case folder {folder}: {type(e).__name__}: {e}")
    try:
        _run_locked(lock, the_case, run_id, evidence, case, brief_text, config, settings, investigator,
                    flag_hints)
    finally:
        lock.release()


def _run_locked(lock, the_case, run_id, evidence, case, brief_text, config, settings, investigator,
                flag_hints) -> None:
    folder = the_case.dir
    try:
        # Written now so a folder that already has content is always resumable.
        _write_case_json(the_case, case, evidence, investigator, flag_hints)
    except ValueError as e:
        raise _fail(f"{folder}: {e}")
    except OSError as e:
        raise _fail(f"cannot create the case folder {folder}: {type(e).__name__}: {e}")
    case_investigator = investigator
    custody = Custody(the_case.custody_path)
    limitations: list[str] = []

    def on_log_error(msg: str) -> None:
        print(msg, file=sys.stderr)
        if not any(l.startswith("activity log write failed") for l in limitations):
            limitations.append(msg)  # once per run

    activity = ActivityLog(the_case.dir, run_id, on_error=on_log_error)
    if lock.stale:
        activity.event("system", "stale_lock_taken", _ACTOR, "run", status="done",
                       message=f"took over a stale run lock left by PID {lock.stale.get('pid')}",
                       details={"stale": lock.stale})
    exit_code = 0
    interrupted: str | None = None
    phases: dict[str, Action] = {}
    phase_status: dict[str, str] = {}
    try:
        _execute(evidence, case, brief_text, config, settings, the_case, custody, activity, limitations, phases,
                 case_investigator, phase_status, flag_hints)
    except typer.Exit as e:
        exit_code = e.exit_code
        raise
    except KeyboardInterrupt:
        exit_code, interrupted = 130, "KeyboardInterrupt"
        raise
    except BaseException as e:
        exit_code = 1
        if not isinstance(e, Exception):  # SystemExit / GeneratorExit: stopped, not failed
            interrupted = type(e).__name__
        raise
    finally:
        status = "interrupted" if interrupted else "failed" if exit_code else "done"
        open_phases = list(phases.items())
        for name, act in open_phases:  # a phase left open by an early exit
            act.finish(status, error=interrupted)
            phase_status[name] = status
        if open_phases:  # a clean run already refreshed it at the end of reporting
            _refresh_readme(the_case, activity, phase_status)
        # an aborted run (Ctrl-C, a stage that raised) is anchored too; a run that already anchored
        # at its end is not anchored again (_log_anchor never raises)
        _log_anchor(custody, activity, "reporting" if "reporting" in phase_status else "system")
        activity.event("system", "run_finished", _ACTOR, "run", status=status,
                       error=interrupted, details={"exit_code": exit_code})


def _profiles_dir(config: Path) -> Path:
    """The log profiles folder the settings in ``config`` name (default: ``config/log_profiles``)."""
    try:
        d = load_settings(Path(config) / "settings.yaml").log_profiles_dir
    except Exception:  # noqa: BLE001 - the caller reports an unusable settings file itself
        d = None
    return Path(d) if d else Path(config) / "log_profiles"


def _hint_flags(log_hint, log_tz, log_year, config: Path) -> Hints:
    """``--log-hint/--log-tz/--log-year`` values; raises ValueError (exit 2) on a bad one."""
    profiles = parse_hint_flags(log_hint)
    tzs = {k: check_tz(v) for k, v in parse_hint_flags(log_tz).items()}
    years = {k: check_year(v) for k, v in parse_hint_flags(log_year).items()}
    if profiles:
        known = load_profiles(_profiles_dir(config)).by_name
        for k, v in profiles.items():
            if v not in known:
                raise ValueError(f"--log-hint {k}={v}: unknown log profile {v!r}")
    return Hints(profiles, tzs, years)


def _evidence_roots(the_case: Case, evidence) -> list[Path]:
    """The case's evidence inputs in the order they were first given (input-relative paths of
    log files stay the same when a parent folder is given on a later run), then this run's."""
    roots: list[Path] = []
    try:
        roots = [Path(p) for p in the_case.meta().get("evidence_inputs") or []]
    except Exception:  # noqa: BLE001
        pass
    for p in evidence:
        r = Path(p).resolve()
        if r not in roots:
            roots.append(r)
    return roots


def _execute(evidence, case, brief_text, config, settings, the_case, custody, activity, limitations,
             phases: dict, investigator: str | None = None, phase_status: dict | None = None,
             flag_hints: Hints | None = None) -> None:
    phase_status = phase_status if phase_status is not None else {}

    def begin(phase: str, **kw) -> None:
        phases[phase] = activity.start(phase, "phase_started", _ACTOR, phase, **kw)
        phase_status[phase] = "running"

    def end(phase: str, status: str = "done", **kw) -> None:
        act = phases.pop(phase, None)
        if act is not None:
            act.finish(status, **kw)
            phase_status[phase] = status
            _refresh_readme(the_case, activity, phase_status)

    failed_stages: set[str] = set()

    def stage(name: str, fn: Callable[[], object], default=None):
        _say(f"[{name}] start")
        try:
            out = fn()
        except Exception as e:  # noqa: BLE001
            msg = f"stage {name} failed: {type(e).__name__}: {e}"
            _say(f"[{name}] FAILED: {type(e).__name__}: {e}")
            limitations.append(msg)
            failed_stages.add(name)
            seq = activity.event(_STAGE_PHASE.get(name, "system"), "stage_failed", _ACTOR, name,
                                 status="failed", error=f"{type(e).__name__}: {e}")
            try:
                custody.record("stage_failed", args=[name, f"{type(e).__name__}: {e}"], activity_seq=seq)
            except Exception:  # noqa: BLE001
                pass
            return default
        return out

    def open_case() -> None:
        if brief_text is not None:
            the_case.set_brief(brief_text)
        outs = [describe_file(the_case.brief_path, "md")] if brief_text is not None else []
        try:
            outs.append(describe_file(_write_case_json(the_case, case, evidence, investigator, flag_hints), "json"))
        except Exception as e:  # noqa: BLE001
            limitations.append(f"case.json not written: {type(e).__name__}: {e}")
        seq = activity.event(
            "system", "case_opened", _ACTOR, "case_opened", message=f"case {case}",
            inputs=[{"path": str(p)} for p in evidence], outputs=outs)
        custody.record("case_opened", tool="dfir", args=[case, *(str(p) for p in evidence)],
                       outputs=[str(the_case.brief_path)] if brief_text is not None else [],
                       activity_seq=seq)
        activity.event("system", "run_started", _ACTOR, "run", message=f"run {activity.run_id}",
                       details={"case": case, "evidence": [str(p) for p in evidence]})
        _say(f"[case] {the_case.dir}")

    stage("case", open_case)
    model_creds_ok = _model_credentials_ok(config, activity)  # up front, not hours later at the lead

    def check_deps() -> None:
        # registry tools and .NET are not run dependencies: a missing one falls back to Dissect
        core = [d for d in deps.REGISTRY if not deps.is_registry_dependency(d.name)]
        required = {d.name: d.required for d in core}
        for c in fix_missing(settings, core):
            if deps.is_registry_dependency(c.name):
                continue
            if not c.ok:
                _say(f"[deps] {c.name}: FAIL {c.detail}")
                if required.get(c.name, True):
                    limitations.append(f"missing dependency {c.name}: {c.detail}")
        fallback = deps.missing_pipeline_tools(settings)
        if fallback:
            _say(f"[deps] not installed or not runnable, falling back to Dissect / other parsers: "
                 f"{', '.join(fallback)} (dfir doctor shows why)")

    stage("deps", check_deps)

    def log_setup() -> tuple:
        """Profiles and hints (config/log_hints.yaml, then the command-line flags on top)."""
        profiles = load_profiles(settings.log_profiles_dir)
        for err in profiles.errors:
            limitations.append(f"log profile not loaded: {err}")
        hints, errors = load_log_hints(Path(config) / "log_hints.yaml")
        for err in errors:
            limitations.append(f"log hint ignored: {err}")
        for k, v in list(hints.profiles.items()):
            if v not in profiles.by_name:
                limitations.append(f"log hint ignored: log_hints.yaml: profiles.{k}: "
                                   f"unknown log profile {v!r}")
                del hints.profiles[k]
        try:  # flags of earlier runs stay in force (case.json), this run's flags win
            saved = _hints_from_meta(the_case.meta())
        except Exception:  # noqa: BLE001
            saved = Hints()
        return profiles, hints.merged(saved).merged(flag_hints or Hints())

    def intake() -> Manifest:
        existing = Manifest.load(the_case.manifest_path) if the_case.manifest_path.exists() else None
        manifest = build_manifest(list(evidence), existing=existing)
        profiles, hints = log_setup()
        roots = _evidence_roots(the_case, evidence)
        merged: list = []
        reasons: dict[str, str] = {}  # evidence id -> why its rows are stale (an analyst answer)

        def apply_answers_now() -> None:
            """Answers recorded since the last run: applied to the items, which are then changed
            once (their steps forgotten, rows deleted, parsed again)."""
            try:
                applied = qmod.apply_answers(the_case, manifest, settings, profiles)
            except Exception as e:  # noqa: BLE001
                limitations.append(f"analyst answers not applied: {type(e).__name__}: {e}")
                return
            for msg in applied.errors:
                if msg not in limitations:
                    limitations.append(msg)
            for a in applied:
                reasons[a.evidence_id] = a.reason
                if a.evidence_id not in manifest.changed:
                    manifest.changed.append(a.evidence_id)
            _log_answers_applied(activity, custody, applied)

        def group_logs() -> None:
            """Fold per-file log items into stable log sources (never loses the intake)."""
            try:
                res = apply_log_sources(manifest, roots, profiles, hints, existing,
                                        max_json_array_bytes=settings.log_json_array_max_bytes)
            except Exception as e:  # noqa: BLE001
                limitations.append(f"log source grouping failed: {type(e).__name__}: {e}")
                return
            merged.extend(res.merged)
            for lim in res.limitations:
                if lim not in limitations:
                    limitations.append(lim)

        group_logs()
        for it in manifest.items:
            if (it.kind in DISK_KINDS and it.status not in ("unsupported", "encrypted", "missing")
                    and not it.encrypted):
                if not needs_probe(it):
                    note_gave_up(it)  # failed twice before: not retried, said so in the notes
                    continue
                res = probe_disk(it, settings.probe_timeout_s)
                record_probe(it, res)
                activity.event("identification", "step_finished", "tool:dissect.target", "probe",
                               evidence_id=it.evidence_id, tool="dissect.target",
                               status="failed" if res.error else "done", error=res.error,
                               inputs=[{"path": str(it.path), "evidence_id": it.evidence_id}],
                               details={"host": res.host, "os": res.os, "error": res.error,
                                        "filesystems": res.filesystems},
                               message=f"probe {it.path.name}: " + (res.error or f"{res.host} / {res.os}"))
        for it in manifest.items:  # after the probe, before the playbooks run: one OS, one route
            if apply_os_routing(it):
                activity.event("identification", "step_finished", "system:intake", "os_routing",
                               evidence_id=it.evidence_id, status="done",
                               message=f"{it.path.name}: OS {it.os}: "
                               + (f"routed to {it.playbook}" if it.playbook else "no playbook yet"),
                               details={"os": it.os, "status": it.status})
        assign_labels(manifest)
        for it in manifest.items:  # matched by content this run (a note exists only on that run)
            if it.moved_from and any(n.startswith("moved from ") for n in it.notes):
                mv_seq = activity.event(  # a custody fact, no file written: not artifact_written
                    "identification", "custody_event", "system:intake", "evidence_moved",
                    evidence_id=it.evidence_id, status="done",
                    message=f"{it.label or it.evidence_id}: moved from {it.moved_from} to {it.path}",
                    details={"moved_from": it.moved_from, "path": str(it.path)})
                custody.record("evidence_moved", tool="dfir", args=[it.evidence_id, it.path.name],
                               evidence_id=it.evidence_id, outputs=[f"from:{it.moved_from}",
                                                                    f"to:{it.path}"],
                               input_sha256=it.sha256 or "", sha256=it.sha256, md5=it.md5,
                               activity_seq=mv_seq)
        handled: set[str] = set()

        def reset_changed() -> None:
            """Forget the steps and delete the rows of changed evidence (once per run)."""
            todo = [e for e in manifest.changed if e not in handled]
            if not todo:
                return
            handled.update(todo)
            con = open_store(the_case.db_path)
            try:
                for eid in todo:
                    it = manifest.get(eid)
                    chg_seq = activity.event(
                        "preservation", "artifact_written", "system:intake", "evidence_changed",
                        evidence_id=eid, status="done",
                        message=(f"{it.path.name}: {reasons[eid]}" if eid in reasons
                                 else f"{it.path.name} changed since last run"),
                        details={"new_size": it.size, "mtime_ns": it.mtime_ns})
                    custody.record("evidence_changed", tool="dfir", args=[eid, it.path.name],
                                   evidence_id=eid,
                                   outputs=[f"size:{it.size}", f"mtime_ns:{it.mtime_ns}"],
                                   activity_seq=chg_seq)
                    notes = forget_evidence(the_case, eid, it.label)
                    delete_evidence_rows(con, eid)
                    for n in notes:
                        limitations.append(n)
                        _say(f"[intake] warning: {n}")
                    activity.event("preservation", "artifact_written", "system:intake", "stale_removed",
                                   evidence_id=eid, status="failed" if notes else "done",
                                   message=f"derived files of {it.path.name} cleared",
                                   details={"label": it.label, "notes": notes})
                    _say(f"[intake] {eid} {it.path.name} "
                         + (f"{reasons[eid]}: parsing again" if eid in reasons
                            else "changed since last run: re-hashing and re-parsing"))
            finally:
                con.close()

        def merge_plan_d_items() -> None:
            """A Plan D item (one per log file) now folded into a source: its rows and derived
            files go, so the source's parse is the only copy (once: it stays 'merged')."""
            todo = [m for m in merged if m.evidence_id not in handled]
            if not todo:
                return
            con = open_store(the_case.db_path)
            try:
                for it in todo:
                    handled.add(it.evidence_id)
                    into = next((n for n in it.notes if n.startswith("merged into ")), "merged")
                    seq = activity.event("identification", "artifact_written", "system:intake",
                                         "evidence_merged", evidence_id=it.evidence_id, status="done",
                                         message=f"{it.path.name} {into}",
                                         details={"label": it.label, "note": into})
                    custody.record("evidence_merged", tool="dfir", args=[it.evidence_id, it.path.name],
                                   evidence_id=it.evidence_id, outputs=[into], activity_seq=seq)
                    for n in forget_evidence(the_case, it.evidence_id, it.label):
                        limitations.append(n)
                    delete_evidence_rows(con, it.evidence_id)
                    _say(f"[intake] {it.evidence_id} {it.path.name} {into}")
            finally:
                con.close()

        def raise_now() -> None:
            """Open questions for what the intake could not settle (non-blocking)."""
            try:
                new = qmod.raise_questions(the_case, manifest, settings, profiles)
                md = qmod.write_questions_md(the_case)
                state = qmod.load_state(the_case)
            except Exception as e:  # noqa: BLE001
                limitations.append(f"questions not written: {type(e).__name__}: {e}")
                return
            outs = [f for f in (md, describe_file(qmod.state_path(the_case), "json")) if f is not None]
            for f in outs:
                f.point_in_time = True
            opened = [q for q in state["questions"]
                      if q.get("status") == "open" and q.get("kind") != "summary"]
            activity.event("identification", "artifact_written", "system:questions", "questions",
                           outputs=outs, message=f"{len(new)} new question(s), {len(opened)} open",
                           details={"point_in_time": True, "new": [q["id"] for q in new],
                                    "open": [q["id"] for q in opened]})
            if opened:
                _say(f"[questions] {len(opened)} open question(s) - see QUESTIONS.md; answer with "
                     "`dfir answer --case-dir <case> <ID> <answer>`")
                for q in opened:
                    if not q.get("rolled_up"):
                        _say(f"[questions] {q['id']}: {str(q.get('text') or '')[:200]}")

        apply_answers_now()
        reset_changed()  # before the save: the new size/mtime must not outlive a failed reset
        merge_plan_d_items()
        secrets: dict[str, str] = {}
        try:
            secrets = qmod.load_secrets(the_case)
        except Exception as e:  # noqa: BLE001
            limitations.append(f"archive password answers not read: {type(e).__name__}")
        try:
            stale_children = expand_archives(manifest, the_case, settings, activity, limitations,
                                             passwords=secrets)
            if stale_children:
                con = open_store(the_case.db_path)
                try:
                    for ch in stale_children:
                        forget_evidence(the_case, ch.evidence_id, ch.label)
                        delete_evidence_rows(con, ch.evidence_id)
                        handled.add(ch.evidence_id)
                finally:
                    con.close()
            group_logs()  # files unpacked from archives
            assign_labels(manifest)
        except Exception as e:  # noqa: BLE001  unpacking never loses the intake
            limitations.append(qmod.redact(f"archive unpacking failed: {type(e).__name__}: {e}",
                                           secrets.values()))
        if secrets:  # used once: the files go, the password stays out of every note and log
            for x in manifest.items:
                x.notes = [qmod.redact(n, secrets.values()) for n in x.notes]
            limitations[:] = [qmod.redact(l, secrets.values()) for l in limitations]
            _log_answers_applied(activity, custody, qmod.consume_secrets(the_case))
        apply_answers_now()
        reset_changed()
        merge_plan_d_items()
        raise_now()
        try:  # FTK / ewfacquire logs and FTK listings -> their images (copied into 01_evidence/acquisition)
            attach_acquisition(manifest)
            copy_acquisition_files(the_case, manifest, activity, limitations)
        except Exception as e:  # noqa: BLE001
            limitations.append(f"acquisition files not attached: {type(e).__name__}: {e}")
        manifest.save(the_case.manifest_path)
        try:  # only now: a crash before the save leaves the answers unapplied, and they are redone
            qmod.mark_applied(the_case, manifest)
        except Exception as e:  # noqa: BLE001
            limitations.append(f"answers not marked applied: {type(e).__name__}: {e}")
        _write_register(the_case, manifest, activity, "identification", limitations)
        man_seq = activity.event("identification", "artifact_written", "system:intake", "manifest",
                                 outputs=[describe_file(the_case.manifest_path, "json")],
                                 message="evidence manifest saved")
        for it in manifest.items:
            reason = "; ".join(it.notes) or it.status
            details = {"kind": it.kind, "encrypted": it.encrypted, "notes": list(it.notes),
                       "playbook": it.playbook, "status": it.status, "size": it.size,
                       "segments": [s.name for s in it.segments]}
            hint = getattr(it, "os_hint", None)
            if hint:
                details["os_hint"] = hint
            inputs = [{"path": str(it.path), "evidence_id": it.evidence_id}]
            message = f"{it.path.name} → {it.kind} → {it.playbook or reason}"
            if it.source_key:  # identification scores per source: winner, score, runner-up
                details.update(source_key=it.source_key, log_type=it.log_type,
                               log_status=it.log_status, log_score=it.log_score,
                               log_runner_up=it.log_runner_up,
                               log_runner_up_score=it.log_runner_up_score, log_tz=it.log_tz,
                               log_year=it.log_year, host=it.host, members=len(it.members))
                # (capped: every member is listed in 01_evidence/log_sources/<label>_files.csv)
                inputs = [{"path": str(m), "evidence_id": it.evidence_id} for m in it.members[:500]]
                message = (f"{it.label or it.evidence_id}: {len(it.members)} file(s) → {it.log_type} "
                           f"({it.log_status}, {(it.log_score or 0):.2f})"
                           + (f", runner-up {it.log_runner_up} ({(it.log_runner_up_score or 0):.2f})"
                              if it.log_runner_up else "") + f" → {it.playbook}")
            activity.event("identification", "step_finished", "system:intake", "identify",
                           evidence_id=it.evidence_id, inputs=inputs, details=details,
                           message=message)
        end("identification", details={
            "items": len(manifest.items),
            "routed": sum(1 for i in manifest.items if i.playbook is not None),
            "unsupported": sum(1 for i in manifest.items if i.status == "unsupported"),
            "encrypted": sum(1 for i in manifest.items if i.encrypted or i.status == "encrypted")})
        custody.record("intake", tool="dfir", args=[str(p) for p in evidence],
                       outputs=[str(the_case.manifest_path)], activity_seq=man_seq)
        for it in manifest.items:
            _say(f"[intake] {it.evidence_id} {it.path.name} {it.kind} {it.status}"
                 + (f" -> {it.playbook}" if it.playbook else ""))
        return manifest

    begin("identification")
    manifest: Manifest = stage("intake", intake, default=None) or Manifest([])
    end("identification", "failed" if "intake" in failed_stages else "done")  # no-op once finished

    def hash_unplaybooked() -> None:
        """Spec 5.2: every item is hashed at intake. Playbook items get the pipeline's parallel
        hash step instead (no double-hashing of large images)."""
        changed = False
        for it in manifest.items:
            if (it.playbook is not None or it.sha256 is not None
                    or it.status in ("merged", "missing")):
                continue  # a merged file is hashed as a member of its log source
            files = [it.path, *it.segments]
            act = activity.start("preservation", "step_started", "tool:dfir-hash", "hash",
                                 evidence_id=it.evidence_id, tool="dfir-hash", tool_version="1",
                                 inputs=[{"path": str(f), "evidence_id": it.evidence_id} for f in files],
                                 message=f"hash {it.path.name}")
            try:
                sha256, md5 = hash_files(files)
            except Exception as e:  # noqa: BLE001
                msg = f"hash {it.evidence_id} ({it.path.name}) failed: {type(e).__name__}: {e}"
                _say(f"[hash] {msg}")
                limitations.append(msg)
                act.finish("failed", error=f"{type(e).__name__}: {e}")
                continue
            except BaseException as e:  # Ctrl-C: every start gets a finish
                act.finish("interrupted", error=type(e).__name__)
                raise
            hash_seq = act.finish("done", details={"bytes": it.size, "sha256": sha256, "md5": md5,
                                                   "segments": len(files)})
            it.sha256, it.md5 = sha256, md5
            changed = True
            custody.record("hash", tool="dfir-hash", tool_version="1", args=[it.path.name],
                           input_sha256=sha256, outputs=[f"sha256:{sha256}", f"md5:{md5}"],
                           evidence_id=it.evidence_id, sha256=sha256, md5=md5,
                           command=["dfir-hash", "sha256+md5", str(it.path),
                                    *(str(s) for s in it.segments)],
                           activity_seq=hash_seq)
            _say(f"[hash] {it.evidence_id} {it.path.name} sha256={sha256}")
        if changed:
            manifest.save(the_case.manifest_path)
            activity.event("preservation", "artifact_written", "system:intake", "manifest",
                           outputs=[describe_file(the_case.manifest_path, "json")],
                           message="manifest updated with intake hashes")
            _write_register(the_case, manifest, activity, "preservation", limitations)

    begin("preservation")  # stays open: the pipeline's hash steps log under it too
    stage("hash", hash_unplaybooked)

    def pipeline() -> list[StepRecord]:
        con = open_store(the_case.db_path)
        try:
            def on_applied(applied) -> None:
                for a in applied:
                    _say(f"[questions] {a.evidence_id}: {a.reason}: parsing again in this run")
                _log_answers_applied(activity, custody, applied)

            def on_error(msg: str) -> None:
                _say(f"[questions] {msg}")
                if msg not in limitations:
                    limitations.append(msg)
                activity.event("identification", "stage_failed", "system:questions", "answer",
                               status="failed", error=msg)

            watcher = qmod.AnswerWatcher(the_case, manifest, settings, on_applied=on_applied,
                                         on_error=on_error)
            records = run_pipeline(the_case, manifest, settings, con, activity=activity,
                                   answers=watcher)
        finally:
            con.close()
        for r in records:
            _say(f"[pipeline] {r.evidence_id} {r.step_id} {r.status}"
                 + (f" ({'; '.join(r.notes)})" if r.notes and r.status != "done" else ""))
        return records

    begin("examination")
    records: list[StepRecord] = stage("pipeline", pipeline, default=None) or []
    for lim in acquisition_limitations(manifest):  # image content vs the hashes in its acquisition log
        if lim not in limitations:
            limitations.append(lim)

    try:  # antivirus often removes a file a little after its step ended: look again before exporting
        for lim in recheck_outputs(records, activity, case=the_case):  # (marks the step to run again)
            if lim not in limitations:
                limitations.append(lim)
                _say(f"[pipeline] warning: {lim}")
    except Exception as e:  # noqa: BLE001
        _say(f"[pipeline] output re-check failed: {type(e).__name__}: {e}")

    def export() -> None:
        """03_parsed / 04_detections / 05_timeline CSVs, written with the loader-type connection."""
        written: list = []

        def declarer(name: str):  # per file, as each is committed: a later failure leaves none undeclared
            def declare(f) -> None:
                written.append(f)
                activity.event("examination", "artifact_written", "system:export", name,
                               outputs=[f], message=f"{name}: {f.file}")
            return declare

        con = open_store(the_case.db_path)
        try:
            parsed = export_parsed(con, the_case, manifest, settings, on_file=declarer("parsed"))
            declarer("parsed_index")(write_parsed_index(the_case, parsed))  # also when empty
            export_detections(con, the_case, manifest, on_file=declarer("detections"))
            export_timeline(con, the_case, manifest, on_file=declarer("timeline"))
        finally:
            con.close()
        removed = prune_stale_exports(the_case, written)  # only after every export succeeded
        if removed:
            activity.event("examination", "artifact_written", "system:export", "stale_removed",
                           message=f"{len(removed)} stale export file(s) removed",
                           details={"removed": removed})
            for r in removed:
                if "(not removed:" in r:
                    limitations.append(f"stale export file left in place: {r}")

    stage("export", export)
    end("examination", "failed" if failed_stages & {"pipeline", "export"} else "done",
        details={"steps": len(records)})
    end("preservation", "failed" if "hash" in failed_stages else "done")

    try:  # make sure the schema exists even if the pipeline stage failed early
        open_store(the_case.db_path).close()
        con = open_agent_store(the_case.db_path, settings.agent_db_memory_limit,
                               settings.agent_db_threads)
    except Exception as e:  # noqa: BLE001
        _say(f"error: cannot open case store: {type(e).__name__}: {e}")
        _log_db(the_case, activity, phases)
        raise typer.Exit(1)
    try:
        def lead() -> AgentResult:
            n = con.execute("SELECT count(*) FROM events").fetchone()[0]
            if not n:
                return AgentResult("skipped", "", 0, "no data loaded")
            fp = _data_fingerprint(con, records, the_case.brief())
            team_mode = settings.agent_mode == "team"
            state_name = "team" if team_mode else "lead"
            prev = the_case.load_state(state_name)
            if prev.get("status") == "done" and prev.get("fingerprint") == fp:
                return AgentResult("skipped", prev.get("final_text", ""), 0,
                                   "lead skipped: no new data since last run")
            if not model_creds_ok:  # a call bound to fail is not tried (no state saved: re-run later)
                return AgentResult("skipped", "", 0, model_credentials.NO_CREDENTIALS)
            rnd = 1 + (con.execute("SELECT coalesce(max(round), 0) FROM findings").fetchone()[0] or 0)
            if team_mode:
                from dfir.team import orchestrator
                from dfir.team.models import RouterModels
                res = orchestrator.run_team(the_case, manifest, records, con, RouterModels(make_router(config)),
                                            settings, round=rnd, activity=activity,
                                            lessons_dir=Path(config) / "lessons")
            else:
                res = run_lead(the_case, manifest, records, con, make_router(config), settings, round=rnd,
                               activity=activity)
            if res.status == "model_error":  # a rejected key is said plainly, not as the raw exception
                res.error = model_credentials.explain_model_error(res.error)
            the_case.save_state(state_name, {"status": res.status, "fingerprint": fp, "round": rnd,
                                             "final_text": res.final_text})
            return res

        begin("analysis")
        lead_res: AgentResult = stage("lead", lead, default=None) or AgentResult(
            "failed", "", 0, "lead stage raised (see limitations)")
        end("analysis", "failed" if "lead" in failed_stages else "done",
            message=f"lead {lead_res.status}")
        _say(f"[lead] {lead_res.status} after {lead_res.steps} step(s)"
             + (f": {lead_res.error}" if lead_res.error else ""))

        begin("reporting")
        summary = stage("verify", lambda: verify_findings(con, activity))
        if summary is not None:
            _say(f"[verify] {summary.verified} verified, {summary.rejected} rejected")

        reverify_results: list = []

        def bind_inputs(results) -> None:
            """Bind parse steps recorded without their input hash to it: only items whose end-of-run
            re-hash matched (``results``), or the manifest hash when re-verification is off (each
            custody record says which)."""
            try:
                verified = None if results is None else {r.evidence_id: r.result for r in results}
                bound = bind_step_inputs(custody, manifest, verified=verified)
                if bound:  # a custody fact, no file written: not artifact_written
                    activity.event("preservation", "custody_event", _ACTOR, "step_input_bound",
                                   message=f"{bound} step input hash(es) bound in custody",
                                   details={"bound": bound,
                                            "from": "manifest" if results is None else "reverified"})
            except Exception as e:  # noqa: BLE001
                limitations.append(f"step input hashes not bound: {type(e).__name__}: {e}")

        def verify_evidence() -> None:
            """End of run: re-hash all evidence (read-only) and compare with the intake hashes (a
            mismatch is a limitation), then bind every parse step to its verified input hash."""
            if getattr(settings, "reverify_evidence", "auto") == "off":
                activity.event("preservation", "step_finished", _ACTOR, "verify_evidence",
                               status="skipped",
                               message="evidence re-verification skipped: reverify_evidence: off",
                               details={"reason": "reverify_evidence: off"})
                _say("[verify_evidence] skipped (reverify_evidence: off)")
                bind_inputs(None)
                return
            act = activity.start("preservation", "step_started", _ACTOR, "verify_evidence",
                                 tool="dfir-hash", tool_version="1",
                                 inputs=[{"path": str(i.path), "evidence_id": i.evidence_id}
                                         for i in manifest.items if i.status != "merged"],
                                 message="re-hash evidence and compare with the intake hashes")
            try:
                results = reverify_manifest(manifest)
                reverify_results.extend(results)
            except BaseException as e:  # Ctrl-C: every start gets a finish
                act.finish("interrupted", error=type(e).__name__)
                raise
            bad = [r for r in results if r.result in ("mismatch", "unreadable")]
            seq = act.finish("failed" if bad else "done", details={
                "checked": len(results), "mismatch": sum(r.result == "mismatch" for r in results),
                "unreadable": sum(r.result == "unreadable" for r in results),
                "not_hashed": sum(r.result == "not hashed at intake" for r in results)})
            for r in results:
                try:
                    custody.record("evidence_reverified", tool="dfir-hash", tool_version="1",
                                   args=[r.name], input_sha256=r.found_sha256,
                                   outputs=[f"result:{r.result}"], evidence_id=r.evidence_id,
                                   result=r.result, expected_sha256=r.expected_sha256,
                                   expected_md5=r.expected_md5, found_sha256=r.found_sha256,
                                   found_md5=r.found_md5, error=r.error, activity_seq=seq)
                except Exception:  # noqa: BLE001
                    pass
                if r.result == "mismatch":
                    limitations.append(
                        f"Evidence {r.evidence_id} ({r.name}) changed during the run: its hash at the "
                        f"end (sha256 {r.found_sha256}) differs from the intake hash "
                        f"({r.expected_sha256}); results may not describe the original evidence.")
                elif r.result == "unreadable":
                    limitations.append(f"Evidence {r.evidence_id} ({r.name}) could not be re-read at the "
                                       f"end of the run: {r.error}")
                _say(f"[verify_evidence] {r.evidence_id} {r.name} {r.result}")
            bind_inputs(results)

        stage("verify_evidence", verify_evidence)
        integrity: list[str] = []
        try:  # commitment to the custody chain as of the report; the final anchor follows the run
            a_sha, a_len = anchor_state(custody.path)
            integrity = [
                f"- Custody log SHA-256 at report time: `{a_sha}` ({a_len} bytes).",
                "- The final anchor (after the report's own custody record) is the `custody_anchor` "
                "event in `logs/activity.jsonl`; check with `dfir verify-custody --case-dir <case>`."]
        except Exception as e:  # noqa: BLE001
            limitations.append(f"custody anchor not computed: {type(e).__name__}: {e}")
        if reverify_results:
            tally: dict[str, int] = {}
            for r in reverify_results:
                tally[r.result] = tally.get(r.result, 0) + 1
            integrity.append("- Evidence re-hashed at the end of the run: "
                             + ", ".join(f"{n} {k}" for k, n in sorted(tally.items())) + ".")
        elif getattr(settings, "reverify_evidence", "auto") == "off":
            integrity.append("- Evidence re-verification was off (reverify_evidence: off).")

        _say("[report] start")
        report_seqs: dict = {}
        try:
            paths = write_report(the_case, manifest, records, lead_res, con, extra_limitations=limitations,
                                 activity=activity, seqs=report_seqs, integrity=integrity)
        except Exception as e:  # noqa: BLE001
            _say(f"[report] FAILED: {type(e).__name__}: {e}")
            activity.event("reporting", "stage_failed", _ACTOR, "report", status="failed",
                           error=f"{type(e).__name__}: {e}")
            _log_anchor(custody, activity)
            raise typer.Exit(1)
    finally:
        try:
            con.close()
        finally:
            _log_db(the_case, activity, phases)  # final DB state, also when lead/verify/report failed

    report_md = next((p for p in paths if p.suffix == ".md"), None)
    if report_md is None:
        _say("[report] FAILED: report.md could not be written")
        raise typer.Exit(1)
    try:
        custody.record("report", tool="dfir", outputs=[str(p) for p in paths],
                       activity_seq=report_seqs.get(report_md))
    except Exception:  # noqa: BLE001
        pass
    _write_register(the_case, manifest, activity, "reporting", limitations)  # final hashes/status
    _log_anchor(custody, activity)  # last custody write of the run: nothing below touches custody
    _write_activity_exports(the_case, activity)
    end("reporting")
    _log_inventory(the_case, activity)
    typer.echo(str(report_md.resolve()))


def _log_anchor(custody: Custody, activity: ActivityLog, phase: str = "reporting") -> None:
    """Record the custody anchor (sha256 + byte length of the whole custody file) in the activity
    log. It lives outside the custody file, so tampering with even its last line shows. Never raises;
    never writes the same custody state twice for one activity log (a run that already anchored
    is not anchored again on its way out)."""
    try:
        sha, n = anchor_state(custody.path)
        if getattr(activity, "_dfir_anchored", None) == (sha, n):
            return
        activity.event(phase, "custody_anchor", _ACTOR, "custody_anchor",
                       message=f"custody anchor sha256 {sha} over {n} bytes",
                       details={"sha256": sha, "bytes": n, "path": str(custody.path)})
        activity._dfir_anchored = (sha, n)
    except Exception:  # noqa: BLE001
        pass


def _last_anchor(case_dir: Path) -> dict | None:
    last = None
    for r in read_activity(case_dir):
        d = r.get("details")
        if r.get("action") == "custody_anchor" and isinstance(d, dict) and d.get("sha256"):
            last = d
    return last


@app.command("verify-custody")
def verify_custody_cmd(
    case_dir: Path = typer.Option(..., "--case-dir", help="The case folder."),
) -> None:
    """Check a case's custody log: its hash chain, and the whole file against the last end-of-run
    anchor in logs/activity.jsonl. Read-only; exit 1 if anything fails."""
    folder = Path(case_dir).expanduser().resolve()
    path = folder / "01_evidence" / "custody.log"
    if not (folder / "case.json").is_file():
        raise _fail(f"{folder} is not a case folder (no case.json)")
    chk = verify_custody(path)
    typer.echo(f"ok: {chk.ok}")
    typer.echo(f"chained: {chk.chained}")
    typer.echo(f"first_bad_line: {chk.first_bad_line}")
    typer.echo(f"lines: {chk.lines} ({chk.reason})")
    for ln, why in chk.problems:
        typer.echo(f"problem: line {ln}: {why}")
    if chk.problems_total > len(chk.problems):
        typer.echo(f"problem: ... and {chk.problems_total - len(chk.problems)} more")
    failed = not chk.ok
    a = _last_anchor(folder)
    if a is None:
        typer.echo("anchor: no anchor recorded (case predates the custody anchor, or the run did not finish)")
    else:
        res = check_anchor(path, str(a["sha256"]), int(a.get("bytes") or 0))
        if res.status == "match":
            typer.echo(f"anchor: match ({a.get('bytes')} bytes)")
            if res.lines_after:
                typer.echo(f"anchor: {res.lines_after} line(s) after last anchor (not covered by it)")
        else:
            failed = True
            typer.echo(f"anchor: {'MISMATCH' if res.status == 'mismatch' else 'TRUNCATED'} - {res.detail}")
    raise typer.Exit(1 if failed else 0)


def _log_answers_applied(activity, custody, applied) -> None:
    """Activity and custody records for answers just applied: one per answered question (actor
    ``analyst``; the text of an archive answer is never logged) and one per item whose rows are
    now stale. Never raises."""
    for q in getattr(applied, "questions", []):
        try:
            shown = "[password given: not stored]" if q.get("kind") == "archive" else q.get("answer")
            seq = activity.event("identification", "answer_recorded", "analyst", "answer",
                                 evidence_id=q.get("evidence_id"),
                                 message=f"{q.get('id')} ({q.get('kind')}) answered",
                                 details={"question": q.get("id"), "kind": q.get("kind"),
                                          "answer": shown, "answered_utc": q.get("answered_utc")})
            custody.record("answer_applied", tool="dfir", args=[q.get("id"), q.get("kind"), str(shown)],
                           evidence_id=q.get("evidence_id"), activity_seq=seq)
        except Exception:  # noqa: BLE001
            pass
    for a in applied:
        try:
            activity.event("identification", "artifact_written", "system:questions", "answer_applied",
                           evidence_id=a.evidence_id, message=f"{a.evidence_id}: {a.reason}",
                           details={"reason": a.reason})
        except Exception:  # noqa: BLE001
            pass


def _refresh_readme(the_case: Case, activity: ActivityLog, phase_status: dict) -> None:
    """Rewrite CASE_README.md and declare it (point-in-time: it is rewritten). Never raises."""
    try:
        manifest = Manifest.load(the_case.manifest_path) if the_case.manifest_path.is_file() else Manifest([])
        out = write_case_readme(the_case, manifest, phase_status)
        if out is None:
            return
        out.point_in_time = True
        activity.event("system", "artifact_written", "system:readme", "case_readme", outputs=[out],
                       message="CASE_README.md refreshed",
                       details={"point_in_time": True,
                                "note": "rewritten after every phase; size/sha256 describe it as of "
                                        "this record"})
    except Exception:  # noqa: BLE001
        pass


def _write_register(the_case: Case, manifest: Manifest, activity: ActivityLog, phase: str,
                    limitations: list[str]) -> None:
    """Rewrite 01_evidence/evidence_register.csv and declare it. Never raises."""
    try:
        out = write_register(the_case, manifest)
        out.point_in_time = True  # rewritten up to three times per run
        activity.event(phase, "artifact_written", "system:intake", "evidence_register",
                       outputs=[out], message="evidence register written",
                       details={"point_in_time": True, "note": "rewritten as intake/hash results arrive"})
        lists = write_member_lists(the_case, manifest)
        for f in lists:
            f.point_in_time = True
        if lists:
            activity.event(phase, "artifact_written", "system:intake", "log_source_files",
                           outputs=lists, message=f"{len(lists)} log source file list(s) written",
                           details={"point_in_time": True,
                                    "note": "rewritten with the register (member hashes arrive "
                                            "with the hash step)"})
    except Exception as e:  # noqa: BLE001
        msg = f"evidence register not written: {type(e).__name__}: {e}"
        _say(f"[register] {msg}")
        if msg not in limitations:
            limitations.append(msg)


def _log_db(the_case: Case, activity: ActivityLog, phases: dict) -> None:
    """Declare case.duckdb once every connection is closed (an open DB can't be hashed on
    Windows, and lead/verify write to it after the pipeline). Logged under reporting while
    that phase is open, else under system (an early exit: no orphan reporting record)."""
    if the_case.db_path.exists():
        activity.event("reporting" if "reporting" in phases else "system", "artifact_written",
                       "system:store", "db", outputs=[describe_file(the_case.db_path, "duckdb")])


def _write_activity_exports(the_case: Case, activity: ActivityLog) -> None:
    """Reporting-phase tail: declare state files, write the three activity exports and declare
    every log file. Never raises (logging must not abort a run)."""
    state = sorted(p for p in the_case.state_dir.glob("*.json") if p.is_file())
    if state:
        activity.event("reporting", "artifact_written", _ACTOR, "state",
                       outputs=[describe_file(p, "json") for p in state], message="case state files")
    rdir = the_case.report_dir
    exports = [("activity_log.csv", "csv", export_csv), ("activity_log.md", "md", export_md),
               ("phase_logs.zip", "zip", zip_phase_logs)]  # zip last: it holds the other two's records
    for name, fmt, fn in exports:
        out = rdir / name
        try:
            n = fn(the_case.dir, out)
        except Exception as e:  # noqa: BLE001
            _say(f"[report] {name} FAILED: {type(e).__name__}: {e}")
            activity.event("reporting", "stage_failed", _ACTOR, "export", status="failed",
                           error=f"{name}: {type(e).__name__}: {e}")
            continue
        f = describe_file(out, fmt, rows=n if isinstance(n, int) else None)
        f.point_in_time = True
        activity.event("reporting", "artifact_written", "system:report", "export", outputs=[f],
                       details={"point_in_time": True,
                                "note": "snapshot of the activity log as of this record; the log "
                                        "continues after it"})
    try:
        logs: list = []
        for ph, d in PHASE_DIRS.items():
            pdir = the_case.logs_dir / d
            for name, fmt in (("phase.log", "text"), ("phase.jsonl", "jsonl")):
                if (pdir / name).is_file():
                    f = describe_file(pdir / name, fmt)
                    f.point_in_time = ph == "reporting"  # this record itself is appended to it
                    logs.append(f)
        for sub in ("3-examination/tools", "4-analysis/agents"):
            logs += [describe_file(p, "text") for p in sorted((the_case.logs_dir / sub).glob("*.log"))
                     if p.is_file()]
        if the_case.custody_path.is_file():
            f = describe_file(the_case.custody_path, "jsonl")
            f.point_in_time = True
            logs.append(f)
    except Exception as e:  # noqa: BLE001
        activity.report_failure(e)
        return
    activity.event("reporting", "artifact_written", _ACTOR, "logs", outputs=logs,
                   message="phase, tool and agent logs and the custody log",
                   details={"point_in_time": True,
                            "note": "point-in-time: logs/5-reporting/phase.log and phase.jsonl get "
                                    "this run's later reporting records and custody.log continues "
                                    "on later runs, so their size/sha256 describe them as of this "
                                    "record"})


def _log_inventory(the_case: Case, activity: ActivityLog) -> None:
    """Last record before run_finished: any case file no record declares (should be none)."""
    try:
        found = inventory_undeclared(the_case.dir, logged_paths(read_activity(the_case.dir)))
    except Exception as e:  # noqa: BLE001
        activity.report_failure(e)
        return
    if found:
        _say(f"[report] {len(found)} undeclared file(s) in the case directory (see activity log)")
        activity.event("system", "artifact_written", _ACTOR, "inventory", outputs=found,
                       message=f"{len(found)} undeclared file(s)", details={"undeclared": True})


@app.command(context_settings={"ignore_unknown_options": True})
def answer(
    qid: str = typer.Argument(..., metavar="QID", help="Question id from QUESTIONS.md (for example Q2)."),
    value: str = typer.Argument(..., metavar="VALUE", help="The answer (a profile name, text, a "
                                "timezone, a year, a host name or an archive password)."),
    case_dir: Path = typer.Option(..., "--case-dir", help="The case folder."),
    tz: bool = typer.Option(False, "--tz", help="Alias: the question must be a timezone question."),
    config: Optional[Path] = typer.Option(None, "--config", help="Directory with settings.yaml "
                                          "(its log_profiles/ are the valid profile names)."),
) -> None:
    """Answer a question of a case. A run in progress picks the answer up; otherwise the next
    `dfir run` applies it (the source is parsed again once)."""
    from dfir import doctor as _doctor
    folder = Path(case_dir).expanduser().resolve()
    if not (folder / "case.json").is_file():
        raise _fail(f"{folder} is not a case folder (no case.json)")
    try:
        the_case = Case.at(folder)
        profiles = load_profiles(_profiles_dir(config if config is not None
                                               else _doctor.default_config_dir()))
        q = qmod.record_answer(the_case, qid, value, profiles, tz_alias=tz)
    except qmod.AnswerError as e:
        raise _fail(str(e))
    except (ValueError, OSError) as e:  # LayoutError, unreadable folder
        raise _fail(f"{folder}: {e}")
    shown = "[password given: not stored]" if q["kind"] == "archive" else q["answer"]
    # No custody line here: the run that applies the answer records answer_applied (with its
    # activity seq) in-process, so custody's hash chain keeps a single writer.
    typer.echo(f"{q['id']} answered: {shown}")
    if q["kind"] == "archive":
        _say("the password is used by the next `dfir run` (archives are unpacked at intake); it is "
             "passed to 7-Zip on its command line and may be visible to process monitoring while "
             "unpacking")
    else:
        _say("the answer is applied by the run in progress, or by the next `dfir run`")


@app.command()
def doctor(
    config: Optional[Path] = typer.Option(
        None, "--config", help="Directory with settings.yaml (default: the repo's config/, else ./config)."),
    fix: bool = typer.Option(False, "--fix", help="Install anything missing, then re-check."),
    offline: Optional[Path] = typer.Option(
        None, "--offline", help="With --fix: take tool archives from this folder (or an expanded bundle)."),
) -> None:
    """Check external dependencies; exit 1 if a required one fails."""
    raise typer.Exit(run_doctor(config, fix, offline))


tools_app = typer.Typer(add_completion=False, no_args_is_help=True,
                        help="Analysis tools of the tool registry: install/update, list, offline bundle.")
app.add_typer(tools_app, name="tools")


def _tools_settings(config: Optional[Path]):
    """Settings for a `dfir tools` command, or exit 2 with one line."""
    from dfir import doctor as _doctor
    folder = Path(config) if config is not None else _doctor.default_config_dir()
    path = folder / "settings.yaml"
    try:
        return load_settings(path)
    except Exception as e:  # noqa: BLE001 - missing or corrupt settings: one line, not a traceback
        raise _fail(f"cannot load {path}: {' '.join(str(e).split()) or type(e).__name__}")


def _names(tools: Optional[str]) -> Optional[list[str]]:
    names = [n.strip() for n in (tools or "").split(",") if n.strip()]
    return names or None


def _tools_update(config, offline, names, with_optional, no_gui, adopt, sync_maps) -> int:
    from dfir.toolreg import install as inst
    from dfir.toolreg.bundle import offline_archive_dir
    from dfir.toolreg.registry import load_registry, tools_root

    settings = _tools_settings(config)
    for problem in load_registry(settings).problems:
        typer.echo(f"[WARN] registry: {problem}")
    if adopt:
        results = inst.adopt_existing(settings, names=names)
    elif sync_maps:
        results = inst.sync_maps(settings)
    else:
        reg_names = [n for n in names if n.lower() != "hayabusa"] if names else None
        results = [] if names and not reg_names else inst.install_all(
            settings, offline_dir=offline_archive_dir(offline) if offline is not None else None,
            names=reg_names, with_optional=with_optional, include_gui=not no_gui)
        if names is None or len(reg_names or []) != len(names):
            results.append(inst.record_hayabusa(settings))
    typer.echo(f"tools root: {tools_root(settings)}")
    for r in results:
        typer.echo(f"  {r.name:<24} {r.action:<9} {r.detail}")
    wanted = {n.lower() for n in names} if names else None
    bad = [r for r in results if r.action in ("failed", "rejected")
           and (wanted is None or r.name.lower() in wanted)]
    return 1 if bad else 0


_OFFLINE_HELP = "Take archives from this folder (a folder of zips, or an expanded bundle); never download."


@tools_app.command("update")
def tools_update(
    offline: Optional[Path] = typer.Option(None, "--offline", help=_OFFLINE_HELP),
    tools: Optional[str] = typer.Option(None, "--tools", help="Only these tools (comma-separated; may name "
                                                              "optional tools)."),
    with_optional: bool = typer.Option(False, "--with-optional", help="Also optional tools and rule sets."),
    no_gui: bool = typer.Option(False, "--no-gui", help="Skip GUI tools."),
    adopt: bool = typer.Option(False, "--adopt", help="Record tools already extracted under the tools root "
                                                      "(every .exe Authenticode-checked)."),
    sync_maps: bool = typer.Option(False, "--sync-maps", help="Run --sync for EvtxECmd, SQLECmd and RECmd."),
    config: Optional[Path] = typer.Option(None, "--config", help="Directory with settings.yaml."),
) -> None:
    """Install, verify and record the registry's tools; exit 1 if a requested tool failed."""
    raise typer.Exit(_tools_update(config, offline, _names(tools), with_optional, no_gui, adopt, sync_maps))


@tools_app.command("update-ez")
def tools_update_ez(
    offline: Optional[Path] = typer.Option(None, "--offline", help=_OFFLINE_HELP),
    no_gui: bool = typer.Option(False, "--no-gui", help="Skip the EZ GUI tools."),
    config: Optional[Path] = typer.Option(None, "--config", help="Directory with settings.yaml."),
) -> None:
    """Install or update every Eric Zimmerman tool (alias of `update --tools <all EZ tools>`)."""
    from dfir.eztools import catalog
    names = [t.name for t in catalog.TOOLS.values() if not (no_gui and t.kind == "gui")]
    raise typer.Exit(_tools_update(config, offline, names, False, no_gui, False, False))


@tools_app.command("list")
def tools_list(
    config: Optional[Path] = typer.Option(None, "--config", help="Directory with settings.yaml."),
) -> None:
    """Every registry tool: name, kind, version, status, agent/pipeline flags, origin."""
    from dfir.toolreg.registry import load_registry
    from dfir.toolreg.status import tool_status

    settings = _tools_settings(config)
    reg = load_registry(settings)
    rows = []
    for e in reg.entries.values():
        try:
            st = tool_status(e.name, settings)
            state, version = st.reason, st.version or e.version or ""
        except Exception as ex:  # noqa: BLE001
            state, version = f"error: {type(ex).__name__}", e.version or ""
        flags = ",".join(f for f, on in (("agent", e.agent), ("pipeline", e.pipeline)) if on) or "-"
        rows.append((e.name, e.kind, version or "-", state, flags, e.origin))
    header = ("name", "kind", "version", "status", "flags", "origin")
    widths = [max(len(str(r[i])) for r in [header, *rows]) for i in range(len(header) - 1)]
    for r in [header, *rows]:
        typer.echo("  ".join(str(v).ljust(w) for v, w in zip(r, widths)) + "  " + str(r[-1]))
    for problem in reg.problems:
        typer.echo(f"[WARN] registry: {problem}")


@tools_app.command("bundle")
def tools_bundle(
    out: Path = typer.Option(..., "--out", help="The bundle .zip to write (not inside the dfir checkout, "
                                                "except its tools/ folder)."),
    with_optional: bool = typer.Option(False, "--with-optional", help="Also optional tools and rule sets."),
    no_wheels: bool = typer.Option(False, "--no-wheels", help="Leave out the Python wheels."),
    config: Optional[Path] = typer.Option(None, "--config", help="Directory with settings.yaml."),
) -> None:
    """Build one offline bundle zip: tool archives, wheels and a manifest (for install.ps1 -Offline)."""
    from dfir.toolreg.bundle import build_bundle, read_manifest

    settings = _tools_settings(config)
    try:
        path = build_bundle(settings, out, with_optional=with_optional, wheels=not no_wheels)
    except ValueError as e:
        raise _fail(str(e))
    m = read_manifest(path)
    archives = m.get("archives") or {}
    rebuilt = sum(1 for a in archives.values() if a.get("rebuilt"))
    typer.echo(str(path))
    _say(f"{len(archives)} archive(s) ({rebuilt} rebuilt from installed folders), "
         f"{len(m.get('wheels') or {})} wheel(s)")
    for x in m.get("missing") or []:
        _say(f"  not bundled: {x.get('tool')}: {x.get('reason')}")
    for p in m.get("problems") or []:
        _say(f"  problem: {p}")


@app.command("console")
def console(
    cases_dir: Optional[Path] = typer.Option(
        None, "--cases-dir", help="Folder holding the case folders (default: the configured cases root)."),
    port: int = typer.Option(0, "--port", help="Port on 127.0.0.1 (0 picks a free one)."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Print the URL but do not open a browser."),
    config: Optional[Path] = typer.Option(
        None, "--config", help="Directory with settings.yaml (default: the repo's config/, else ./config)."),
) -> None:
    """Open the analyst console (local web UI, 127.0.0.1 only)."""
    from dfir import doctor as _doctor
    from dfir.console.server import serve

    config = Path(config) if config is not None else _doctor.default_config_dir()
    if cases_dir is not None:
        root = cases_dir
    else:
        settings_path = config / "settings.yaml"
        try:
            root = default_cases_root(load_settings(settings_path))
        except Exception as e:  # noqa: BLE001 - missing or corrupt settings: one line, not a traceback
            raise _fail(f"cannot load {settings_path}: {' '.join(str(e).split()) or type(e).__name__}")
    serve(root.resolve(), port=port, open_browser=not no_browser, config=config)


if __name__ == "__main__":
    app()
