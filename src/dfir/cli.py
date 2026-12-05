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
from typing import Callable, Optional

import typer

from dfir import deps
from dfir.activity import PHASE_DIRS, ActivityLog, Action, describe_file, new_run_id
from dfir.activity_export import (export_csv, export_md, inventory_undeclared, logged_paths,
                                  read_activity, zip_phase_logs)
from dfir.agents.lead import run_lead
from dfir.agents.loop import AgentResult
from dfir.case import Case
from dfir.case_folder import (check_case_folder, default_case_folder, default_cases_root,
                              repo_root)
from dfir.custody import Custody
from dfir.deps import fix_missing
from dfir.export.readme import write_case_readme
from dfir.export.parsed import (export_detections, export_parsed, export_timeline,
                                write_parsed_index, prune_stale_exports)
from dfir.doctor import run_doctor
from dfir.intake.hashing import hash_files
from dfir.intake.labels import assign_labels
from dfir.intake.manifest import DISK_KINDS, Manifest, build_manifest
from dfir.intake.probe import probe_disk
from dfir.intake.register import write_register
from dfir.llm.router import Router
from dfir.pipeline.runner import StepRecord, forget_evidence, run_pipeline
from dfir.report.markdown import write_report
from dfir.settings import load_settings
from dfir.store.loader import delete_evidence_rows
from dfir.store.schema import open_agent_store, open_store
from dfir.verify.deterministic import verify_findings

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Autonomous DFIR agent: process evidence and write a cited report.")


def make_router(config_dir: Path) -> Router:
    """Model router for the run (tests monkeypatch this to inject fake models)."""
    st = load_settings(Path(config_dir) / "settings.yaml")
    return Router(Path(config_dir) / "models.yaml", max_retries=st.llm_max_retries,
                  model_defaults=st.llm_model_defaults())


def _say(msg: str) -> None:
    typer.echo(msg, err=True)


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


def _write_case_json(the_case: Case, case: str, evidence, investigator: str | None) -> Path:
    """New case: write case.json. Resume: keep it, union the evidence inputs, rewrite."""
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
    the_case.write_meta(meta)
    return the_case.meta_path


_STAGE_PHASE = {"case": "system", "deps": "system", "intake": "identification",
                "hash": "preservation", "pipeline": "examination", "export": "examination", "lead": "analysis",
                "verify": "reporting", "report": "reporting"}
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
        settings = load_settings(config / "settings.yaml")
        brief_text = brief.read_text(encoding="utf-8") if brief is not None else None
    except Exception as e:  # noqa: BLE001
        _say(f"error: {type(e).__name__}: {e}")
        raise typer.Exit(1)

    interactive = _interactive()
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
        # Written now so a folder that already has content is always resumable.
        _write_case_json(the_case, case, evidence, investigator)
    except ValueError as e:  # LayoutError, corrupt case.json (JSONDecodeError)
        raise _fail(f"{folder}: {e}")
    except OSError as e:  # permission denied, path too long, ...
        raise _fail(f"cannot create the case folder {folder}: {type(e).__name__}: {e}")
    case_investigator = investigator
    custody = Custody(the_case.custody_path)
    limitations: list[str] = []

    def on_log_error(msg: str) -> None:
        print(msg, file=sys.stderr)
        if not any(l.startswith("activity log write failed") for l in limitations):
            limitations.append(msg)  # once per run

    activity = ActivityLog(the_case.dir, new_run_id(_existing_run_ids(the_case.activity_path)),
                           on_error=on_log_error)
    exit_code = 0
    interrupted: str | None = None
    phases: dict[str, Action] = {}
    phase_status: dict[str, str] = {}
    try:
        _execute(evidence, case, brief_text, config, settings, the_case, custody, activity, limitations, phases,
                 case_investigator, phase_status)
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
        activity.event("system", "run_finished", _ACTOR, "run", status=status,
                       error=interrupted, details={"exit_code": exit_code})


def _execute(evidence, case, brief_text, config, settings, the_case, custody, activity, limitations,
             phases: dict, investigator: str | None = None, phase_status: dict | None = None) -> None:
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
            outs.append(describe_file(_write_case_json(the_case, case, evidence, investigator), "json"))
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

    def check_deps() -> None:
        required = {d.name: d.required for d in deps.REGISTRY}
        for c in fix_missing(settings):
            if not c.ok:
                _say(f"[deps] {c.name}: FAIL {c.detail}")
                if required.get(c.name, True):
                    limitations.append(f"missing dependency {c.name}: {c.detail}")

    stage("deps", check_deps)

    def intake() -> Manifest:
        existing = Manifest.load(the_case.manifest_path) if the_case.manifest_path.exists() else None
        manifest = build_manifest(list(evidence), existing=existing)
        for it in manifest.items:
            if (it.kind in DISK_KINDS and it.status not in ("unsupported", "encrypted")
                    and not it.encrypted and not it.probed):
                res = probe_disk(it, settings.probe_timeout_s)
                if res.error is None:
                    it.host, it.os, it.filesystems = res.host, res.os, res.filesystems
                    it.probed = True  # a hostless success is not re-probed every run
                activity.event("identification", "step_finished", "tool:dissect.target", "probe",
                               evidence_id=it.evidence_id, tool="dissect.target",
                               status="failed" if res.error else "done", error=res.error,
                               inputs=[{"path": str(it.path), "evidence_id": it.evidence_id}],
                               details={"host": res.host, "os": res.os, "error": res.error,
                                        "filesystems": res.filesystems},
                               message=f"probe {it.path.name}: " + (res.error or f"{res.host} / {res.os}"))
        assign_labels(manifest)
        if manifest.changed:  # before the save: the new size/mtime must not outlive a failed reset
            con = open_store(the_case.db_path)
            try:
                for eid in manifest.changed:
                    it = manifest.get(eid)
                    chg_seq = activity.event(
                        "preservation", "artifact_written", "system:intake", "evidence_changed",
                        evidence_id=eid, status="done",
                        message=f"{it.path.name} changed since last run",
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
                    _say(f"[intake] {eid} {it.path.name} changed since last run: re-hashing and re-parsing")
            finally:
                con.close()
        manifest.save(the_case.manifest_path)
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
            activity.event("identification", "step_finished", "system:intake", "identify",
                           evidence_id=it.evidence_id,
                           inputs=[{"path": str(it.path), "evidence_id": it.evidence_id}], details=details,
                           message=f"{it.path.name} → {it.kind} → {it.playbook or reason}")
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
            if it.playbook is not None or it.sha256 is not None:
                continue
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
            records = run_pipeline(the_case, manifest, settings, con, activity=activity)
        finally:
            con.close()
        for r in records:
            _say(f"[pipeline] {r.evidence_id} {r.step_id} {r.status}"
                 + (f" ({'; '.join(r.notes)})" if r.notes and r.status != "done" else ""))
        return records

    begin("examination")
    records: list[StepRecord] = stage("pipeline", pipeline, default=None) or []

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
            prev = the_case.load_state("lead")
            if prev.get("status") == "done" and prev.get("fingerprint") == fp:
                return AgentResult("skipped", prev.get("final_text", ""), 0,
                                   "lead skipped: no new data since last run")
            rnd = 1 + (con.execute("SELECT coalesce(max(round), 0) FROM findings").fetchone()[0] or 0)
            res = run_lead(the_case, manifest, records, con, make_router(config), settings, round=rnd,
                           activity=activity)
            the_case.save_state("lead", {"status": res.status, "fingerprint": fp, "round": rnd,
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

        _say("[report] start")
        report_seqs: dict = {}
        try:
            paths = write_report(the_case, manifest, records, lead_res, con, extra_limitations=limitations,
                                 activity=activity, seqs=report_seqs)
        except Exception as e:  # noqa: BLE001
            _say(f"[report] FAILED: {type(e).__name__}: {e}")
            activity.event("reporting", "stage_failed", _ACTOR, "report", status="failed",
                           error=f"{type(e).__name__}: {e}")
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
    _write_activity_exports(the_case, activity)
    end("reporting")
    _log_inventory(the_case, activity)
    typer.echo(str(report_md.resolve()))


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


@app.command()
def doctor(
    config: Optional[Path] = typer.Option(
        None, "--config", help="Directory with settings.yaml (default: the repo's config/, else ./config)."),
    fix: bool = typer.Option(False, "--fix", help="Install anything missing, then re-check."),
) -> None:
    """Check external dependencies; exit 1 if a required one fails."""
    raise typer.Exit(run_doctor(config, fix))


if __name__ == "__main__":
    app()
