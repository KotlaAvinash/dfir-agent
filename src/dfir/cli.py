"""`dfir` command line: `dfir run` (intake -> pipeline -> lead -> verify -> report) and `dfir doctor`.

Progress goes to stderr (one line per stage / step); stdout carries only the
report path.  Evidence is only ever read.  After the case is opened, a failing
stage is recorded (custody + report limitation) and the run continues, so a
report is always attempted.
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional

import typer

from dfir import deps
from dfir.agents.lead import run_lead
from dfir.agents.loop import AgentResult
from dfir.case import Case
from dfir.custody import Custody
from dfir.deps import fix_missing
from dfir.doctor import run_doctor
from dfir.intake.hashing import hash_files
from dfir.intake.manifest import Manifest, build_manifest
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
    return Router(Path(config_dir) / "models.yaml")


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


@app.command()
def run(
    evidence: list[Path] = typer.Argument(..., help="Evidence files or directories (read-only)."),
    case: str = typer.Option(..., "--case", help="Case name (directory under --cases-dir)."),
    brief: Optional[Path] = typer.Option(None, "--brief", help="Markdown brief copied into the case."),
    cases_dir: Path = typer.Option(Path("cases"), "--cases-dir", help="Root directory for cases."),
    config: Optional[Path] = typer.Option(
        None, "--config", help="Directory with settings.yaml and models.yaml "
                               "(default: the repo's config/, else ./config)."),
) -> None:
    """Run the whole investigation for EVIDENCE and write cases/<case>/report/report.md."""
    from dfir import doctor as _doctor
    config = Path(config) if config is not None else _doctor.default_config_dir()
    try:
        Case.validate_id(cases_dir, case)
    except ValueError as e:
        _say(f"error: {e}")
        raise typer.Exit(2)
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

    the_case = Case.open(cases_dir, case)
    custody = Custody(the_case.custody_path)
    limitations: list[str] = []

    def stage(name: str, fn: Callable[[], object], default=None):
        _say(f"[{name}] start")
        try:
            out = fn()
        except Exception as e:  # noqa: BLE001
            msg = f"stage {name} failed: {type(e).__name__}: {e}"
            _say(f"[{name}] FAILED: {type(e).__name__}: {e}")
            limitations.append(msg)
            try:
                custody.record("stage_failed", args=[name, f"{type(e).__name__}: {e}"])
            except Exception:  # noqa: BLE001
                pass
            return default
        return out

    def open_case() -> None:
        if brief_text is not None:
            the_case.set_brief(brief_text)
        custody.record("case_opened", tool="dfir", args=[case, *(str(p) for p in evidence)],
                       outputs=[str(the_case.brief_path)] if brief_text is not None else [])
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
        manifest.save(the_case.manifest_path)
        if manifest.changed:
            con = open_store(the_case.db_path)
            try:
                for eid in manifest.changed:
                    it = manifest.get(eid)
                    custody.record("evidence_changed", tool="dfir", args=[eid, it.path.name],
                                   evidence_id=eid,
                                   outputs=[f"size:{it.size}", f"mtime_ns:{it.mtime_ns}"])
                    forget_evidence(the_case, eid)
                    delete_evidence_rows(con, eid)
                    _say(f"[intake] {eid} {it.path.name} changed since last run: re-hashing and re-parsing")
            finally:
                con.close()
        custody.record("intake", tool="dfir", args=[str(p) for p in evidence],
                       outputs=[str(the_case.manifest_path)])
        for it in manifest.items:
            _say(f"[intake] {it.evidence_id} {it.path.name} {it.kind} {it.status}"
                 + (f" -> {it.playbook}" if it.playbook else ""))
        return manifest

    manifest: Manifest = stage("intake", intake, default=None) or Manifest([])

    def hash_unplaybooked() -> None:
        """Spec 5.2: every item is hashed at intake. Playbook items get the pipeline's parallel
        hash step instead (no double-hashing of large images)."""
        changed = False
        for it in manifest.items:
            if it.playbook is not None or it.sha256 is not None:
                continue
            try:
                sha256, md5 = hash_files([it.path, *it.segments])
            except Exception as e:  # noqa: BLE001
                msg = f"hash {it.evidence_id} ({it.path.name}) failed: {type(e).__name__}: {e}"
                _say(f"[hash] {msg}")
                limitations.append(msg)
                continue
            it.sha256, it.md5 = sha256, md5
            changed = True
            custody.record("hash", tool="dfir-hash", tool_version="1", args=[it.path.name],
                           input_sha256=sha256, outputs=[f"sha256:{sha256}", f"md5:{md5}"],
                           evidence_id=it.evidence_id, sha256=sha256, md5=md5,
                           command=["dfir-hash", "sha256+md5", str(it.path),
                                    *(str(s) for s in it.segments)])
            _say(f"[hash] {it.evidence_id} {it.path.name} sha256={sha256}")
        if changed:
            manifest.save(the_case.manifest_path)

    stage("hash", hash_unplaybooked)

    def pipeline() -> list[StepRecord]:
        con = open_store(the_case.db_path)
        try:
            records = run_pipeline(the_case, manifest, settings, con)
        finally:
            con.close()
        for r in records:
            _say(f"[pipeline] {r.evidence_id} {r.step_id} {r.status}"
                 + (f" ({'; '.join(r.notes)})" if r.notes and r.status != "done" else ""))
        return records

    records: list[StepRecord] = stage("pipeline", pipeline, default=None) or []

    try:  # make sure the schema exists even if the pipeline stage failed early
        open_store(the_case.db_path).close()
        con = open_agent_store(the_case.db_path)
    except Exception as e:  # noqa: BLE001
        _say(f"error: cannot open case store: {type(e).__name__}: {e}")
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
            res = run_lead(the_case, manifest, records, con, make_router(config), settings, round=rnd)
            the_case.save_state("lead", {"status": res.status, "fingerprint": fp, "round": rnd,
                                         "final_text": res.final_text})
            return res

        lead_res: AgentResult = stage("lead", lead, default=None) or AgentResult(
            "failed", "", 0, "lead stage raised (see limitations)")
        _say(f"[lead] {lead_res.status} after {lead_res.steps} step(s)"
             + (f": {lead_res.error}" if lead_res.error else ""))

        summary = stage("verify", lambda: verify_findings(con))
        if summary is not None:
            _say(f"[verify] {summary.verified} verified, {summary.rejected} rejected")

        _say("[report] start")
        try:
            paths = write_report(the_case, manifest, records, lead_res, con, extra_limitations=limitations)
        except Exception as e:  # noqa: BLE001
            _say(f"[report] FAILED: {type(e).__name__}: {e}")
            raise typer.Exit(1)
    finally:
        con.close()

    report_md = next((p for p in paths if p.suffix == ".md"), None)
    if report_md is None:
        _say("[report] FAILED: report.md could not be written")
        raise typer.Exit(1)
    try:
        custody.record("report", tool="dfir", outputs=[str(p) for p in paths])
    except Exception:  # noqa: BLE001
        pass
    typer.echo(str(report_md.resolve()))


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
