"""Write report.md / findings.json / timeline.csv from verified findings.

Narratives, the lead's summary and event text derive from attacker-controlled
evidence, so every such string is HTML-escaped before it lands in the markdown.
"""
from __future__ import annotations

import csv
import io
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from dfir.activity import describe_file

_SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_EVENT_COLS = ("id", "ts_utc", "host", "user", "artifact", "event_type", "message", "raw_ref", "evidence_id")


def _esc(v) -> str:
    """HTML-escape and neutralise markdown links/images (no remote image beacons, no live links)."""
    if v is None:
        return ""
    s = str(v).replace("\\", "\\\\").replace("<", "&lt;").replace(">", "&gt;")
    return s.replace("[", "\\[").replace("]", "\\]").replace("!", "\\!")


def _cell(v) -> str:
    return _esc(v).replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("|", "\\|")


def _iso(ts) -> str:
    return "" if ts is None else ts.isoformat() if hasattr(ts, "isoformat") else str(ts)


def _line(v) -> str:
    """Single-line escaped text (titles, bullet fields)."""
    return " ".join(_esc(v).split())


def _quote(v) -> str:
    """Escaped text as a blockquote so it cannot forge headings or tables."""
    text = _esc(v).strip().replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join("> " + ln if ln else ">" for ln in text.split("\n"))


def _csv_safe(v):
    if isinstance(v, str) and v and v[0] in "=+-@\t\r":
        return "'" + v
    return v


def _write_all(files: list[tuple[Path, str, str | None]],
               fallbacks: dict[Path, Path] | None = None) -> list[Path]:
    """Write every temp file first, then replace; never raise on a locked target."""
    tmps = []
    written: list[Path] = []
    try:
        for path, data, newline in files:
            tmp = path.with_name(path.name + ".tmp")
            with open(tmp, "w", encoding="utf-8", newline=newline) as fh:
                fh.write(data)
            tmps.append((path, tmp))
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        for path, tmp in tmps:
            target = path
            for attempt in range(4):
                try:
                    os.replace(tmp, target)
                    break
                except PermissionError:
                    if attempt < 3:
                        time.sleep(0.1)
                        continue
                    target = path.with_name(f"{path.stem}-{stamp}{path.suffix}")
                    try:
                        os.replace(tmp, target)
                    except OSError:
                        target = None
                    break
            if target is not None:
                written.append(target)
                if fallbacks is not None and target != path:
                    fallbacks[target] = path
    finally:
        for _, tmp in tmps:
            try:
                tmp.unlink()
            except OSError:
                pass
    return written


def _load_findings(con):
    rows = con.execute(
        "SELECT id, agent, title, severity, confidence, mitre, narrative, event_ids "
        "FROM findings WHERE status = 'verified' ORDER BY id").fetchall()
    ids = sorted({i for r in rows for i in (r[7] or []) if i is not None})
    events = {}
    if ids:
        cols = ", ".join(_EVENT_COLS)
        for r in con.execute(f"SELECT {cols} FROM events WHERE id IN (SELECT unnest(?::BIGINT[]))", [ids]).fetchall():
            d = dict(zip(_EVENT_COLS, r))
            d["_ts"] = d["ts_utc"]
            d["ts_utc"] = _iso(d["ts_utc"])
            events[d["id"]] = d
    findings = []
    for fid, agent, title, sev, conf, mitre, narr, eids in rows:
        eids = list(dict.fromkeys(i for i in (eids or []) if i is not None))
        evs = sorted((events[i] for i in eids if i in events),
                     key=lambda e: (e["_ts"] is None, e["ts_utc"], e["id"]))
        findings.append({"id": fid, "title": title, "severity": sev, "confidence": conf,
                         "mitre": list(mitre or []), "narrative": narr, "event_ids": eids,
                         "agent": agent, "events": evs})
    def order(f):
        first = f["events"][0]["ts_utc"] if f["events"] else ""
        # findings without a resolvable (timestamped) event sort last within their severity
        return (_SEV.get((f["severity"] or "").lower(), 5), first == "", first, f["id"])
    findings.sort(key=order)
    return findings


def _limitations(manifest, step_records, lead, rejected, extra) -> list[str]:
    out = []
    for s in step_records:
        if s.status in ("failed", "partial", "skipped"):
            if s.status == "skipped" and any(n.startswith("condition not met") for n in s.notes):
                continue  # a step that does not apply (e.g. no acquisition log): not a limitation
            notes = "; ".join(s.notes) if s.notes else "no details"
            out.append(f"Step {s.step_id} on {s.evidence_id} {s.status}: {notes}")
    unsupported: dict[str, list] = {}
    for it in manifest.items:
        if it.status == "unsupported":
            unsupported.setdefault(it.kind or "unknown", []).append(it)
        elif it.status == "missing":  # one line per item, never rolled up with unsupported kinds
            out.append(f"{it.label or it.evidence_id} {it.path.name}: evidence missing at "
                       f"{it.path} (not found on this run)")
        elif it.status == "encrypted":
            notes = "; ".join(it.notes) if it.notes else "no details"
            out.append(f"Evidence {it.evidence_id} ({it.path.name}) {it.status}: {notes}")
    for kind, its in unsupported.items():
        if len(its) == 1:
            it = its[0]
            notes = "; ".join(it.notes) if it.notes else "no details"
            out.append(f"Evidence {it.evidence_id} ({it.path.name}) {it.status}: {notes}")
        else:
            out.append(f"{len(its)} files of kind {kind} unsupported (see the evidence register)")
    if rejected:
        out.append(f"{rejected} finding(s) rejected by the deterministic verifier (no or missing cited events, "
                   "or claims not found in the cited events); see \"Rejected by verifier\".")
    if lead.status != "done" and (lead.error or "").startswith("AI analysis "):
        out.append(lead.error)  # already a plain sentence (no credentials / credentials rejected)
    elif lead.status != "done":
        out.append(f"Lead agent status: {lead.status}" + (f": {lead.error}" if lead.error else ""))
    out.extend(extra)
    return out


def write_report(case, manifest, step_records, lead, con, extra_limitations: list[str] | None = None,
                 *, activity=None, seqs: dict | None = None,
                 integrity: list[str] | None = None) -> list[Path]:
    """Write the report files. With ``activity`` each written file gets its own artifact_written
    event; ``seqs`` (if given) is filled with {written path: activity seq}."""
    findings = _load_findings(con)
    rejected_rows = con.execute("SELECT id, title, severity, verify_note FROM findings "
                                "WHERE status = 'rejected' ORDER BY id").fetchall()
    rejected = len(rejected_rows)
    detections = con.execute(
        "SELECT rule_name, severity, count(*) AS n FROM detections "
        "GROUP BY rule_id, rule_name, severity ORDER BY n DESC, rule_name LIMIT 20").fetchall()

    md = [f"# DFIR Report — {_line(case.dir.name)}", "", "## Executive summary", ""]
    if findings:
        md += [f"{len(findings)} verified finding(s):", ""]
        md += [f"- {_line(f['title'])} (severity: {_line(f['severity'])})" for f in findings]
    else:
        md.append("No verified findings.")
    md += ["", "## Lead agent narrative (unverified)", "",
           "_Free text written by the lead agent; it is not checked against the evidence._", "",
           _quote(lead.final_text) if (lead.final_text or "").strip() else "_No summary was produced by the lead agent._", "",
           "## Evidence", "", "| ID | File | Kind | SHA-256 | MD5 | Status |", "|---|---|---|---|---|---|"]
    for it in manifest.items:
        md.append(f"| {_cell(it.evidence_id)} | {_cell(it.path.name)} | {_cell(it.kind)} | "
                  f"{_cell(it.sha256 or 'pending')} | {_cell(it.md5 or 'pending')} | {_cell(it.status)} |")
    md += ["", "## Findings", ""]
    if not findings:
        md.append("No verified findings.")
    for n, f in enumerate(findings, 1):
        md += [f"### {n}. {_line(f['title'])}", "",
               f"- Severity: {_line(f['severity'])}", f"- Confidence: {_line(f['confidence'])}",
               f"- MITRE: {_line(', '.join(f['mitre'])) or 'n/a'}", "",
               _quote(f["narrative"]), "",
               "| Event ID | ts_utc | Artifact | Message | Raw ref |", "|---|---|---|---|---|"]
        md += [f"| {e['id']} | {_cell(e['ts_utc'])} | {_cell(e['artifact'])} | {_cell(e['message'])} | "
               f"{_cell(e['raw_ref'])} |" for e in f["events"]]
        md.append("")
    if rejected_rows:
        md += ["## Rejected by verifier", "",
               "_Findings the lead recorded that the deterministic verifier did not accept (not part of "
               "the verified findings above); listed so nothing is silently dropped._", "",
               "| ID | Title | Severity | Verifier note |", "|---|---|---|---|"]
        md += [f"| F{fid} | {_cell(title)} | {_cell(sev)} | {_cell(note)} |"
               for fid, title, sev, note in rejected_rows]
        md.append("")
    md += ["## Detection summary", ""]
    if detections:
        md += ["| Rule | Severity | Count |", "|---|---|---|"]
        md += [f"| {_cell(r)} | {_cell(s)} | {c} |" for r, s, c in detections]
    else:
        md.append("No detections.")
    lims = _limitations(manifest, step_records, lead, rejected, list(extra_limitations or []))
    md += ["", "## Limitations", ""]
    md += [f"- {_esc(x)}".replace("\n", " ") for x in lims] if lims else ["None recorded."]
    md.append("")
    if integrity:
        md += ["## Integrity", ""] + [x.replace("\n", " ") for x in integrity] + [""]

    ev_json = [{k: v for k, v in f.items()} for f in findings]
    for f in ev_json:
        f["events"] = [{k: v for k, v in e.items() if k != "_ts"} for e in f["events"]]

    timeline: dict[int, dict] = {}
    for f in findings:
        for e in f["events"]:
            t = timeline.setdefault(e["id"], {**e, "finding_ids": []})
            t["finding_ids"].append(f["id"])
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["ts_utc", "host", "artifact", "event_type", "user", "message", "raw_ref", "finding_ids"])
    for e in sorted(timeline.values(), key=lambda e: (e["_ts"] is None, e["ts_utc"], e["id"])):
        w.writerow([_csv_safe(x) for x in (e["ts_utc"], e["host"], e["artifact"], e["event_type"], e["user"],
                                           e["message"], e["raw_ref"], ";".join(map(str, e["finding_ids"])))])

    case.report_dir.mkdir(parents=True, exist_ok=True)
    out = [case.report_dir / "report.md", case.report_dir / "findings.json", case.report_dir / "timeline.csv"]
    fallbacks: dict[Path, Path] = {}
    written = _write_all([(out[0], chr(10).join(md), None),
                          (out[1], json.dumps(ev_json, indent=2, ensure_ascii=False, default=str), None),
                          (out[2], buf.getvalue(), "")], fallbacks)
    if activity is not None:
        fmts = {".md": "md", ".json": "json", ".csv": "csv"}
        for p in written:
            try:
                seq = activity.event("reporting", "artifact_written", "system:report", "write",
                                     outputs=[describe_file(p, fmts.get(p.suffix.lower(), "bin"))],
                                     details={"fallback_from": str(fallbacks[p])} if p in fallbacks else None)
                if seqs is not None:
                    seqs[p] = seq
            except Exception as e:  # noqa: BLE001 - logging must never abort the report
                activity.report_failure(e)
    return written
