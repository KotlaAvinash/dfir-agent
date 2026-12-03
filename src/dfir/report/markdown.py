"""Write report.md / findings.json / timeline.csv from verified findings.

Narratives, the lead's summary and event text derive from attacker-controlled
evidence, so every such string is HTML-escaped before it lands in the markdown.
"""
from __future__ import annotations

import csv
import io
import json
import os
from pathlib import Path

_SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_EVENT_COLS = ("id", "ts_utc", "host", "user", "artifact", "event_type", "message", "raw_ref", "evidence_id")


def _esc(v) -> str:
    return "" if v is None else str(v).replace("<", "&lt;").replace(">", "&gt;")


def _cell(v) -> str:
    return _esc(v).replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("|", "\\|")


def _iso(ts) -> str:
    return "" if ts is None else ts.isoformat() if hasattr(ts, "isoformat") else str(ts)


def _atomic(path: Path, data: str, newline=None) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline=newline) as fh:
        fh.write(data)
    os.replace(tmp, path)


def _load_findings(con):
    rows = con.execute(
        "SELECT id, agent, title, severity, confidence, mitre, narrative, event_ids "
        "FROM findings WHERE status = 'verified' ORDER BY id").fetchall()
    ids = sorted({i for r in rows for i in (r[7] or [])})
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
        eids = list(dict.fromkeys(eids or []))
        evs = sorted((events[i] for i in eids if i in events),
                     key=lambda e: (e["_ts"] is None, e["ts_utc"], e["id"]))
        findings.append({"id": fid, "title": title, "severity": sev, "confidence": conf,
                         "mitre": list(mitre or []), "narrative": narr, "event_ids": eids,
                         "agent": agent, "events": evs})
    findings.sort(key=lambda f: (_SEV.get((f["severity"] or "").lower(), 5),
                                 f["events"][0]["ts_utc"] == "", f["events"][0]["ts_utc"] if f["events"] else "",
                                 f["id"]))
    return findings


def _limitations(manifest, step_records, lead, rejected, extra) -> list[str]:
    out = []
    for s in step_records:
        if s.status in ("failed", "partial", "skipped"):
            notes = "; ".join(s.notes) if s.notes else "no details"
            out.append(f"Step {s.step_id} on {s.evidence_id} {s.status}: {notes}")
    for it in manifest.items:
        if it.status in ("unsupported", "encrypted"):
            notes = "; ".join(it.notes) if it.notes else "no details"
            out.append(f"Evidence {it.evidence_id} ({it.path.name}) {it.status}: {notes}")
    if rejected:
        out.append(f"{rejected} finding(s) rejected by the deterministic verifier (cited events missing or absent).")
    if lead.status != "done":
        out.append(f"Lead agent status: {lead.status}" + (f": {lead.error}" if lead.error else ""))
    out.extend(extra)
    return out


def write_report(case, manifest, step_records, lead, con, extra_limitations: list[str] | None = None) -> list[Path]:
    findings = _load_findings(con)
    rejected = con.execute("SELECT count(*) FROM findings WHERE status = 'rejected'").fetchone()[0]
    detections = con.execute(
        "SELECT rule_name, severity, count(*) AS n FROM detections "
        "GROUP BY rule_id, rule_name, severity ORDER BY n DESC, rule_name LIMIT 20").fetchall()

    md = [f"# DFIR Report — {_esc(case.dir.name)}", "", "## Executive summary", "",
          _esc(lead.final_text).strip() or "_No summary was produced by the lead agent._", "",
          "## Evidence", "", "| ID | File | Kind | SHA-256 | MD5 | Status |", "|---|---|---|---|---|---|"]
    for it in manifest.items:
        md.append(f"| {_cell(it.evidence_id)} | {_cell(it.path.name)} | {_cell(it.kind)} | "
                  f"{_cell(it.sha256 or 'pending')} | {_cell(it.md5 or 'pending')} | {_cell(it.status)} |")
    md += ["", "## Findings", ""]
    if not findings:
        md.append("No verified findings.")
    for n, f in enumerate(findings, 1):
        md += [f"### {n}. {_esc(f['title'])}", "",
               f"- Severity: {_esc(f['severity'])}", f"- Confidence: {_esc(f['confidence'])}",
               f"- MITRE: {_esc(', '.join(f['mitre'])) or 'n/a'}", "",
               _esc(f["narrative"]).strip(), "",
               "| Event ID | ts_utc | Artifact | Message | Raw ref |", "|---|---|---|---|---|"]
        md += [f"| {e['id']} | {_cell(e['ts_utc'])} | {_cell(e['artifact'])} | {_cell(e['message'])} | "
               f"{_cell(e['raw_ref'])} |" for e in f["events"]]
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
        w.writerow([e["ts_utc"], e["host"], e["artifact"], e["event_type"], e["user"], e["message"],
                    e["raw_ref"], ";".join(map(str, e["finding_ids"]))])

    case.report_dir.mkdir(parents=True, exist_ok=True)
    out = [case.report_dir / "report.md", case.report_dir / "findings.json", case.report_dir / "timeline.csv"]
    _atomic(out[0], "\n".join(md))
    _atomic(out[1], json.dumps(ev_json, indent=2, ensure_ascii=False, default=str))
    _atomic(out[2], buf.getvalue(), newline="")
    return out
