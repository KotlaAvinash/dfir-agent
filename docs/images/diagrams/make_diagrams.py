"""Generate the architecture diagrams (SVG + PNG) used by the README and docs/project.

Run:  python docs/images/diagrams/make_diagrams.py   (needs `pymupdf` only for the PNG copies)
"""
from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent
FONT = "Segoe UI, Helvetica, Arial, sans-serif"
C = {
    "ink": "#1F2937", "muted": "#4B5563", "line": "#64748B", "bg": "#FFFFFF",
    "blue": ("#DBEAFE", "#1D4ED8"), "green": ("#DCFCE7", "#15803D"), "amber": ("#FEF3C7", "#B45309"),
    "violet": ("#EDE9FE", "#6D28D9"), "rose": ("#FFE4E6", "#BE123C"), "slate": ("#F1F5F9", "#334155"),
    "teal": ("#CCFBF1", "#0F766E"),
}


class Svg:
    def __init__(self, w: int, h: int, title: str):
        self.w, self.h, self.parts = w, h, []
        self.text(w / 2, 34, title, size=22, weight="700")

    def text(self, x, y, s, size=14, weight="400", color=None, anchor="middle", italic=False):
        style = ' font-style="italic"' if italic else ""
        self.parts.append(f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" font-weight="{weight}" '
                          f'fill="{color or C["ink"]}" text-anchor="{anchor}"{style}>{escape(s)}</text>')

    def box(self, x, y, w, h, title, lines=(), tone="blue", r=10, title_size=15, line_size=12.5):
        fill, stroke = C[tone]
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>')
        n = len(lines)
        top = y + h / 2 - (n * (line_size + 5)) / 2 - (4 if n else -5)
        self.text(x + w / 2, top + 2, title, size=title_size, weight="700", color=stroke)
        for i, ln in enumerate(lines):
            self.text(x + w / 2, top + 22 + i * (line_size + 5), ln, size=line_size, color=C["muted"])
        return (x, y, w, h)

    def group(self, x, y, w, h, label, tone="slate"):
        fill, stroke = C[tone]
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{fill}" fill-opacity="0.45" '
                          f'stroke="{stroke}" stroke-width="1.2" stroke-dasharray="6 4"/>')
        self.text(x + 14, y + 22, label, size=13, weight="700", color=stroke, anchor="start")

    def arrow(self, x1, y1, x2, y2, label=None, dashed=False, color=None):
        import math
        col = color or C["line"]
        dash = ' stroke-dasharray="5 4"' if dashed else ""
        ang = math.atan2(y2 - y1, x2 - x1)
        L, Wd = 11, 5.5  # arrowhead drawn as a polygon (SVG markers are not rendered by every viewer)
        bx, by = x2 - L * math.cos(ang), y2 - L * math.sin(ang)
        self.parts.append(f'<line x1="{x1}" y1="{y1}" x2="{bx:.1f}" y2="{by:.1f}" stroke="{col}" stroke-width="1.8"{dash}/>')
        p1 = (bx + Wd * math.sin(ang), by - Wd * math.cos(ang))
        p2 = (bx - Wd * math.sin(ang), by + Wd * math.cos(ang))
        self.parts.append(f'<polygon points="{x2},{y2} {p1[0]:.1f},{p1[1]:.1f} {p2[0]:.1f},{p2[1]:.1f}" fill="{col}"/>')
        if label:
            self.text((x1 + x2) / 2 + (8 if x1 == x2 else 0), (y1 + y2) / 2 - 6, label, size=11.5, color=C["muted"],
                      anchor="start" if x1 == x2 else "middle", italic=True)

    def save(self, name: str):
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" viewBox="0 0 {self.w} {self.h}">'
               '<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
               f'<path d="M0,0 L10,5 L0,10 z" fill="{C["line"]}"/></marker></defs>'
               f'<rect width="100%" height="100%" fill="{C["bg"]}"/>' + "".join(self.parts) + "</svg>")
        (OUT / f"{name}.svg").write_text(svg, encoding="utf-8")
        try:
            import pymupdf
            doc = pymupdf.open(stream=svg.encode("utf-8"), filetype="svg")
            doc[0].get_pixmap(dpi=144).save(str(OUT / f"{name}.png"))
        except ImportError:
            pass


def overview():
    s = Svg(1240, 760, "DFIR Agent — system overview")
    s.box(40, 70, 260, 80, "Analyst", ["dfir CLI  ·  web console", "brief, answers, API key"], "slate")
    s.box(940, 70, 260, 80, "Console server", ["127.0.0.1, cookie auth", "live activity (SSE)"], "teal")
    s.box(490, 70, 260, 80, "dfir run", ["case lock · up-front checks", "resume after crash"], "violet")
    s.arrow(300, 110, 488, 110, "starts a case")
    s.arrow(938, 110, 752, 110, "start / stop", dashed=True)
    s.group(40, 190, 1160, 420, "Five investigation phases (one case = one folder)")
    ph = [("1 Preservation", ["identify · hash MD5+SHA-256", "manifest · custody chain"], "blue"),
          ("2 Examination", ["playbooks · parallel tools", "rows → DuckDB (stable ids)"], "green"),
          ("3 Analysis", ["lead agent or agent team", "cited findings"], "amber"),
          ("4 Verification", ["claim checker", "evidence re-hash"], "rose"),
          ("5 Reporting", ["report.md · CSVs", "integrity anchor"], "violet")]
    for i, (t, ln, tone) in enumerate(ph):
        x = 62 + i * 228
        s.box(x, 240, 200, 110, t, ln, tone)
        if i:
            s.arrow(x - 26, 295, x - 2, 295)
    s.arrow(620, 150, 620, 238)
    s.box(62, 400, 520, 180, "Analysis tools (pinned, verified)", [
        "Dissect (disk images) · Hayabusa + Sigma (event logs)",
        "Eric Zimmerman tools · YARA + YARA Forge · capa · FLOSS",
        "Volatility 3 (memory) · dpkt (PCAP) · log profiles",
        "installed by install.ps1 · checked by dfir doctor"], "green", line_size=12.5)
    s.box(618, 400, 560, 180, "AI models", [
        "Claude (Anthropic) via API key in Windows Credential Manager",
        "optional OpenAI-compatible fallback",
        "evidence text wrapped as untrusted data",
        "no key → analysis skipped with a clear limitation"], "amber", line_size=12.5)
    s.arrow(390, 350, 390, 398, "used by Examination")
    s.arrow(618, 350, 840, 398, "used by Analysis", dashed=True)
    s.box(40, 640, 1160, 90, "Case folder (F:\\dfir-cases\\<case> by default)", [
        "00_brief · 01_evidence · 02_extracted · 03_parsed · 04_detections · 05_timeline · 06_analysis · 07_reports",
        "logs/activity.jsonl (every action) · logs/custody.log (hash chain) · _system/case.duckdb · _system/state"], "slate")
    s.save("01-system-overview")


def pipeline():
    s = Svg(1240, 820, "Examination pipeline — from evidence to the case database")
    kinds = [("Disk image", "E01 · raw · VMDK · VHD"), ("Memory dump", ".mem · .raw · .vmem"),
             ("Packet capture", ".pcap · .pcapng"), ("Logs & archives", "EVTX · CSV · JSON · zip/7z/tar")]
    for i, (t, d) in enumerate(kinds):
        s.box(40 + i * 300, 70, 260, 70, t, [d], "slate")
        s.arrow(170 + i * 300, 140, 620, 188)
    s.box(400, 190, 440, 80, "Intake", ["identify kind · probe OS · hash · stable ids", "route each item to a playbook"], "blue")
    pbs = [("windows_disk", ["Dissect groups · EZ tools", "Hayabusa · triage extract"]), ("linux_disk", ["Dissect Linux groups", "logs · history · ssh"]),
           ("memory", ["Volatility 3 groups", "malfind detections"]), ("pcap", ["flows · DNS · HTTP · TLS", "beacon / cred detections"]),
           ("logs", ["20 log profiles", "EVTX + Hayabusa"])]
    for i, (t, ln) in enumerate(pbs):
        x = 40 + i * 236
        s.box(x, 320, 212, 90, t, ln, "green")
        s.arrow(620, 270, x + 106, 318)
    s.group(40, 440, 1160, 140, "Runner")
    s.box(62, 480, 260, 80, "Worker processes", ["8 in parallel · per-step timeout", "process-tree kill"], "violet")
    s.box(352, 480, 260, 80, "rows.jsonl per step", ["written incrementally", "partial rows kept on timeout"], "violet")
    s.box(642, 480, 260, 80, "Integrity checks", ["MD5+SHA-256 every output", "antivirus removal → re-run"], "violet")
    s.box(932, 480, 250, 80, "Resume", ["done/partial reused", "failed + dependants re-run"], "violet")
    for i in range(5):
        s.arrow(146 + i * 236, 410, 192, 478)
    s.arrow(322, 520, 350, 520)
    s.box(330, 620, 580, 80, "Loader thread → DuckDB case database", [
        "single pass · fixed order (evidence, step) → identical event ids every run · host names normalised"], "amber")
    s.arrow(482, 560, 560, 618)
    s.box(40, 730, 360, 70, "03_parsed  (raw CSV per artifact)", [], "slate")
    s.box(440, 730, 360, 70, "04_detections  (Sigma, YARA, malfind…)", [], "slate")
    s.box(840, 730, 360, 70, "05_timeline  (super-timeline)", [], "slate")
    for x in (220, 620, 1020):
        s.arrow(620, 700, x, 728)
    s.save("02-examination-pipeline")


def team():
    s = Svg(1240, 760, "Analysis — the agent team (agent_mode: team)")
    s.box(500, 60, 240, 70, "Lead", ["plans · assigns · decides"], "amber")
    s.box(470, 170, 300, 70, "Planning meeting → task board", [], "slate", title_size=14)
    s.arrow(620, 130, 620, 168)
    specs = [("Evidence Officer", "what exists · coverage"), ("Examiner", "runs tools · tool_run"), ("Specialists", "one per data family"),
             ("Malware Analyst", "capa · FLOSS · YARA"), ("Correlation", "links across hosts")]
    for i, (t, d) in enumerate(specs):
        x = 40 + i * 236
        s.box(x, 290, 212, 70, t, [d], "blue")
        s.arrow(620, 240, x + 106, 288)
    s.box(40, 410, 300, 80, "Researcher", ["outside lookups only through", "policy A filter (no case data)"], "teal")
    s.box(470, 410, 300, 80, "Proposals", ["stored 'unreviewed'", "must cite event ids"], "slate")
    for i in range(5):
        s.arrow(146 + i * 236, 360, 620, 408)
    s.arrow(340, 450, 468, 450, "facts", dashed=True)
    s.box(470, 530, 300, 80, "Debate", ["Reviewer challenges blind", "witnesses from other roles"], "rose")
    s.arrow(620, 490, 620, 528)
    s.box(860, 530, 340, 80, "3 independent votes", ["3/3 high · 2/3 medium", "otherwise contested"], "violet")
    s.arrow(770, 570, 858, 570)
    s.box(860, 650, 340, 80, "Quality Auditor gate", ["checklist → audit → one rework loop"], "green")
    s.arrow(1030, 610, 1030, 648)
    s.box(470, 650, 300, 80, "Report Writer", ["verified findings only in summary"], "amber")
    s.arrow(858, 690, 772, 690)
    s.text(150, 560, "Budget limits per run (USD / tokens)", size=12.5, color=C["muted"])
    s.text(150, 582, "Every record append-only + hashed", size=12.5, color=C["muted"])
    s.save("03-agent-team")


def integrity():
    s = Svg(1240, 560, "Integrity — chain of custody and verification")
    steps = [("Intake hash", ["MD5 + SHA-256 of every", "evidence item"], "blue"),
             ("Custody chain", ["append-only, each line hashes", "the previous one (fsync)"], "violet"),
             ("Every step", ["outputs declared with", "MD5 + SHA-256"], "green"),
             ("End-of-run re-hash", ["evidence unchanged?", "mismatch = limitation"], "rose"),
             ("Anchor", ["SHA-256 of custody log →", "activity log + report"], "amber")]
    for i, (t, ln, tone) in enumerate(steps):
        x = 40 + i * 236
        s.box(x, 80, 212, 100, t, ln, tone)
        if i:
            s.arrow(x - 22, 130, x - 2, 130)
    s.box(40, 250, 560, 120, "Claim checker (every finding)", [
        "every IP, hash, path, user, domain and time in a finding",
        "must appear in the events it cites",
        "else: rejected, listed with the reason"], "rose")
    s.box(640, 250, 560, 120, "dfir verify-custody", [
        "re-checks the whole hash chain",
        "compares the file with the last anchor",
        "exit code 1 if anything was changed"], "violet")
    s.box(340, 420, 560, 100, "report.md", ["verified summary · cited findings · rejected appendix",
                                            "limitations (nothing fails silently) · Integrity section"], "amber")
    s.arrow(320, 370, 560, 418)
    s.arrow(920, 370, 700, 418)
    s.save("04-integrity")


if __name__ == "__main__":
    overview(); pipeline(); team(); integrity()
    print("diagrams written to", OUT)
