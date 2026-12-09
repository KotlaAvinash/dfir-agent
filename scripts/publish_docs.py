"""Publish a scrubbed copy of the local working docs (docs/plans, docs/design) to docs/project/.

docs/plans and docs/design/*.md are local working folders (gitignored). This script copies their
Markdown into docs/project/, replacing anything that must not reach GitHub:
  - values taken from real evidence (host names, IPs, case/dataset names),
  - local machine paths and the Windows user name,
and then FAILS if any blocked pattern is still present. Diagram tokens ``DIAGRAM:<name>`` become
relative links to docs/images/diagrams/<name>.png.

Usage:  python scripts/publish_docs.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = [REPO / "docs" / "plans", REPO / "docs" / "design"]
OUT = REPO / "docs" / "project"

# Generic rules (paths, secrets). Evidence-specific terms (host names, IPs, case names) live in a
# LOCAL file, docs/plans/scrub-terms.txt (gitignored), so this script never publishes them itself.
GENERIC: list[tuple[str, str]] = [
    (r"[A-Z]:[\\/]+Users[\\/]+[^\\/\s`'\")]+", "<user-home>"),
    (r"[A-Z]:[\\/]+dfir agent[\\/]+\.claude[\\/]+worktrees[\\/]+[^\\/\s`'\")]+", "<worktree>"),
    (r"[A-Z]:[\\/]+dfir agent", "<repo>"),
    (r"[A-Z]:[\\/]+dfir-cases", "<cases-root>"),
    (r"[A-Z]:[\\/]+dfir-[a-z0-9-]+-wt", "<worktree>"),
]
GENERIC_BLOCK = [r"sk-ant-[a-z0-9]", r"Authorization:\s*Basic\s+[A-Za-z0-9+/]{12,}", r"[A-Z]:[\\/]+Users[\\/]",
                 r"@gmail\.com", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"]
TERMS_FILE = REPO / "docs" / "plans" / "scrub-terms.txt"


def load_terms() -> list[tuple[str, str]]:
    """Read '<regex> => <replacement>' lines from the local terms file (missing file = none)."""
    if not TERMS_FILE.is_file():
        print(f"warning: {TERMS_FILE} not found: only generic scrubbing applies", file=sys.stderr)
        return []
    out = []
    for raw in TERMS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=>" not in line:
            continue
        pat, rep = (s.strip() for s in line.split("=>", 1))
        out.append((pat, rep))
    return out


TERMS = load_terms()
SCRUB = GENERIC + TERMS
# Anything matching these after scrubbing aborts the publish (every local term is also blocked).
BLOCK = GENERIC_BLOCK + [pat for pat, _ in TERMS]


def scrub(text: str, depth: int) -> str:
    for pat, rep in SCRUB:
        text = re.sub(pat, rep, text, flags=re.IGNORECASE)
    rel = "../" * depth + "images/diagrams/"
    return re.sub(r"\(DIAGRAM:([a-z0-9-]+)\)", lambda m: f"({rel}{m.group(1)}.png)", text)


def main() -> int:
    problems = []
    written = []
    for src in SRC:
        dest = OUT / src.name
        dest.mkdir(parents=True, exist_ok=True)
        for f in sorted(src.glob("*.md")):
            text = scrub(f.read_text(encoding="utf-8"), depth=2)
            for b in BLOCK:
                for m in re.finditer(b, text, flags=re.IGNORECASE):
                    line = text.count("\n", 0, m.start()) + 1
                    problems.append(f"{src.name}/{f.name}:{line}: blocked pattern {b!r}")
            out = dest / f.name
            out.write_text(text, encoding="utf-8", newline="\n")
            written.append(out)
    if problems:
        for p in problems:
            print("BLOCKED", p, file=sys.stderr)
        for w in written:
            w.unlink()
        return 1
    print(f"published {len(written)} file(s) to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
