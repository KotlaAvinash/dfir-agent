"""yara_scan: the YARA rule sets of ``settings.yara_rule_sets`` (tool-registry ``rules`` entries) over
every regular file in ``02_extracted/<label>/``. Each match is one ``detection`` row whose event is
cited to the file by its hash.

- Each rule file is compiled on its own (``yara.compile(filepaths={<rule set>: <file>})``, the
  namespace is the rule set's registry name): a file that does not compile is a note and the others
  still run. The good files of one rule set are then compiled together when they can be.
- Files larger than ``settings.yara_max_file_bytes`` are skipped and counted; a scan timeout
  (60 s per file and rule set) or error on one file is counted and the scan goes on.
- A file's sha256 / md5 and modified time come from the extraction index (``_index.csv``) when it
  lists the file, else the hashes are computed (and the time is unknown).
- Rows are written to ``rows.jsonl`` as they are found, flushed after each file that matched (a step
  killed later keeps them). The scan stops ``_MARGIN_S`` before the step timeout (``partial``).
- Rules get the LOKI/THOR external variables (signature-base uses them): ``filename``, ``filepath``
  (the path in the image), ``extension`` (``.exe``), ``filetype`` and ``owner`` (empty).
- One file and one rule give one detection, even when a rule set runs as several compiled files.

Row shape (the ``yara-hits`` skill relies on these names): ``rule_id`` ``<ns>:<rule>``, ``severity``
from the rule's ``score`` meta, ``mitre`` from tags and meta; event artifact ``yara``, event_type
``yara_match``, extra ``file_sha256``, ``file_md5``, ``extracted_path``, ``tags``, ``meta``,
``strings``; raw_ref ``<eid>:yara:<ns>:<rule>:<extracted path>#sha256=<sha>``."""
from __future__ import annotations

import csv
import json
import re
import time
from pathlib import Path

from dfir.activity import declare_file, describe_file
from dfir.agents.tool_run import _files
from dfir.intake.manifest import EvidenceItem
from dfir.parsers.ez_step import _rel
from dfir.pipeline.base import StepContext, StepOutput, register
from dfir.toolreg.csvrows import parse_ts
from dfir.toolreg.status import file_sha256, rule_files, tool_status

MATCH_TIMEOUT_S = 60
_MAX_STRINGS = 10
_MAX_HEX = 64  # hex characters of matched bytes kept per string (32 bytes)
_META_KEYS = ("description", "author", "reference", "score")
_MITRE = re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?!\d)")
_NO_RULES = "no YARA rules installed (run dfir tools update)"
_INDEX = "_index.csv"
_EXTERNALS = ("filename", "filepath", "extension", "filetype", "owner")
_MARGIN_S = 60  # the scan stops this long before the step timeout (rows are written by then) ...
_MIN_BUDGET_S = 60  # ... but always gets at least this long
_UNHASHED = "unhashed"


def _yara():
    import yara  # noqa: PLC0415 - optional dependency, imported when the step runs
    return yara


def _version() -> str:
    try:
        return str(_yara().__version__)
    except Exception:  # noqa: BLE001
        return ""


def severity(score) -> str:
    """meta ``score``: 80+ high, 60+ medium, 40+ low, else info; no (numeric) score: medium."""
    if score is None or isinstance(score, bool):
        return "medium"
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "medium"
    return "high" if s >= 80 else "medium" if s >= 60 else "low" if s >= 40 else "info"


def mitre_ids(tags, meta: dict) -> list[str]:
    """ATT&CK technique ids (``T1059``, ``T1027.002``) in the rule's tags and meta values, in order."""
    found: list[str] = []
    for text in [*(str(t) for t in tags or ()), *(str(v) for v in (meta or {}).values())]:
        found.extend(_MITRE.findall(text))
    return list(dict.fromkeys(found))


def _rule_sets(settings) -> tuple[list[tuple[str, list[Path]]], list[str]]:
    """(rule set name, its rule files) of every available set; notes for the unavailable ones."""
    sets, notes = [], []
    for ns in list(getattr(settings, "yara_rule_sets", None) or []):
        st = tool_status(ns, settings)
        files = rule_files(ns, settings) if st.available else []
        if not files:
            notes.append(f"YARA rule set {ns} unavailable ({st.reason})")
            continue
        sets.append((ns, files))
    return sets, notes


def _externals(**values: str) -> dict[str, str]:
    """The external variables LOKI/THOR-style rules (signature-base) use, empty unless given."""
    return {**{k: "" for k in _EXTERNALS}, **values}


def _compile_file(yara, ns: str, path: Path):
    s = str(path)
    if s.isascii():
        return yara.compile(filepaths={ns: s}, externals=_externals())
    # libyara opens ANSI paths only
    return yara.compile(sources={ns: path.read_bytes().decode("utf-8")}, externals=_externals())


def _match(rules, path: Path, data: bytes | None, externals: dict[str, str]):
    """One compiled rule set over one file (by path, or by its bytes when ``data`` is given)."""
    if data is None:
        return rules.match(str(path), timeout=MATCH_TIMEOUT_S, externals=externals)
    return rules.match(data=data, timeout=MATCH_TIMEOUT_S, externals=externals)


def _compile(yara, sets) -> tuple[list[tuple[str, object, int]], list[str], int]:
    """([(namespace, compiled rules, rule count)], notes, files that did not compile)."""
    compiled: list[tuple[str, object, int]] = []
    notes: list[str] = []
    bad = 0
    for ns, files in sets:
        good: list[tuple[Path, object]] = []
        for f in files:
            try:
                good.append((f, _compile_file(yara, ns, f)))
            except Exception as e:  # noqa: BLE001 - yara.SyntaxError, unreadable or undecodable file
                bad += 1
                msg = re.sub(r"\s+", " ", str(e))[:300]
                notes.append(f"YARA rule file {ns}/{f.name} did not compile ({type(e).__name__}: {msg}); "
                             f"the other rule files still run")
        if len(good) > 1 and all(str(f).isascii() for f, _ in good):
            text = "\n".join(f'include "{f.as_posix()}"' for f, _ in good)
            try:  # one scan per file instead of one per rule file
                good = [(good[0][0], yara.compile(sources={ns: text}, externals=_externals()))]
            except Exception:  # noqa: BLE001 - e.g. a rule name used in two files: keep them apart
                pass
        compiled.extend((ns, rules, sum(1 for _ in rules)) for _, rules in good)
    return compiled, notes, bad


def _read_index(extract_dir: Path) -> dict[str, dict]:
    """The extraction index's done rows by extracted_path (case-relative, case-folded)."""
    out: dict[str, dict] = {}
    try:
        with open(extract_dir / _INDEX, "r", encoding="utf-8", newline="") as fh:
            for r in csv.DictReader(fh):
                if r.get("status") == "done" and r.get("extracted_path"):
                    out[r["extracted_path"].replace("\\", "/").casefold()] = r
    except (OSError, UnicodeDecodeError, csv.Error):
        pass
    return out


def _strings(match) -> list[dict]:
    out: list[dict] = []
    for s in getattr(match, "strings", None) or []:
        for inst in getattr(s, "instances", None) or []:
            data = bytes(inst.matched_data or b"")
            out.append({"identifier": s.identifier, "offset": int(inst.offset),
                        "data": data[:_MAX_HEX // 2].hex()})
            if len(out) >= _MAX_STRINGS:
                return out
    return out


@register
class YaraScan:
    """YARA over 02_extracted; one detection per (file, rule) match."""

    name = "yara_scan"
    # the runner runs the step again whenever a step it comes after (extract_triage,
    # dissect_evtx_extract) runs again: its input is the files they wrote
    follows_inputs = True

    def resume_key(self, item, settings) -> str:
        """The yara-python version, the size cap and the sha256 of every rule file."""
        parts = []
        for ns in list(getattr(settings, "yara_rule_sets", None) or []):
            st = tool_status(ns, settings)
            files = rule_files(ns, settings) if st.available else []
            hashes = ",".join(f"{f.name}:{file_sha256(f)[:16]}" for f in files)
            parts.append(f"{ns}=[{hashes or st.reason}]")
        return f"yara:{_version()}:{getattr(settings, 'yara_max_file_bytes', '')}:{';'.join(parts)}"

    def _command(self, ctx: StepContext) -> list[str]:
        sets = list(getattr(ctx.settings, "yara_rule_sets", None) or [])
        return ["yara-python", "rules=" + ",".join(sets), f"timeout={MATCH_TIMEOUT_S}",
                f"max_file_bytes={ctx.settings.yara_max_file_bytes}",
                _rel(ctx.extract_dir, ctx.case_dir) if ctx.extract_dir else ""]

    def describe(self, item, ctx) -> dict:
        try:
            return {"tool": "yara-python", "tool_version": _version(), "command": self._command(ctx)}
        except Exception:  # noqa: BLE001 - describe never fails a step
            return {"tool": "yara-python", "tool_version": "", "command": []}

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        total = ctx.timeout_s or getattr(ctx.settings, "step_timeout_s", None) or 7200
        budget = max(_MIN_BUDGET_S, total - _MARGIN_S)  # the scan's share of the step timeout
        deadline = time.monotonic() + budget
        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        rows_file = ctx.work_dir / "rows.jsonl"
        host = item.host or ""
        command = self._command(ctx)
        version = _version()

        def finish(status: str, notes: list[str], n: int = 0, artifacts: dict | None = None) -> StepOutput:
            if not rows_file.exists():
                rows_file.write_text("", encoding="utf-8")
            return StepOutput(status, rows_file, {"host": host, **(artifacts or {})}, notes, tool="yara-python",
                              tool_version=version, command=command,
                              outputs=[declare_file(rows_file, "jsonl", rows=n)])

        rows_file.write_text("", encoding="utf-8")
        try:
            yara = _yara()
        except ImportError as e:
            return finish("done", [f"yara-python is not installed ({e}): pip install \"yara-python>=4.5.4,<4.6\""])
        sets, notes = _rule_sets(ctx.settings)
        if not sets:
            return finish("done", [*notes, _NO_RULES])
        compiled, cnotes, bad = _compile(yara, sets)
        notes.extend(cnotes)
        if not compiled:
            return finish("failed", [*notes, "no YARA rule file compiled: nothing was scanned"])
        ex = Path(ctx.extract_dir) if ctx.extract_dir else None
        if ex is None or not ex.is_dir():
            return finish("partial" if bad else "done", [*notes, "no 02_extracted folder: nothing to scan"])
        return self._scan(item, ctx, yara, compiled, notes, bad, ex, rows_file, host, finish, deadline, budget)

    def _scan(self, item, ctx, yara, compiled, notes, bad, ex: Path, rows_file: Path, host: str, finish,
              deadline: float, budget: float):
        cap = int(ctx.settings.yara_max_file_bytes)
        index = _read_index(ex)
        ex_rel = _rel(ex, ctx.case_dir)
        found, links = _files(ex)
        files = sorted(((p, p.relative_to(ex).as_posix()) for p in found), key=lambda t: t[1].casefold())
        files = [(p, r) for p, r in files if r != _INDEX]  # the pipeline's index, not evidence
        scanned = big = timeouts = errors = n = unhashed = 0
        not_scanned = 0
        with rows_file.open("w", encoding="utf-8", newline="\n") as out:
            for i, (path, rel_in) in enumerate(files):
                if time.monotonic() >= deadline:  # leave the runner time to load what was found
                    not_scanned = len(files) - i
                    break
                try:
                    size = path.stat().st_size
                except OSError:
                    errors += 1
                    continue
                if size > cap:
                    big += 1
                    continue
                scanned += 1
                extracted = f"{ex_rel}/{rel_in}"
                idx = index.get(extracted.casefold())
                obj = (idx.get("path_in_image") if idx else None) or rel_in
                ext = Path(rel_in).suffix.lower()
                externals = _externals(filename=path.name, filepath=obj.replace("/", "\\"), extension=ext)
                data = None
                hit_timeout = hit_error = False
                matches = []
                seen: set[tuple[str, str]] = set()  # one detection per (rule set, rule) and file
                for ns, rules, _count in compiled:
                    try:
                        if data is None and not str(path).isascii():
                            data = path.read_bytes()  # libyara opens ANSI paths only: hand it the bytes
                        for m in _match(rules, path, data, externals):
                            if (ns, m.rule) not in seen:  # per-file fallback compiles can repeat a rule
                                seen.add((ns, m.rule))
                                matches.append((ns, m))
                    except yara.TimeoutError:
                        hit_timeout = True
                    except Exception:  # noqa: BLE001 - yara.Error, an unreadable file
                        hit_error = True
                timeouts += hit_timeout
                errors += hit_error
                if not matches:
                    continue
                sha, md5 = (idx.get("sha256"), idx.get("md5")) if idx else (None, None)
                if not sha or not md5:
                    try:
                        d = describe_file(path, "raw")
                        sha, md5 = d.sha256, d.md5
                    except OSError:
                        sha, md5 = None, None
                        unhashed += 1
                ts = parse_ts(idx.get("mtime_utc")) if idx else None
                for ns, m in matches:
                    out.write(json.dumps(self._row(item, host, ns, m, obj, extracted, sha, md5, ts),
                                         ensure_ascii=True) + "\n")
                    n += 1
                out.flush()  # matches are rare: each reaches the disk at once (kept if the step is killed)
        rule_count = sum(c for _, _, c in compiled)
        sets = list(dict.fromkeys(ns for ns, _, _ in compiled))
        notes.append(f"{scanned} file(s) scanned with {rule_count} rule(s) from {', '.join(sets)}: "
                     f"{n} match(es)")
        if big:
            notes.append(f"{big} file(s) larger than {cap} bytes (yara_max_file_bytes) not scanned")
        if timeouts:
            notes.append(f"{timeouts} file(s) hit the {MATCH_TIMEOUT_S}s YARA scan timeout (not fully scanned)")
        if errors:
            notes.append(f"{errors} file(s) could not be scanned (YARA or read error)")
        if links:
            notes.append(f"{links} link(s) in 02_extracted were not followed")
        if unhashed:
            notes.append(f"{unhashed} matched file(s) could not be hashed: their raw_ref ends in "
                         f"#sha256={_UNHASHED}")
        if not_scanned:
            notes.append(f"{not_scanned} file(s) not scanned: the step's time budget of {budget:.0f}s was used up")
        status = "partial" if (bad or timeouts or errors or not_scanned) else "done"
        return finish(status, notes, n, {"rule_sets": sets, "files_scanned": scanned, "matches": n})

    @staticmethod
    def _row(item, host: str, ns: str, m, obj: str, extracted: str, sha: str, md5: str, ts) -> dict:
        meta = dict(getattr(m, "meta", None) or {})
        tags = [str(t) for t in getattr(m, "tags", None) or []]
        score = meta.get("score")
        shown = f"score {score}" if score is not None else "no score"
        return {
            "kind": "detection",
            "rule_id": f"{ns}:{m.rule}",
            "rule_name": m.rule,
            "severity": severity(score),
            "mitre": mitre_ids(tags, meta),
            "event": {
                "ts_utc": ts,
                "host": host or None,
                "artifact": "yara",
                "event_type": "yara_match",
                "object_path": obj,
                "message": f"YARA {m.rule} matched {obj} ({shown})",
                "extra": {"file_sha256": sha, "file_md5": md5, "extracted_path": extracted, "tags": tags,
                          "meta": {k: meta[k] for k in _META_KEYS if k in meta},
                          "strings": _strings(m)},
                "raw_ref": f"{item.evidence_id}:yara:{ns}:{m.rule}:{extracted}#sha256={sha or _UNHASHED}",
                "source_file": extracted,
            },
        }
