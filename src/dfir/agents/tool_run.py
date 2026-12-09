"""`tool_run`: an agent runs one registry-allowlisted analysis tool on one case file or folder.

The caller is an LLM that reads attacker-controlled evidence, so every value is checked before
anything is launched:

- the tool must be an ``agent: true`` registry entry of kind ``cli`` whose status is available;
- the input must be an existing path inside the case folder, under an allowed top folder, with no
  UNC/device prefix, no alternate data stream, no control character, no leading ``-`` and no
  symlink or junction on the way (``resolve_case_input``);
- options are only the entry's ``agent_options``, each validated by its kind (``build_argv``);
- the argv is a list built from the registry template (``fill_args``), never a shell string.

Outputs go to ``06_analysis/tool_run/<NNNN>_<tool>``; every file is hashed (sha256 + md5) and the
run is recorded in the activity log. ``tool_run`` never raises: a problem is an ``error: ...`` text.
"""
from __future__ import annotations

import json
import ntpath
import os
import re
import shutil
import stat
from pathlib import Path

from dfir.activity import describe_file
from dfir.toolreg.argv import fill_args, remove_flag, set_flag, with_temp
from dfir.toolreg.csvrows import CsvReader
from dfir.toolreg.proc import run_tool
from dfir.toolreg.registry import _DEVICES, _FORBIDDEN, ToolEntry, load_registry, tools_root
from dfir.toolreg.status import tool_status

TOOL_RUN_ROOTS = ("01_evidence", "02_extracted", "03_parsed", "06_analysis/tool_run")
OPEN_ROOTS_EXCLUDED = ("_system", "logs")  # used by the console open-in (Task 10)
OUT_ROOT = ("06_analysis", "tool_run")

_INT_MAX = 100000
_TOKEN_RE = re.compile(r"[A-Za-z0-9_.,-]{1,64}")
_IDS_RE = re.compile(r"[0-9,]{1,64}")
_IDS_OPTIONS = ("include_ids", "exclude_ids")
# token options that take exactly one of a fixed set of words ((tool, option) -> the words)
_ENUM_OPTIONS = {("floss", "only"): ("static", "stack", "tight", "decoded")}
_TEXT_MAX = 256
# Built-in EZ tools whose template reads a folder (-d {input_dir}) but that also take one file with
# -f. SBECmd is the exception: it only reads folders, so a single hive becomes its parent folder.
_DIR_ONLY = frozenset({"SBECmd"})
# RECmd options that dump one key (--kn) and value (--vn) instead of running a batch (--bn)
_RECMD_DIRECT = ("key", "value")
_PREVIEW_ROWS = 20
_PREVIEW_VALUE = 200
_PREVIEW_CHARS = 4000
_JSON_PARSE_MAX = 32 << 20
_LOG = "tool_run.log"
_MAX_LISTED = 50
_FORMATS = {".csv": "csv", ".json": "json", ".jsonl": "jsonl", ".txt": "text", ".log": "log"}


# --- input path ---------------------------------------------------------------------------------

def _within(path: str, base: str) -> bool:
    p, b = os.path.normcase(path), os.path.normcase(base)
    return p == b or p.startswith(b.rstrip("\\/") + os.sep)


def _matches(parts: tuple[str, ...], root: str) -> bool:
    want = [x.casefold() for x in root.split("/")]
    return len(parts) >= len(want) and [p.casefold() for p in parts[:len(want)]] == want


def resolve_case_input(case_dir: Path, value: str, allowed: tuple[str, ...] | None = TOOL_RUN_ROOTS,
                       excluded: tuple[str, ...] = ()) -> Path:
    """The resolved absolute path of ``value`` (relative to the case folder, or absolute inside it).
    ``allowed``: top folders (``a`` or ``a/b``) the path must lie under; None: any but ``excluded``.
    Raises ValueError(short reason) for anything unsafe or missing."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("empty input path")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("input path contains a control character")
    if value.startswith("-"):
        raise ValueError("input path must not start with '-'")
    if value[:2] in ("\\\\", "//", "\\/", "/\\"):
        raise ValueError("UNC and device paths (\\\\host, \\\\?\\, \\\\.\\) are not allowed")
    drive, rest = ntpath.splitdrive(value)
    if drive and not ntpath.isabs(value):
        raise ValueError("drive-relative paths (C:name) are not allowed")
    if not drive and value[:1] in ("\\", "/"):
        raise ValueError("a rooted path needs a drive letter, or give a case-relative path")
    if ":" in rest:
        raise ValueError("':' in a path component (an alternate data stream) is not allowed")
    comps = [c for c in re.split(r"[\\/]", rest) if c]
    for c in comps:
        if c not in (".", "..") and c.endswith((".", " ")):
            raise ValueError(f"path component {c!r} ends with a dot or space")
        if c.split(".")[0].rstrip(" ").upper() in _DEVICES:
            raise ValueError(f"path component {c!r} is a Windows device name")

    case_abs = os.path.normpath(os.path.abspath(str(case_dir)))
    case_real = str(Path(case_abs).resolve())
    lexical = os.path.normpath(value if drive else os.path.join(case_abs, value))
    base = next((b for b in (case_abs, case_real) if _within(lexical, b)), None)
    if base is None:
        raise ValueError("input path is outside the case folder")
    rel_parts = Path(os.path.relpath(lexical, base)).parts if os.path.normcase(lexical) != \
        os.path.normcase(base) else ()
    walk = Path(base)
    for part in rel_parts:  # no symlink or junction from the case folder down
        walk = walk / part
        if walk.is_symlink() or walk.is_junction():
            raise ValueError(f"input path goes through a link or junction ({part})")
    if not os.path.lexists(lexical):
        raise ValueError("input path does not exist")
    try:
        resolved = Path(lexical).resolve(strict=True)
        rel = resolved.relative_to(case_real)
    except (OSError, ValueError, RuntimeError):
        raise ValueError("input path is outside the case folder") from None
    if not rel.parts:
        raise ValueError("input path is the case folder itself; name a file or folder in it")
    if any(_matches(rel.parts, x) for x in excluded):
        raise ValueError(f"{rel.parts[0]} is not allowed")
    if allowed is not None and not any(_matches(rel.parts, a) for a in allowed):
        raise ValueError(f"{rel.as_posix()} is not allowed: inputs must lie under "
                         f"{', '.join(allowed)}")
    if not (resolved.is_file() or resolved.is_dir()):
        raise ValueError("input path is not a regular file or folder")
    return resolved


# --- argv -----------------------------------------------------------------------------------------

def _option_value(entry: ToolEntry, opt: str, kind: str, value, exe: Path,
                  batch_dir: Path | None) -> str | None:
    """The validated argv value of one option (None: a false bool, nothing to add)."""
    bad = f"option {opt} ({kind})"
    if kind == "bool":
        if not isinstance(value, bool):
            raise ValueError(f"{bad} must be true or false")
        return "" if value else None
    if kind == "int":
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _INT_MAX:
            raise ValueError(f"{bad} must be an integer 0..{_INT_MAX}")
        return str(value)
    if not isinstance(value, str):
        raise ValueError(f"{bad} must be a string")
    if value.startswith("-"):
        raise ValueError(f"{bad} must not start with '-'")
    if kind == "token":
        rx = _IDS_RE if opt in _IDS_OPTIONS else _TOKEN_RE
        if not rx.fullmatch(value) or (opt not in _IDS_OPTIONS and not value.strip(".")):
            what = "digits and commas" if opt in _IDS_OPTIONS else                 "1-64 of A-Z a-z 0-9 _ . , - (not only dots)"
            raise ValueError(f"{bad} must be {what}")
        words = _ENUM_OPTIONS.get((entry.name.lower(), opt))
        if words is not None and value not in words:
            raise ValueError(f"{bad} must be one single value of {', '.join(words)} (no lists)")
        return value
    if kind == "text":
        if not value or len(value) > _TEXT_MAX or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError(f"{bad} must be 1-{_TEXT_MAX} characters with no control characters")
        if Path(exe).suffix.lower() in (".cmd", ".bat") and set(value) & (_FORBIDDEN | {'"'}):
            raise ValueError(f"{bad} contains a character a batch launcher would interpret")
        return value
    if kind == "batch":
        if value in ("", ".", "..") or any(c in value for c in "/\\:\0"):
            raise ValueError(f"{bad} must be a bare file name from the tool's BatchExamples folder")
        if batch_dir is None or not Path(batch_dir).is_dir():
            raise ValueError(f"{bad}: {entry.name} has no BatchExamples folder")
        found = {p.name.casefold(): p for p in Path(batch_dir).iterdir()
                 if p.is_file() and not p.is_symlink()}
        hit = found.get(value.casefold())
        if hit is None:
            names = ", ".join(sorted(p.name for p in found.values())[:30])
            raise ValueError(f"{bad}: {value!r} is not in BatchExamples (available: {names or 'none'})")
        return os.path.abspath(hit)
    raise ValueError(f"{bad}: unknown option kind")


def build_argv(entry: ToolEntry, exe: Path, input_path: Path, out_dir: Path, options: dict | None, *,
               batch_dir: Path | None) -> list[str]:
    """The argv of one agent run: the registry template filled (``fill_args``) for one input file or
    folder, then the validated ``agent_options``. Raises ValueError."""
    if entry.run is None:
        raise ValueError(f"{entry.name} has no run template")
    if options is not None and not isinstance(options, dict):
        raise ValueError("options must be an object of option name -> value")
    inp = Path(input_path)
    is_dir = inp.is_dir()
    template = list(entry.run.args)
    kw: dict = {"input": inp, "input_dir": inp if is_dir else inp.parent}
    if entry.run.input_flag_mode in ("file", "each_file"):
        if is_dir:
            raise ValueError(f"{entry.name} takes one file, not a folder")
    elif not is_dir:  # dir mode, one file
        i = _file_flag_at(entry)
        if i is not None:
            template[i:i + 2] = ["-f", "{input}"]  # EZ tools take one file with -f
        # otherwise the file's folder is the input folder (see parent_fallback)
    out_file = Path(out_dir) / f"{entry.name.lower()}.{_out_ext(entry)}"
    argv = fill_args(tuple(template), exe=Path(exe), out_dir=Path(out_dir), name=entry.name.lower(),
                     out_file=out_file, **kw)
    batch_flag, direct = _recmd_mode(entry, options)
    if direct and batch_flag:  # RECmd --kn/--vn: the template's batch would take precedence
        argv = remove_flag(argv, batch_flag)
    for opt, value in (options or {}).items():
        spec = entry.agent_options.get(opt) if isinstance(opt, str) else None
        if spec is None:
            allowed = ", ".join(entry.agent_options) or "none"
            raise ValueError(f"unknown option {opt!r} for {entry.name} (options: {allowed})")
        val = _option_value(entry, opt, spec["kind"], value, Path(exe), batch_dir)
        if val is None:
            continue
        if spec["kind"] == "bool":
            if spec["flag"] not in argv:
                argv.append(spec["flag"])
        else:
            argv = set_flag(argv, spec["flag"], val)
    return argv


def _recmd_mode(entry: ToolEntry, options) -> tuple[str | None, bool]:
    """(the batch option's flag, True when RECmd is asked for one key/value instead of a batch).
    RECmd runs a batch (--bn) or dumps one key (--kn, optionally one value --vn): with both, the
    batch wins and the key is ignored, so both are refused; --vn alone is refused by RECmd itself."""
    if entry.name != "RECmd" or not isinstance(options, dict):
        return None, False
    batch_flag = next((s["flag"] for s in entry.agent_options.values() if s["kind"] == "batch"), None)
    direct = [o for o in _RECMD_DIRECT if o in options]
    batch_given = any(isinstance(o, str) and (entry.agent_options.get(o) or {}).get("kind") == "batch"
                      for o in options)
    if direct and batch_given:
        raise ValueError("RECmd: use either batch or key/value, not both")
    if "value" in options and "key" not in options:
        raise ValueError("RECmd: value needs key (the key that holds the value)")
    return batch_flag, bool(direct)


def _file_flag_at(entry: ToolEntry) -> int | None:
    """Index of ``-d {input_dir}`` in a built-in EZ template that also takes one file with ``-f``."""
    t = entry.run.args if entry.run is not None else ()
    i = next((n for n in range(len(t) - 1) if t[n] == "-d" and t[n + 1] == "{input_dir}"), None)
    if i is None or not entry.origin.startswith("builtin:") or entry.ez is None or entry.name in _DIR_ONLY:
        return None
    return i


def parent_fallback(entry: ToolEntry, input_path: Path) -> Path | None:
    """The folder a dir-mode tool gets for one file it cannot take by itself (the file's parent),
    else None."""
    inp = Path(input_path)
    if entry.run is None or entry.run.input_flag_mode != "dir" or inp.is_dir() or _file_flag_at(entry) is not None:
        return None
    return inp.parent


def _too_broad(case_dir: Path, folder: Path) -> bool:
    """Is ``folder`` an allowed root itself, or an evidence item's top folder (``<root>/<label>``)?"""
    try:
        parts = Path(folder).resolve().relative_to(Path(case_dir).resolve()).parts
    except ValueError:
        return True
    for root in TOOL_RUN_ROOTS:
        want = len(root.split("/"))
        per_item = 1 if root in ("01_evidence", "02_extracted", "03_parsed") else 0
        if _matches(parts, root) and len(parts) <= want + per_item:
            return True
    return False


def _out_ext(entry: ToolEntry) -> str:
    fmt = entry.output.format if entry.output is not None else "raw"
    return fmt if fmt in ("csv", "json", "jsonl") else "out"


# --- outputs --------------------------------------------------------------------------------------

def _format(p: Path) -> str:
    return _FORMATS.get(p.suffix.lower(), "raw")


def _cut(v: str) -> str:
    v = (v or "").replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("|", "\\|")
    return v if len(v) <= _PREVIEW_VALUE else v[:_PREVIEW_VALUE] + "…"


def _csv_info(p: Path) -> tuple[int | None, str]:
    """(row count, preview: header + first rows)."""
    try:
        reader = CsvReader(p)
        header: list[str] | None = None
        lines: list[str] = []
        for _, rec in reader:
            if header is None:
                header = list(rec)
                lines.append(" | ".join(_cut(h) for h in header))
            if len(lines) <= _PREVIEW_ROWS:
                lines.append(" | ".join(_cut(v) for v in rec.values()))
        if header is None:
            return reader.rows, "(no rows)"
        more = reader.rows - (len(lines) - 1)
        if more > 0:
            lines.append(f"... {more} more row(s)")
        return reader.rows, "\n".join(lines)
    except OSError as e:
        return None, f"(cannot read: {e})"


def _head(p: Path) -> str:
    try:
        with open(p, "r", encoding="utf-8-sig", errors="replace") as fh:
            text = fh.read(_PREVIEW_CHARS + 1)
    except OSError as e:
        return f"(cannot read: {e})"
    return text if len(text) <= _PREVIEW_CHARS else text[:_PREVIEW_CHARS] + "\n[preview cut]"


def _json_preview(p: Path) -> str:
    keys = "keys: (not parsed: file too large)"
    try:
        if p.stat().st_size <= _JSON_PARSE_MAX:
            data = json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
            if isinstance(data, dict):
                names = [str(k) for k in data]
                keys = "keys: " + ", ".join(names[:50]) + (" ..." if len(names) > 50 else "")
            elif isinstance(data, list):
                keys = f"a list of {len(data)} item(s)"
            else:
                keys = f"a JSON {type(data).__name__}"
    except (OSError, ValueError) as e:
        keys = f"keys: (not valid JSON: {type(e).__name__})"
    return keys + "\n" + _head(p)


def _jsonl_rows(p: Path) -> int | None:
    try:
        with open(p, "rb") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return None


def _files(out_dir: Path) -> tuple[list[Path], int]:
    """(regular files under ``out_dir``, links skipped): a symlink or junction the tool made is
    never followed, hashed or previewed."""
    files, links, stack = [], 0, [Path(out_dir)]
    while stack:
        try:
            entries = list(os.scandir(stack.pop()))
        except OSError:
            continue
        for e in entries:
            if e.is_symlink() or e.is_junction():
                links += 1
            elif e.is_dir(follow_symlinks=False):
                stack.append(Path(e.path))
            elif e.is_file(follow_symlinks=False):
                files.append(Path(e.path))
    return files, links


def _collect(out_dir: Path) -> tuple[list, dict, int]:
    """(described outputs, tool outputs first and the log last; {path: preview} of the first;
    number of links skipped)."""
    found, links = _files(out_dir)
    files = sorted(found, key=lambda p: (p.name == _LOG, p.relative_to(out_dir).as_posix().lower()))
    described, preview = [], {}
    for p in files:
        fmt = _format(p)
        rows, pv = None, None
        if p.name == _LOG:
            fmt = "log"
        elif fmt == "csv":
            rows, pv = _csv_info(p)
        elif fmt == "jsonl":
            rows = _jsonl_rows(p)
        if p.name != _LOG and not preview:
            if pv is None:
                pv = _json_preview(p) if fmt == "json" else _head(p)
            preview[p] = pv
        described.append(describe_file(p, fmt, rows))
    return described, preview, links


def _log_tail(log: Path, n: int = 1500) -> str:
    try:
        data = log.read_bytes()[-n:]
    except OSError:
        return ""
    return data.decode("utf-8", errors="replace").strip()


# --- the tool ---------------------------------------------------------------------------------------

def _rel(case_dir: Path, p: Path) -> str:
    """``p`` relative to the case folder; its bare name when outside (never a host path)."""
    try:
        return Path(p).resolve().relative_to(Path(case_dir).resolve()).as_posix()
    except (ValueError, OSError):
        return Path(p).name


_ABS_PATH = re.compile(r"(?:\b[A-Za-z]:[\\/]|\\\\|//)[^\s'\"<>|]*")


def _scrub(text: str, case_dir: Path, settings, exe: Path | None = None) -> str:
    """``text`` with no host path: the case folder prefix dropped (case-relative paths stay), the
    tools folder and exe folder shown as ``<tools>``, any other absolute path as ``<path>``."""
    subs: list[tuple[str, str]] = []
    for base in {os.path.abspath(str(case_dir)), str(Path(case_dir).resolve())}:
        subs.append((base, ""))
    tool_dirs = [tools_root(settings)] + ([Path(exe).parent] if exe is not None else [])
    for d in tool_dirs:
        for base in {os.path.abspath(str(d)), str(Path(d).resolve())}:
            subs.append((base, "<tools>"))
    for base, new in sorted(subs, key=lambda s: -len(s[0])):  # the longest prefix first
        for b in {base, base.replace("\\", "/")}:
            text = re.sub(re.escape(b) + (r"[\\/]?" if not new else ""), new, text, flags=re.IGNORECASE)
    return _ABS_PATH.sub("<path>", text)


def _find(settings, tool) -> ToolEntry:
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError("tool must be a tool name")
    reg = load_registry(settings)
    agent = [e for e in reg.agent_tools() if e.kind == "cli" and e.run is not None]
    entry = next((e for e in agent if e.name == tool), None) or \
        next((e for e in agent if e.name.casefold() == tool.casefold()), None)
    if entry is None:
        names = ", ".join(sorted(e.name for e in agent)) or "none"
        if reg.get(tool) is not None:
            raise ValueError(f"{tool} is not agent-callable (agent tools: {names})")
        raise ValueError(f"unknown tool {tool!r} (agent tools: {names})")
    return entry


def _claim_out_dir(root: Path, tool: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    nums = [int(m.group(1)) for p in root.iterdir() if (m := re.match(r"(\d{4,})_", p.name))]
    n = max(nums, default=0) + 1
    while True:
        d = root / f"{n:04d}_{tool.lower()}"
        try:
            d.mkdir()
            return d
        except FileExistsError:
            n += 1


def run_request(case_dir: Path, settings, tool, input_path, options, *, agent: str,
                activity=None) -> tuple[bool, str]:
    """(ok, text) of one agent tool run; never raises. ok is False when nothing usable ran."""
    try:
        ok, text = _run(Path(case_dir), settings, tool, input_path, options, agent=agent, activity=activity)
    except Exception as e:  # noqa: BLE001 - an agent tool never raises into the loop
        ok, text = False, f"error: tool_run failed: {type(e).__name__}: {e}"
    if not ok:  # what the model reads about a refusal or failure names no host path
        try:
            text = _scrub(text, Path(case_dir), settings)
        except Exception:  # noqa: BLE001
            text = _ABS_PATH.sub("<path>", text)
    return ok, text


def tool_run(case_dir: Path, settings, tool: str, input_path: str, options: dict | None, *,
             agent: str, activity=None) -> str:
    """Run one allowlisted registry tool on one case input; the result text (``error: ...`` when it
    was refused or could not run). Never raises."""
    return run_request(case_dir, settings, tool, input_path, options, agent=agent, activity=activity)[1]


def _run(case_dir: Path, settings, tool, input_path, options, *, agent, activity) -> tuple[bool, str]:
    try:
        entry = _find(settings, tool)
        st = tool_status(entry.name, settings)
        if not st.available or st.exe is None:  # the detail names host paths: the reason code only
            raise ValueError(f"{entry.name} is not available ({st.reason}); `dfir doctor` shows the fix")
        inp = resolve_case_input(case_dir, input_path)
        folder = parent_fallback(entry, inp)
        if folder is not None and _too_broad(case_dir, folder):
            raise ValueError(f"{entry.name} reads whole folders (recursively) and would get "
                             f"{_rel(case_dir, folder)}, which is too broad: give a narrower folder "
                             f"that holds the file")
        exe = Path(st.exe)
        batch_dir = exe.parent / "BatchExamples"
        opts = dict(options) if isinstance(options, dict) else options
        batch_opt = next((k for k, s in entry.agent_options.items() if s["kind"] == "batch"), None)
        if entry.name == "RECmd" and batch_opt and (opts is None or isinstance(opts, dict)) \
                and batch_opt not in (opts or {}) and not any(k in (opts or {}) for k in _RECMD_DIRECT):
            # RECmd runs the pipeline step's batch (settings.ez_recmd_batch) unless the agent chose a
            # batch, or one key/value instead (build_argv then drops the template's --bn)
            opts = {**(opts or {}), batch_opt: str(getattr(settings, "ez_recmd_batch", "") or "DFIRBatch.reb")}
        out_root = Path(case_dir).joinpath(*OUT_ROOT)
        # validate everything (argv included) before a folder is claimed or anything launched
        build_argv(entry, exe, inp, out_root / f"0000_{entry.name.lower()}", opts, batch_dir=batch_dir)
    except ValueError as e:
        return False, f"error: {e}"
    out_dir = _claim_out_dir(out_root, entry.name)
    # a tool that copies the databases it opens (TEMP_COPY_TOOLS) copies them into a scratch folder
    # next to the output folder (inside the case, never listed as an output), removed after the run
    scratch = out_dir.with_name(out_dir.name + ".tmp")
    argv = with_temp(build_argv(entry, exe, inp, out_dir, opts, batch_dir=batch_dir), entry.name, scratch)
    timeout = entry.run.timeout_s or getattr(settings, "tool_run_timeout_s", None) or 600
    log = out_dir / _LOG
    stdout_path = out_dir / entry.run.stdout if entry.run.stdout else None
    run = run_tool(argv, cwd=exe.parent, log_path=log, timeout_s=timeout, stdout_path=stdout_path)
    notes = []
    scratch_left = _remove_scratch(scratch)
    if scratch_left:
        notes.append(f"scratch folder {_rel(case_dir, scratch)} could not be removed ({scratch_left})")
    described, preview, links = _collect(out_dir)
    if links:
        notes.append(f"{links} link(s) in the output folder were not followed")
    produced = [o for o in described if o.file != _LOG and (o.size_bytes or 0) > 0]
    if run.timed_out:
        status, what = ("partial" if produced else "failed"), f"timed out after {timeout}s"
    elif run.error is not None:
        status, what = "failed", "could not run: " + _scrub(run.error, case_dir, settings, exe)
    elif run.returncode == 0:
        status, what = "done", "exit 0"
    else:
        status, what = ("partial" if produced else "failed"), f"exit {run.returncode}"
    in_rel = _rel(case_dir, inp)
    message = f"{entry.name} on {in_rel}: {what}, {len(produced)} output file(s)"
    if notes:
        message += "; " + "; ".join(notes)
    if activity is not None:
        try:
            activity.event("analysis", "tool", agent, "tool_run", status=status, tool=entry.name,
                           tool_version=st.version, command=argv, inputs=[{"path": in_rel}],
                           outputs=described, message=message,
                           error=None if status == "done" else what)
        except Exception:  # noqa: BLE001 - the activity log reports its own failures
            pass
    lines = [("error: " if status == "failed" else "") + f"tool_run: {entry.name} {st.version or '(version unknown)'}",
             f"status: {status} ({what}) in {run.duration_s:g}s",
             f"input: {in_rel}",
             f"output folder: {_rel(case_dir, out_dir)}",
             "outputs (recorded in the activity log):"]
    for o in described[:_MAX_LISTED]:
        rows = f" rows={o.rows}" if o.rows is not None else ""
        lines.append(f"- {_rel(case_dir, Path(o.path))} [{o.format}] size={o.size_bytes}{rows} "
                     f"sha256={o.sha256} md5={o.md5}")
    if len(described) > _MAX_LISTED:
        lines.append(f"... {len(described) - _MAX_LISTED} more file(s)")
    lines += [f"note: {n}" for n in notes]
    for p, pv in preview.items():
        lines += ["", f"preview of {p.name}:", pv]
    if status != "done" or not preview:
        # a failed run, or a successful one that wrote no file besides the log (RECmd --kn prints to
        # the console): the log is all there is to show
        tail = _scrub(_log_tail(log), case_dir, settings, exe)
        if tail:
            lines += ["", "tool log (tail):" if status != "done" else f"preview of {_LOG} (tail):", tail]
    return status != "failed", "\n".join(lines)


def _force_remove(func, path, _exc) -> None:
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    func(path)


def _remove_scratch(scratch: Path) -> str:
    """Remove the scratch folder (best effort); '' when it is gone, else the reason."""
    if not os.path.lexists(scratch):
        return ""
    p = Path(scratch)
    try:
        if p.is_symlink():
            os.unlink(p)
        elif p.is_junction():
            os.rmdir(p)  # the link only, never what it points at
        else:
            shutil.rmtree(p, onexc=_force_remove)  # does not descend into links
    except OSError as e:
        return type(e).__name__
    return "" if not os.path.lexists(scratch) else "still present"
