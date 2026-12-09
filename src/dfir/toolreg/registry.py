"""The tool registry: one declarative entry per analysis tool (how to download, verify, install and
run it, and how its output becomes rows).

Built-in entries ship as package data (``builtin/*.yaml``); a problem there is a bug in the package
and raises. User entries are read from ``settings.user_tools_dir`` (``config/tools``); a bad user
file or entry is skipped and reported in ``Registry.problems``. The installer, doctor, the pipeline
and the agent's ``tool_run`` all read the registry.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import yaml

from dfir.case_folder import repo_root

BUILTIN_DIR = Path(__file__).resolve().parent / "builtin"
KINDS = ("cli", "gui", "rules", "pip")
FAMILIES = ("eventlogs", "execution", "persistence", "filesystem", "user_activity", "browser",
            "network", "malware")
OPTION_KINDS = ("int", "token", "text", "bool", "batch")
INPUT_MODES = ("dir", "file", "each_file")
OUTPUT_FORMATS = ("csv", "json", "jsonl", "raw")
PLACEHOLDERS = ("input", "input_dir", "out_dir", "out_file", "name", "exe_dir")

_KEYS = ("name", "version", "kind", "description", "source", "authenticode", "install", "optional",
         "family", "pipeline", "agent", "agent_options", "run", "output", "ez", "package", "module")
_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_PART_RE = re.compile(r"[A-Za-z0-9_.-]+")
_FLAG_RE = re.compile(r"--?[A-Za-z0-9][A-Za-z0-9_-]*")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_PLACEHOLDER_RE = re.compile(r"\{([^{}]*)\}")
_EXE_RE = re.compile(r"[A-Za-z0-9_.-]+\.exe", re.IGNORECASE)
# PEP 508 name, optional extras, then one or more version clauses (no URL, no markers)
_VERSION_CLAUSE = r"(?:===|==|!=|~=|<=|>=|<|>)\s*[A-Za-z0-9.*+!_-]+"
_PIP_REQ_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
                         r"(?:\[[A-Za-z0-9._-]+(?:\s*,\s*[A-Za-z0-9._-]+)*\])?"
                         rf"\s*{_VERSION_CLAUSE}(?:\s*,\s*{_VERSION_CLAUSE})*")
_FORBIDDEN = frozenset("&|<>^%!`\0")
_DEVICES = frozenset({"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                      *(f"LPT{i}" for i in range(1, 10))})


class ReadOnlyDict(dict):
    """A dict that refuses changes (and still pickles)."""

    def _readonly(self, *args, **kwargs):
        raise TypeError("registry mappings are read-only")

    __setitem__ = __delitem__ = __ior__ = clear = pop = popitem = setdefault = update = _readonly

    def __hash__(self):
        return hash(frozenset(self.items()))

    def __reduce__(self):
        return (ReadOnlyDict, (dict(self),))


def _freeze(value):
    if isinstance(value, dict):
        return ReadOnlyDict({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    return value


@dataclass(frozen=True)
class Source:
    url: str | None
    github: ReadOnlyDict | None   # {repo, tag, asset}
    sha256: str | None            # pinned archive hash (lower-case hex)
    offline_name: str | None      # archive file name looked up in an offline folder


@dataclass(frozen=True)
class Install:
    dir: str                      # relative to the tools root, / separated
    exe: str | None
    data_dirs: tuple[str, ...]
    rules_glob: str | None


@dataclass(frozen=True)
class RunSpec:
    args: tuple[str, ...]
    input_flag_mode: str
    inputs: tuple[str, ...]
    stdout: str | None
    timeout_s: int | None


@dataclass(frozen=True)
class OutputSpec:
    format: str
    glob: str | None
    records: str | None
    artifact: str | None
    ts: tuple[str, ...]
    fields: ReadOnlyDict


@dataclass(frozen=True)
class ToolEntry:
    name: str
    version: str | None
    kind: str
    description: str
    source: Source
    authenticode: tuple[str, ...]
    install: Install
    optional: bool
    family: str | None
    pipeline: bool
    agent: bool
    agent_options: ReadOnlyDict   # option name -> {flag, kind}
    run: RunSpec | None
    output: OutputSpec | None
    ez: ReadOnlyDict | None
    package: str | None
    module: str | None
    origin: str                   # "builtin:<file>" | "user:<file>"

    def archive_url(self) -> str | None:
        if self.source.url:
            return self.source.url
        g = self.source.github
        if g:
            return f"https://github.com/{g['repo']}/releases/download/{g['tag']}/{g['asset']}"
        return None


@dataclass
class Registry:
    entries: dict[str, ToolEntry] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    def get(self, name: str) -> ToolEntry | None:
        return self.entries.get(name)

    def of_kind(self, *kinds: str) -> list[ToolEntry]:
        return [e for e in self.entries.values() if e.kind in kinds]

    def pipeline_tools(self) -> list[ToolEntry]:
        return [e for e in self.entries.values() if e.pipeline]

    def agent_tools(self) -> list[ToolEntry]:
        return [e for e in self.entries.values() if e.agent]


# --- validation -------------------------------------------------------------------------------

def _mapping(value, what: str, keys: tuple[str, ...]) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be a mapping")
    unknown = [str(k) for k in value if k not in keys]
    if unknown:
        raise ValueError(f"{what}: unknown key(s) {', '.join(unknown)}")
    return value


def _opt_str(value, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError(f"{what} must be a non-empty string")
    return value


def _str_list(value, what: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() and "\0" not in v
                                              for v in value):
        raise ValueError(f"{what} must be a list of non-empty strings")
    return tuple(value)


def _bool(value, what: str, default: bool = False) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError(f"{what} must be true or false")
    return value


def _plain(name: str) -> bool:
    """Not empty, not `.`/`..`, no trailing dot or space (Windows drops them) and not a Windows
    device name (CON, NUL, COM1, ...)."""
    return (name not in ("", ".", "..") and not name.endswith((".", " "))
            and name.split(".")[0].upper() not in _DEVICES)


def _bare_name(value, what: str) -> str:
    """A file or folder name with no path in it."""
    if not isinstance(value, str) or not _plain(value) or any(c in value for c in "/\\:\0"):
        raise ValueError(f"{what} must be a bare file name, not {value!r}")
    return value


def _rel_path(value, what: str) -> str:
    """A relative, / separated path of plain names: no `..`, no drive, no device."""
    if not isinstance(value, str) or not value or "\\" in value or ":" in value or value.startswith("/"):
        raise ValueError(f"{what} must be a relative / separated path, not {value!r}")
    parts = PurePosixPath(value).parts
    if not parts or any(not _plain(p) or not _PART_RE.fullmatch(p) for p in parts):
        raise ValueError(f"{what} must be a relative path of plain names, not {value!r}")
    return "/".join(parts)


def _check_arg(arg) -> str:
    if not isinstance(arg, str):
        raise ValueError(f"run.args must all be strings, got {arg!r}")
    bad = sorted(set(arg) & _FORBIDDEN)
    if bad:
        raise ValueError(f"run.args item {arg!r} contains forbidden character(s) {''.join(bad)!r}")
    for m in _PLACEHOLDER_RE.finditer(arg):
        if m.group(1) not in PLACEHOLDERS:
            raise ValueError(f"run.args item {arg!r} has unknown placeholder {{{m.group(1)}}} "
                             f"(allowed: {', '.join('{' + p + '}' for p in PLACEHOLDERS)})")
    rest = _PLACEHOLDER_RE.sub("", arg)
    if "{" in rest or "}" in rest:
        raise ValueError(f"run.args item {arg!r} has an unmatched brace")
    return arg


def _source(raw, kind: str) -> Source:
    s = _mapping(raw, "source", ("url", "github", "sha256", "offline_name"))
    url, github = s.get("url"), s.get("github")
    if url is not None:
        if not isinstance(url, str) or not url.startswith("https://") or any(c.isspace() for c in url):
            raise ValueError(f"source.url must be an https:// URL, not {url!r}")
    if github is not None:
        g = _mapping(github, "source.github", ("repo", "tag", "asset"))
        if not (isinstance(g.get("repo"), str) and _REPO_RE.fullmatch(g["repo"])):
            raise ValueError("source.github.repo must be <owner>/<repo>")
        if not (isinstance(g.get("tag"), str) and _PART_RE.fullmatch(g["tag"])):
            raise ValueError("source.github.tag must be a tag name (quote numeric tags)")
        _bare_name(g.get("asset"), "source.github.asset")
        github = ReadOnlyDict(g)
    if url is not None and github is not None:
        raise ValueError("source: give url or github, not both")
    if kind != "pip" and url is None and github is None:
        raise ValueError("source needs url or github")
    sha = s.get("sha256")
    if sha is not None:
        if not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha.lower()):
            raise ValueError("source.sha256 must be 64 hex characters, in quotes")
        sha = sha.lower()
    offline = s.get("offline_name")
    if offline is None:
        offline = github["asset"] if github else (url.split("?")[0].rsplit("/", 1)[-1] if url else None)
    if offline is not None:
        offline = _bare_name(offline, "source.offline_name")
    return Source(url=url, github=github, sha256=sha, offline_name=offline)


def _install(raw, kind: str, name: str) -> Install:
    i = _mapping(raw, "install", ("dir", "exe", "data_dirs", "rules_glob"))
    exe = i.get("exe")
    if exe is not None and not (isinstance(exe, str) and _EXE_RE.fullmatch(exe) and _plain(exe)):
        # only a real .exe: .bat/.cmd would run through cmd.exe, and Authenticode covers .exe files
        raise ValueError(f"install.exe must be a bare <name>.exe file name, not {exe!r}")
    if kind in ("cli", "gui") and exe is None:
        raise ValueError(f"install.exe is required for kind {kind}")
    rules_glob = i.get("rules_glob")
    if rules_glob is not None:
        if not isinstance(rules_glob, str) or "\0" in rules_glob:
            raise ValueError("install.rules_glob must be a string")
        parts = PurePosixPath(rules_glob).parts
        if (not parts or "\\" in rules_glob or ":" in rules_glob or rules_glob.startswith("/")
                or ".." in parts):
            raise ValueError(f"install.rules_glob must be a relative glob, not {rules_glob!r}")
    if kind == "rules" and rules_glob is None:
        raise ValueError("install.rules_glob is required for kind rules")
    data_dirs = tuple(_bare_name(d, "install.data_dirs item")
                      for d in _str_list(i.get("data_dirs"), "install.data_dirs"))
    return Install(dir=_rel_path(i.get("dir", name), "install.dir"), exe=exe, data_dirs=data_dirs,
                   rules_glob=rules_glob)


def _agent_options(raw) -> ReadOnlyDict:
    if raw is not None and not isinstance(raw, dict):
        raise ValueError("agent_options must be a mapping")
    out = {}
    for opt, spec in (raw or {}).items():
        if not isinstance(opt, str) or not opt.isascii() or not opt.isidentifier():
            raise ValueError(f"agent_options name {opt!r} must be an identifier")
        spec = _mapping(spec, f"agent_options.{opt}", ("flag", "kind"))
        flag, okind = spec.get("flag"), spec.get("kind")
        if not (isinstance(flag, str) and _FLAG_RE.fullmatch(flag)):
            raise ValueError(f"agent_options.{opt}.flag must be a -x or --name flag, not {flag!r}")
        if okind not in OPTION_KINDS:
            raise ValueError(f"agent_options.{opt}.kind must be one of {', '.join(OPTION_KINDS)}")
        out[opt] = ReadOnlyDict({"flag": flag, "kind": okind})
    return ReadOnlyDict(out)


def _run(raw) -> RunSpec | None:
    if raw is None:
        return None
    r = _mapping(raw, "run", ("args", "input_flag_mode", "inputs", "stdout", "timeout_s"))
    args = r.get("args")
    if not isinstance(args, list):
        raise ValueError("run.args must be a list of strings")
    mode = r.get("input_flag_mode", "dir")
    if mode not in INPUT_MODES:
        raise ValueError(f"run.input_flag_mode must be one of {', '.join(INPUT_MODES)}")
    stdout = r.get("stdout")
    if stdout is not None:
        stdout = _bare_name(stdout, "run.stdout")
    timeout = r.get("timeout_s")
    if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0):
        raise ValueError("run.timeout_s must be a positive integer")
    inputs = tuple(_check_input(p) for p in _str_list(r.get("inputs"), "run.inputs"))
    return RunSpec(args=tuple(_check_arg(a) for a in args), input_flag_mode=mode,
                   inputs=inputs, stdout=stdout, timeout_s=timeout)


def _check_input(pattern: str) -> str:
    """A ``run.inputs`` glob stays under the drive root it is applied to: / separated, relative, no
    ``..`` segment (brace alternatives included), no drive letter or ``:`` stream, no backslash."""
    bad = None
    if pattern.startswith("/"):
        bad = "must be relative (no leading /)"
    elif "\\" in pattern:
        bad = "must use / separators (no backslash)"
    elif ":" in pattern:
        bad = "must not name a drive or a : stream"
    elif ".." in re.split(r"[/{},]", pattern):
        bad = "must not contain a .. segment"
    if bad:
        raise ValueError(f"run.inputs item {pattern!r} {bad}: it is a glob under each drive root of 02_extracted")
    return pattern


def _output(raw) -> OutputSpec | None:
    if raw is None:
        return None
    o = _mapping(raw, "output", ("format", "glob", "records", "artifact", "ts", "fields"))
    fmt = o.get("format", "raw")
    if fmt not in OUTPUT_FORMATS:
        raise ValueError(f"output.format must be one of {', '.join(OUTPUT_FORMATS)}")
    fields = o.get("fields") or {}
    if not isinstance(fields, dict) or not all(
            isinstance(k, str) and (v is None or isinstance(v, str)) for k, v in fields.items()):
        raise ValueError("output.fields must map row field names to a column name, a template or null")
    return OutputSpec(format=fmt, glob=_opt_str(o.get("glob"), "output.glob"),
                      records=_opt_str(o.get("records"), "output.records"),
                      artifact=_opt_str(o.get("artifact"), "output.artifact"),
                      ts=_str_list(o.get("ts"), "output.ts"), fields=ReadOnlyDict(fields))


def _ez(raw) -> ReadOnlyDict | None:
    if raw is None:
        return None
    ez = _mapping(raw, "ez", ("step", "engine_keys", "gui_opens"))
    step = ez.get("step")
    if step is not None and not (isinstance(step, str) and step.isascii() and step.isidentifier()):
        raise ValueError("ez.step must be an identifier")
    keys = ez.get("engine_keys") or {}
    if not isinstance(keys, dict):
        raise ValueError("ez.engine_keys must be a mapping")
    for key, spec in keys.items():
        spec = _mapping(spec, f"ez.engine_keys.{key}", ("dissect_prefixes", "fallback"))
        if not _str_list(spec.get("dissect_prefixes"), f"ez.engine_keys.{key}.dissect_prefixes"):
            raise ValueError(f"ez.engine_keys.{key}.dissect_prefixes must not be empty")
        _str_list(spec.get("fallback"), f"ez.engine_keys.{key}.fallback")
    opens = _str_list(ez.get("gui_opens"), "ez.gui_opens")
    if any(p != p.lower() for p in opens):
        raise ValueError("ez.gui_opens patterns must be lower-case")
    return _freeze({"step": step, "engine_keys": keys, "gui_opens": list(opens)})


def _check(raw, origin: str, name: str) -> ToolEntry:
    e = _mapping(raw, "entry", _KEYS)
    if not (isinstance(name, str) and _NAME_RE.fullmatch(name)) or set(name) == {"."}:
        raise ValueError("name must be 1-64 of A-Z a-z 0-9 _ . - (and not only dots)")
    kind = e.get("kind")
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}, not {kind!r}")
    if kind == "pip" and not origin.startswith("builtin:"):
        raise ValueError("kind pip is reserved for built-in entries")
    version = e.get("version")
    if version is not None and not isinstance(version, str):
        raise ValueError("version must be a string (quote numbers)")
    description = e.get("description") or ""
    if not isinstance(description, str):
        raise ValueError("description must be a string")
    source = _source(e.get("source"), kind)
    signers = _str_list(e.get("authenticode"), "authenticode")
    if kind in ("cli", "gui") and not source.sha256 and not signers:
        raise ValueError("needs source.sha256 (the pinned archive hash) or authenticode signers")
    if kind == "rules" and not source.sha256:
        raise ValueError("kind rules needs source.sha256 (Authenticode only covers .exe files)")
    family = e.get("family")
    if family is not None and family not in FAMILIES:
        raise ValueError(f"family must be one of {', '.join(FAMILIES)}, not {family!r}")
    run, output = _run(e.get("run")), _output(e.get("output"))
    pipeline, agent = _bool(e.get("pipeline"), "pipeline"), _bool(e.get("agent"), "agent")
    if pipeline and (kind != "cli" or run is None or output is None):
        raise ValueError("pipeline: true needs kind cli, run and output")
    if agent and (kind != "cli" or run is None):
        raise ValueError("agent: true needs kind cli and run")
    ez = e.get("ez")
    if ez is not None and not origin.startswith("builtin:"):
        raise ValueError("the ez block is reserved for built-in entries")
    package, module = _opt_str(e.get("package"), "package"), _opt_str(e.get("module"), "module")
    if kind == "pip":
        if package is None or not _PIP_REQ_RE.fullmatch(package.strip()):
            raise ValueError(f"kind pip needs package: a name with a version specifier such as "
                             f"'name>=1.2,<2' (no URL, no @, no options), not {package!r}")
        if module is None or not all(p.isascii() and p.isidentifier() for p in module.split(".")):
            raise ValueError(f"kind pip needs module: a dotted import name, not {module!r}")
    return ToolEntry(
        name=name, version=version, kind=kind, description=description, source=source,
        authenticode=signers, install=_install(e.get("install"), kind, name),
        optional=_bool(e.get("optional"), "optional"), family=family, pipeline=pipeline, agent=agent,
        agent_options=_agent_options(e.get("agent_options")), run=run, output=output, ez=_ez(ez),
        package=package, module=module, origin=origin)


def check_entry(raw: dict, origin: str) -> ToolEntry:
    """Validate one registry entry; raises ValueError("<origin>: <name>: <reason>")."""
    name = raw.get("name") if isinstance(raw, dict) else None
    try:
        return _check(raw, origin, name)
    except ValueError as e:
        raise ValueError(f"{origin}: {name if name is not None else '?'}: {e}") from None


# --- loading ----------------------------------------------------------------------------------

def _yaml_files(folder: Path | None) -> list[Path]:
    if folder is None or not folder.is_dir():
        return []
    return sorted((p for p in folder.iterdir() if p.suffix.lower() in (".yaml", ".yml") and p.is_file()),
                  key=lambda p: p.name)


def _file_items(path: Path, origin: str) -> list:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise ValueError(f"{origin}: cannot read: {type(e).__name__}: {e}") from None
    if data is None:
        return []
    if not isinstance(data, dict) or set(data) - {"tools"} or not isinstance(data.get("tools") or [], list):
        raise ValueError(f"{origin}: the file must hold `tools: [ ... ]` and nothing else")
    return data.get("tools") or []


def _dir_clash(entry: ToolEntry, entries: dict[str, ToolEntry]) -> str | None:
    """Name of an entry whose install folder is, contains or lies inside this one's."""
    if entry.kind == "pip":
        return None
    mine = entry.install.dir.lower()
    for other in entries.values():
        theirs = other.install.dir.lower()
        if other.kind != "pip" and (mine == theirs or mine.startswith(theirs + "/")
                                    or theirs.startswith(mine + "/")):
            return other.name
    return None


def _add(reg: Registry, entry: ToolEntry) -> None:
    for other in reg.entries.values():
        if other.name.lower() == entry.name.lower():
            by = "a built-in tool" if other.origin.startswith("builtin:") else other.origin
            raise ValueError(f"{entry.origin}: {entry.name}: name already used by {by}")
    clash = _dir_clash(entry, reg.entries)
    if clash:
        raise ValueError(f"{entry.origin}: {entry.name}: install.dir {entry.install.dir} overlaps "
                         f"the install folder of {clash}")
    reg.entries[entry.name] = entry


_CACHE: dict[tuple, Registry] = {}


def _fingerprint(files: list[Path]) -> tuple:
    out = []
    for p in files:
        try:
            st = p.stat()
            out.append((p.name, st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((p.name, None, None))
    return tuple(out)


def load_registry(settings=None, *, builtin_dir: Path | None = None,
                  user_dir: Path | None = None) -> Registry:
    """Built-in entries (files sorted by name), then the user's (``user_dir``, else
    ``settings.user_tools_dir``). Cached by (folders, file names, mtimes, sizes)."""
    bdir = Path(builtin_dir) if builtin_dir is not None else BUILTIN_DIR
    if user_dir is None and settings is not None:
        user_dir = getattr(settings, "user_tools_dir", None)
    udir = Path(user_dir) if user_dir is not None else None
    bfiles, ufiles = _yaml_files(bdir), _yaml_files(udir)
    key = (str(bdir), str(udir), _fingerprint(bfiles), _fingerprint(ufiles))
    if key in _CACHE:
        return _CACHE[key]
    reg = Registry()
    for path in bfiles:  # a problem here is a bug in the package: raise
        origin = f"builtin:{path.name}"
        for raw in _file_items(path, origin):
            _add(reg, check_entry(raw, origin))
    for path in ufiles:
        origin = f"user:{path.name}"
        try:
            items = _file_items(path, origin)
        except ValueError as e:
            reg.problems.append(str(e))
            continue
        for raw in items:
            try:
                _add(reg, check_entry(raw, origin))
            except ValueError as e:
                reg.problems.append(str(e))
    if len(_CACHE) > 32:
        _CACHE.clear()
    _CACHE[key] = reg
    return reg


def pipeline_tool_groups(entries) -> dict[str, list[str]]:
    """``{slug: [name]}`` of ``pipeline: true`` entries, the ``registry_pipeline_tools`` setting the
    playbook's ``registry_tool`` step expands into ``tool_<slug>`` steps. The slug is the name in
    lower case with every character other than a-z 0-9 _ as ``_`` (``t_`` in front of a leading
    digit); a slug already taken gets ``_2``, ``_3`` ..."""
    out: dict[str, list[str]] = {}
    for e in entries:
        slug = re.sub(r"[^a-z0-9_]", "_", e.name.lower())
        if slug[:1].isdigit():
            slug = "t_" + slug
        cand, n = slug, 1
        while cand in out:
            n += 1
            cand = f"{slug}_{n}"
        out[cand] = [e.name]
    return out


def tools_root(settings) -> Path:
    """Where registry tools are installed: settings.tools_dir, else tools/ in the dfir checkout,
    else tools/ in the current folder."""
    configured = getattr(settings, "tools_dir", None)
    if configured is not None:
        return Path(configured)
    root = repo_root()
    return (root if root is not None else Path.cwd()) / "tools"
