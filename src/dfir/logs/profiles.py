"""Declarative log profiles (YAML): how to recognise a log type and map its fields.

Built-in profiles ship as package data under ``dfir/logs/profile_data/*.yaml``; user profiles in
``config/log_profiles/*.yaml`` override built-ins by name.  An invalid file is reported in
``Profiles.errors`` and never aborts loading.

Matching rules (evaluated by ``dfir.logs.score``):
- ``required_keys``: every entry must be present in a record; ``a|b`` means either name (keys are
  compared case-insensitively; for ``regex`` profiles the named group must be non-empty).
- ``any_keys``: at least one must be present.
- ``header_regex``: for csv/tsv, searched in the header field names joined with the delimiter.
- ``line_regex`` (``format: regex``): applied to every sampled line; named groups become fields.
- ``path_hints``: substrings (case-insensitive, ``/`` separators) that add the 0.1 path bonus.
- ``min_fields``: records with fewer fields do not match.

Field maps (``fields``) map standard event fields to source field names: ``ts`` joins nothing by
default (first non-empty source wins); ``parse: join`` joins all non-empty sources with a space
(``date`` + ``time``).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Mapping

import yaml

from dfir.logs.reader import FORMATS

PROFILE_FORMATS = FORMATS + ("evtx",)
GROUPS = ("per_folder", "per_file")
_TS_SPECS = ("epoch_auto", "iso8601", "rfc3164", "w3c")


@dataclass(frozen=True)
class FieldMap:
    sources: list[str]
    parse: str | None = None


@dataclass
class Profile:
    name: str
    title: str
    family: str
    category: str
    format: str
    delimiter: str | None
    required_keys: list[str]
    any_keys: list[str]
    header_regex: str | None
    line_regex: str | None
    continuation_regex: str | None
    path_hints: list[str]
    fields: dict[str, FieldMap]
    ts_spec: str | None
    naive_ts: bool
    group: str
    host_from_filename: str | None
    generic: bool
    content_hash: str
    min_fields: int = 0
    origin: str = "builtin"

    @property
    def specificity(self) -> int:
        """Number of match rules: a more specific profile wins an equal score."""
        return (len(self.required_keys) + (1 if self.any_keys else 0) + (1 if self.header_regex else 0)
                + (2 if self.line_regex else 0))


@dataclass
class Profiles:
    by_name: dict[str, Profile] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    _fp: str | None = field(default=None, repr=False, compare=False)

    @property
    def fingerprint(self) -> str:
        """Hash of every profile's content_hash: changes whenever any profile changes."""
        if self._fp is None:
            h = hashlib.sha256()
            for name in sorted(self.by_name):
                h.update(name.encode() + b"=" + self.by_name[name].content_hash.encode() + b"\n")
            self._fp = h.hexdigest()
        return self._fp

    def of_format(self, fmt: str) -> list[Profile]:
        return [p for p in self.by_name.values() if p.format == fmt]

    @property
    def specific(self) -> list[Profile]:
        return [p for p in self.by_name.values() if not p.generic and p.format != "evtx"]


def norm_path(text: str) -> str:
    return text.replace("\\", "/").lower()


def _as_list(v, what: str) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, (list, tuple)) and all(isinstance(x, str) for x in v):
        return list(v)
    raise ValueError(f"{what} must be a string or a list of strings")


def _field_map(name: str, v) -> FieldMap:
    if isinstance(v, str):
        return FieldMap([v], None)
    if isinstance(v, list):
        return FieldMap(_as_list(v, f"fields.{name}"), None)
    if isinstance(v, dict):
        parse = v.get("parse")
        if parse is not None and parse not in ("join",):
            raise ValueError(f"fields.{name}.parse {parse!r} is not supported (use 'join')")
        return FieldMap(_as_list(v.get("sources"), f"fields.{name}.sources"), parse)
    raise ValueError(f"fields.{name} must be a string, list or mapping")


def _check_regex(label: str, pattern: str | None) -> None:
    if pattern:
        try:
            re.compile(pattern)
        except re.error as e:
            raise ValueError(f"{label} is not a valid regex: {e}") from e


def parse_profile(text: str, origin: str = "builtin") -> Profile:
    """Build a Profile from YAML text; raises ValueError describing the first problem."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ValueError(f"invalid YAML: {e}") from e
    if not isinstance(data, dict):
        raise ValueError("profile must be a YAML mapping")
    name = data.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise ValueError("'name' is required (letters, digits, _ . -)")
    fmt = data.get("format")
    if fmt not in PROFILE_FORMATS:
        raise ValueError(f"'format' must be one of {', '.join(PROFILE_FORMATS)}")
    group = data.get("group", "per_folder")
    if group not in GROUPS:
        raise ValueError(f"'group' must be one of {', '.join(GROUPS)}")
    ts_spec = data.get("ts_spec")
    if ts_spec is not None and not (ts_spec in _TS_SPECS
                                    or (isinstance(ts_spec, str) and ts_spec.startswith("strptime:")
                                        and len(ts_spec) > len("strptime:"))):
        raise ValueError(f"'ts_spec' {ts_spec!r} is not supported")
    required = _as_list(data.get("required_keys"), "required_keys")
    any_keys = _as_list(data.get("any_keys"), "any_keys")
    header_regex = data.get("header_regex")
    line_regex = data.get("line_regex")
    cont = data.get("continuation_regex")
    host_re = data.get("host_from_filename")
    for label, rx in (("header_regex", header_regex), ("line_regex", line_regex),
                      ("continuation_regex", cont), ("host_from_filename", host_re)):
        _check_regex(label, rx)
    if host_re and "(?P<host>" not in host_re:
        raise ValueError("host_from_filename needs a (?P<host>...) group")
    if fmt == "regex" and not line_regex:
        raise ValueError("format 'regex' requires 'line_regex'")
    generic = bool(data.get("generic", False))
    min_fields_raw = data.get("min_fields", 0)
    if fmt != "evtx":
        # a rule the scorer would silently ignore must not count: reject it
        if header_regex and fmt not in ("csv", "tsv"):
            raise ValueError(f"'header_regex' only applies to csv/tsv, not {fmt}")
        if line_regex and fmt != "regex":
            raise ValueError(f"'line_regex' only applies to format regex, not {fmt}")
        if min_fields_raw and fmt == "regex":
            raise ValueError("'min_fields' does not apply to format regex")
        if not generic and not (required or any_keys or header_regex or line_regex):
            raise ValueError("a specific profile needs at least one effective rule: required_keys, "
                             "any_keys, header_regex (csv/tsv) or line_regex (regex)")
    fields_raw = data.get("fields") or {}
    if not isinstance(fields_raw, dict):
        raise ValueError("'fields' must be a mapping")
    fields = {str(k): _field_map(str(k), v) for k, v in fields_raw.items()}
    if "ts" in fields and not ts_spec:
        raise ValueError("fields.ts needs 'ts_spec'")
    min_fields = min_fields_raw
    if not isinstance(min_fields, int) or min_fields < 0:
        raise ValueError("'min_fields' must be a non-negative integer")
    return Profile(
        name=name, title=str(data.get("title") or name), family=str(data.get("family") or ""),
        category=str(data.get("category") or "other"), format=fmt,
        delimiter=data.get("delimiter"), required_keys=required, any_keys=any_keys,
        header_regex=header_regex, line_regex=line_regex, continuation_regex=cont,
        path_hints=[norm_path(h) for h in _as_list(data.get("path_hints"), "path_hints")],
        fields=fields, ts_spec=ts_spec, naive_ts=bool(data.get("naive_ts", False)), group=group,
        host_from_filename=host_re, generic=generic,
        content_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        min_fields=min_fields, origin=origin)


def _builtin_texts() -> list[tuple[str, str]]:
    root = resources.files("dfir.logs") / "profile_data"
    out = []
    for entry in sorted(root.iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".yaml"):
            out.append((f"builtin:{entry.name}", entry.read_text(encoding="utf-8")))
    return out


def load_profiles(user_dir: Path | str | None = None) -> Profiles:
    """Built-in profiles, then ``user_dir/*.yaml`` overriding by name.  Never raises."""
    result = Profiles()

    def add(origin: str, text: str) -> None:
        try:
            prof = parse_profile(text, origin)
        except ValueError as e:
            result.errors.append(f"{origin}: {e}")
            return
        result.by_name[prof.name] = prof

    try:
        for origin, text in _builtin_texts():
            add(origin, text)
    except Exception as e:  # package data unreadable
        result.errors.append(f"builtin profiles: {type(e).__name__}: {e}")
    if user_dir is not None and Path(user_dir).is_dir():
        for p in sorted(Path(user_dir).iterdir()):
            if p.suffix.lower() not in (".yaml", ".yml") or not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as e:
                result.errors.append(f"{p}: {type(e).__name__}: {e}")
                continue
            add(str(p), text)
    return result


def map_value(fm: FieldMap | None, fields: Mapping[str, str]) -> str:
    """Resolve a FieldMap against a record's fields (case-insensitive source names)."""
    if fm is None:
        return ""
    return map_value_lower(fm, {k.lower(): v for k, v in fields.items()})


def map_value_lower(fm: FieldMap | None, lower: Mapping[str, str]) -> str:
    """Like ``map_value`` for a mapping whose keys are already lower-cased."""
    if fm is None:
        return ""
    vals = []
    for src in fm.sources:
        v = lower.get(src.lower())
        if v is not None and str(v).strip() != "":
            if fm.parse != "join":
                return str(v)
            vals.append(str(v))
    return " ".join(vals)
