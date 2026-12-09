"""Registry argv templates -> a real argv list. Shared by the EZ pipeline steps and the agent's
``tool_run``: the template is a list (never a shell string), every placeholder becomes an absolute
path (or the plain ``name``), and any literal text around a placeholder is kept."""
from __future__ import annotations

import os
import re
from pathlib import Path

from dfir.toolreg.registry import PLACEHOLDERS

_PLACEHOLDER_RE = re.compile(r"\{([^{}]*)\}")  # the registry's placeholder syntax

# EZ tools that open a copy of each database they read (with its logs / -wal) in a ``Temp`` folder
# next to their exe unless given ``--temp``. The one list used by the pipeline steps and tool_run.
TEMP_COPY_TOOLS = frozenset({"SrumECmd", "SQLECmd", "WxTCmd"})


def with_temp(argv: list[str], tool: str, tmp_dir: Path) -> list[str]:
    """For a ``TEMP_COPY_TOOLS`` tool: a copy of ``argv`` with ``--temp <tmp_dir>`` (created), so
    its evidence copies stay in a folder the caller owns. Any other tool: ``argv`` unchanged."""
    if tool not in TEMP_COPY_TOOLS:
        return list(argv)
    Path(tmp_dir).mkdir(parents=True, exist_ok=True)
    return set_flag(argv, "--temp", os.path.abspath(str(tmp_dir)))


def _abs(p: Path) -> str:
    return os.path.abspath(str(p))


def fill_args(template: tuple[str, ...], *, exe: Path, out_dir: Path, name: str,
              input: Path | None = None, input_dir: Path | None = None,  # noqa: A002 - registry name
              out_file: Path | None = None) -> list[str]:
    """``[str(exe)] + template`` with ``{input}``, ``{input_dir}``, ``{out_dir}``, ``{out_file}``,
    ``{name}`` and ``{exe_dir}`` filled in each item. ValueError when an item needs a value that
    was not given, or names an unknown placeholder."""
    exe_abs = _abs(exe)
    values: dict[str, str | None] = {
        "input": _abs(input) if input is not None else None,
        "input_dir": _abs(input_dir) if input_dir is not None else None,
        "out_dir": _abs(out_dir),
        "out_file": _abs(out_file) if out_file is not None else None,
        "name": str(name),
        "exe_dir": os.path.dirname(exe_abs),
    }

    def sub(m) -> str:
        key = m.group(1)
        if key not in PLACEHOLDERS:
            raise ValueError(f"unknown placeholder {{{key}}} in argv template item {m.group(0)!r}")
        val = values.get(key)
        if val is None:
            raise ValueError(f"argv template needs a value for {{{key}}}")
        return val

    return [exe_abs] + [_PLACEHOLDER_RE.sub(sub, str(item)) for item in template]


def set_flag(argv: list[str], flag: str, value: str) -> list[str]:
    """A copy of ``argv`` with the value after ``flag`` replaced (first occurrence), or with
    ``flag value`` appended when the flag is absent. For a step's ``extra_args`` hook."""
    out = list(argv)
    for i, a in enumerate(out[:-1]):
        if a == flag:
            out[i + 1] = value
            return out
    return out + [flag, value]


def remove_flag(argv: list[str], flag: str) -> list[str]:
    """A copy of ``argv`` without ``flag`` and the value after it (every occurrence, exact match; a
    trailing flag with no value is dropped alone)."""
    out: list[str] = []
    skip = False
    for a in argv:
        if skip:
            skip = False
        elif a == flag:
            skip = True
        else:
            out.append(a)
    return out


def insert_after(argv: list[str], flag: str, items: list[str]) -> list[str]:
    """A copy of ``argv`` with ``items`` inserted right after ``flag`` and its value (first
    occurrence; after the flag alone when it is last), or appended when the flag is absent. For a
    step's ``extra_args`` hook (SrumECmd ``-r <SOFTWARE>`` after ``-f``, SQLECmd ``--hunt``)."""
    out = list(argv)
    for i, a in enumerate(out):
        if a == flag:
            at = min(i + 2, len(out))
            return out[:at] + list(items) + out[at:]
    return out + list(items)
