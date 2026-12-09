"""Registry ``run.inputs`` globs: brace-set expansion and a regex form for matching in-image paths.

Shared by the EZ steps (which glob the extracted files) and the console coverage (which matches the
extraction index), so both read a pattern the same way. Stdlib only.
"""
from __future__ import annotations

import re

_BRACES = re.compile(r"\{([^{}]*)\}")


def expand_braces(pattern: str) -> list[str]:
    """``a/{X,Y}/b`` -> ``["a/X/b", "a/Y/b"]`` (pathlib's glob has no brace sets)."""
    m = _BRACES.search(pattern)
    if m is None:
        return [pattern]
    out: list[str] = []
    for alt in m.group(1).split(","):
        out.extend(expand_braces(pattern[:m.start()] + alt + pattern[m.end():]))
    return out


def glob_regex(pattern: str) -> re.Pattern:
    """One brace-free glob relative to a drive root, as a case-insensitive regex over a ``/``
    separated path: ``**/`` any number of folders (none included), ``*`` and ``?`` within one
    component, like pathlib's glob on Windows."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z", re.IGNORECASE)


def input_regexes(globs) -> list[re.Pattern]:
    """Every registry input glob (brace sets expanded) as a regex."""
    return [glob_regex(p) for g in globs for p in expand_braces(g)]
