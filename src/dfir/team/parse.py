"""Tolerant extraction of a JSON object from model output."""
from __future__ import annotations

import json


def parse_json_object(text: str, required: tuple[str, ...] = ()) -> dict | None:
    """The LAST JSON object in ``text`` (fenced or bare) that is a dict holding all ``required`` keys."""
    if not isinstance(text, str) or "{" not in text:
        return None
    dec = json.JSONDecoder()
    found: dict | None = None
    i = text.find("{")
    while i != -1:
        try:
            obj, end = dec.raw_decode(text, i)
        except (ValueError, RecursionError):
            i = text.find("{", i + 1)
            continue
        if isinstance(obj, dict) and all(k in obj for k in required):
            found = obj
        # skip past a decoded object so nested objects do not shadow the outer one
        i = text.find("{", end)
    return found
