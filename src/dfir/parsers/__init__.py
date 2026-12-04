"""Importing this package registers all built-in parsers (their @register runs)."""
from dfir.parsers import hash_step  # noqa: F401
from dfir.parsers import dissect_windows  # noqa: F401
from dfir.parsers import hayabusa  # noqa: F401
from dfir.parsers import extract_triage  # noqa: F401
