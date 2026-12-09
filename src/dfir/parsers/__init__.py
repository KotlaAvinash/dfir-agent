"""Importing this package registers all built-in parsers (their @register runs)."""
from dfir.parsers import hash_step  # noqa: F401
from dfir.parsers import dissect_windows  # noqa: F401
from dfir.parsers import dissect_linux  # noqa: F401
from dfir.parsers import hayabusa  # noqa: F401
from dfir.parsers import extract_triage  # noqa: F401
from dfir.parsers import evtx_source  # noqa: F401
from dfir.parsers import log_parse  # noqa: F401
from dfir.parsers import evtx_files  # noqa: F401
from dfir.parsers import media_hash  # noqa: F401
from dfir.parsers import listing_check  # noqa: F401
from dfir.parsers import ez_step  # noqa: F401  (after dissect_windows: its fallback uses it)
from dfir.parsers import ez_tools_a  # noqa: F401
from dfir.parsers import ez_tools_b  # noqa: F401
from dfir.parsers import registry_tool  # noqa: F401
from dfir.parsers import yara_scan  # noqa: F401
from dfir.parsers import pcap_parse  # noqa: F401
from dfir.parsers import memory  # noqa: F401
