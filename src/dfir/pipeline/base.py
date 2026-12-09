"""Parser framework: step context/output types, parser protocol, registry."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from dfir.activity import OutputFile
from dfir.intake.manifest import EvidenceItem
from dfir.settings import Settings


@dataclass
class StepContext:
    case_dir: Path
    work_dir: Path  # case/work/<evidence_id>/<step_id>
    settings: Settings
    dep_artifacts: dict[str, dict] = field(default_factory=dict)  # dep step id -> artifacts
    extract_dir: Path | None = None  # 02_extracted/<label>: where extraction steps may write files
    params: dict = field(default_factory=dict)  # the step's playbook params (e.g. a plugin group)
    # effective step timeout in seconds (None: no limit / unknown); tools get a bit less than this
    timeout_s: float | None = None
    # 03_parsed/<label>: where a step keeps a tool's raw output (ez/<tool>/, tools/<tool>/); the
    # CSV export never prunes those folders
    parsed_dir: Path | None = None


@dataclass
class StepOutput:
    status: str  # "done" | "partial" | "failed"
    rows_file: Path | None = None
    artifacts: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    tool: str = ""
    tool_version: str = ""
    command: list[str] = field(default_factory=list)  # real command line / API call (custody)
    # Files the step wrote, with the format declared by the writer (sha256/size are filled in
    # the step process before the result is sent; the parent never hashes them).
    outputs: list[OutputFile] = field(default_factory=list)
    log_file: Path | None = None  # the tool's raw console log in the work dir
    # names of files the step could not read because antivirus blocked them (``avblock``): the
    # runner adds the antivirus limitation and runs the step again on the next run
    blocked: list[str] = field(default_factory=list)


class Parser(Protocol):
    """Must be picklable, importable at module top level, and side-effect free
    outside ``ctx.work_dir`` (extraction steps may also write under ``ctx.extract_dir``, tool steps
    their raw output under ``ctx.parsed_dir``).

    A parser that writes its rows incrementally to ``ctx.work_dir / "rows.jsonl"`` (and flushes
    as it goes) keeps them on a timeout: the runner loads the complete lines already written and
    marks the step ``partial``. An optional ``describe(item, ctx) -> {"tool", "tool_version",
    "command"}`` lets the runner record the real tool and command for such a step.

    ``emits_rows = False`` declares that the parser never writes a rows file (hashing, extraction,
    comparisons): its step takes no place in the loader's id order, so a long hash never holds back
    the loading and saving of other steps. Parsers without the attribute are assumed to emit rows."""

    name: str

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput: ...


_REGISTRY: dict[str, type] = {}


def register(parser_cls):
    """Class decorator: register a parser class under its ``name``."""
    _REGISTRY[parser_cls.name] = parser_cls
    return parser_cls


def get_parser(name: str) -> Parser:
    """Instantiate the registered parser; raises KeyError for an unknown name."""
    try:
        return _REGISTRY[name]()
    except KeyError:
        raise KeyError(f"unknown parser {name}") from None
