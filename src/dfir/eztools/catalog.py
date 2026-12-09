"""Typed view of the EZ tools in the built-in tool registry, and per-artifact engine selection
(``settings.artifact_engine``: ez | dissect | both)."""
from __future__ import annotations

from dataclasses import dataclass

from dfir.toolreg.registry import ToolEntry, load_registry


@dataclass(frozen=True)
class EzTool:
    name: str                       # zip/folder name, e.g. "PECmd"
    exe: str                        # exe file name (found recursively, case-insensitive)
    kind: str                       # cli | gui
    step: str | None                # pipeline step / parser id, e.g. "ez_pecmd"
    engine_keys: tuple[str, ...]    # artifact_engine keys this tool owns
    family: str | None              # console grouping
    inputs: tuple[str, ...]         # globs relative to a drive root in 02_extracted
    data_dirs: tuple[str, ...]      # must exist next to the exe after install, e.g. ("Maps",)
    gui_opens: tuple[str, ...]      # GUI only: lower-case file-name patterns it may open
    install_dir: str                # relative to the tools root, e.g. "eztools/PECmd"


def _is_ez(e: ToolEntry) -> bool:
    return e.ez is not None or e.install.dir.startswith("eztools/")


def _view(e: ToolEntry) -> EzTool:
    ez = e.ez or {}
    return EzTool(name=e.name, exe=e.install.exe, kind=e.kind, step=ez.get("step"),
                  engine_keys=tuple(ez.get("engine_keys") or ()), family=e.family,
                  inputs=e.run.inputs if e.run else (), data_dirs=e.install.data_dirs,
                  gui_opens=tuple(ez.get("gui_opens") or ()), install_dir=e.install.dir)


_BUILTIN = [e for e in load_registry().entries.values() if _is_ez(e)]  # built-ins only, never user entries
TOOLS: dict[str, EzTool] = {e.name: _view(e) for e in _BUILTIN}
# key -> (owning tool name, Dissect plugin prefixes it covers, Dissect fallback plugins)
ENGINE_KEYS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    key: (e.name, tuple(spec["dissect_prefixes"]), tuple(spec.get("fallback") or ()))
    for e in _BUILTIN for key, spec in ((e.ez or {}).get("engine_keys") or {}).items()}
DEFAULT_ARTIFACT_ENGINE: dict[str, str] = {key: "ez" for key in ENGINE_KEYS}
ENGINES = ("ez", "dissect", "both")


def cli_tools() -> list[EzTool]:
    return [t for t in TOOLS.values() if t.kind == "cli"]


def gui_tools() -> list[EzTool]:
    return [t for t in TOOLS.values() if t.kind == "gui"]


def tool_for_step(step_id: str) -> EzTool | None:
    return next((t for t in TOOLS.values() if t.step == step_id), None)


def check_artifact_engine(value) -> dict[str, str]:
    """Merge an artifact_engine mapping over the defaults; ValueError on an unknown key or engine."""
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise ValueError("settings: artifact_engine must be a mapping of artifact key to ez, dissect or both")
    out = dict(DEFAULT_ARTIFACT_ENGINE)
    for key, engine in value.items():
        if key not in DEFAULT_ARTIFACT_ENGINE:
            raise ValueError(f"settings: artifact_engine key {key!r} is unknown "
                             f"(known: {', '.join(DEFAULT_ARTIFACT_ENGINE)})")
        if engine not in ENGINES:
            raise ValueError(f"settings: artifact_engine {key}: {engine!r} must be ez, dissect or both")
        out[key] = engine
    return out


def engine_for(key: str, settings) -> str:
    return (getattr(settings, "artifact_engine", None) or {}).get(key, "ez")


def engine_key_for_plugin(plugin: str) -> str | None:
    """The artifact key whose Dissect prefixes cover this plugin (exact name or `<prefix>.`)."""
    for key, (_tool, prefixes, _fallback) in ENGINE_KEYS.items():
        if any(plugin == p or plugin.startswith(p + ".") for p in prefixes):
            return key
    return None


def family_for_key(key: str) -> str:
    owner = ENGINE_KEYS.get(key)
    return (TOOLS[owner[0]].family or "other") if owner else "other"
