from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

from dfir import deps
from dfir.deps import ToolCheck, fix_missing
from dfir.settings import Settings, load_settings
from dfir.toolreg.bundle import offline_archive_dir
from dfir.toolreg.install import install_all, record_hayabusa
from dfir.toolreg.registry import load_registry
from dfir.toolreg.status import tool_status

__all__ = ["ToolCheck", "check_tools", "python_version_ok", "registry_lines", "run_doctor", "main"]


def python_version_ok(v: tuple[int, int]) -> bool:
    return (3, 11) <= tuple(v[:2]) < (3, 14)


def check_tools(settings: Settings) -> list[ToolCheck]:
    out = []
    for dep in list(deps.REGISTRY):
        try:
            out.append(dep.check(settings))
        except Exception as e:  # noqa: BLE001
            out.append(ToolCheck(dep.name, False, f"check failed: {e}"))
    return out


_PS_TIMEOUT_S = 20


def _powershell(command: str) -> list[str]:
    """Output lines of one read-only PowerShell command; raises on any failure."""
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                       capture_output=True, text=True, timeout=_PS_TIMEOUT_S, stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or f"exit code {r.returncode}")
    return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]


def query_defender() -> tuple[bool | None, list[str] | None]:
    """(real-time protection on?, excluded paths). Read-only; a part that cannot be read is None
    (not Windows, no Defender cmdlets, a non-admin access error, a timeout)."""
    if sys.platform != "win32":
        return None, None
    realtime: bool | None = None
    exclusions: list[str] | None = None
    try:
        out = _powershell("(Get-MpComputerStatus).RealTimeProtectionEnabled")
        if out and out[0].lower() in ("true", "false"):
            realtime = out[0].lower() == "true"
    except Exception:  # noqa: BLE001
        pass
    try:
        exclusions = _powershell("(Get-MpPreference).ExclusionPath")
        # a non-admin user gets exit 0 and "N/A: Must be an administrator to view exclusions"
        if any(ln.upper().startswith("N/A") for ln in exclusions):
            exclusions = None
    except Exception:  # noqa: BLE001
        pass
    return realtime, exclusions


def _norm(p) -> str:
    return os.path.normcase(os.path.abspath(str(p))).rstrip("\\/")


def _covered(path, exclusions: list[str]) -> bool:
    """True when ``path`` is an excluded folder or inside one (case-insensitive)."""
    p = _norm(path)
    for e in exclusions:
        e = _norm(e)
        if e and (p == e or p.startswith(e + os.sep)):
            return True
    return False


def defender_lines(settings: Settings, query=None) -> list[str]:
    """The Defender check: warns when real-time protection is on and the cases root / tools folder
    are not excluded. Reads only; never changes a setting and never raises. Off Windows (with the
    real query) there is no Defender: the check is skipped, not warned about."""
    if query is None and sys.platform != "win32":
        return ["[OK] defender: Defender check skipped (not Windows)"]
    try:
        realtime, exclusions = (query or query_defender)()
    except Exception:  # noqa: BLE001
        realtime, exclusions = None, None
    if realtime is False:
        return ["[OK] defender: real-time protection is off"]
    if exclusions is None or realtime is None:
        return ["[WARN] defender: could not read Defender exclusions"]
    try:
        from dfir.case_folder import default_cases_root

        cases_root = default_cases_root(settings)
    except Exception:  # noqa: BLE001
        cases_root = None
    tool_dirs = [Path(p).parent for p in settings.tools.values()]
    tools_dir = None
    if tool_dirs:
        try:
            tools_dir = Path(os.path.commonpath([os.path.abspath(str(d)) for d in tool_dirs]))
        except ValueError:  # different drives
            tools_dir = tool_dirs[0]
    missing = [str(p) for p in (cases_root, tools_dir) if p is not None and not _covered(p, exclusions)]
    if not missing:
        return ["[OK] defender: cases root and tools folder are excluded from scanning"]
    quoted = ", ".join("'" + m.replace("'", "''") + "'" for m in missing)  # single quotes: no $ expansion
    return [f"[WARN] defender: real-time protection is on and not excluded: {', '.join(missing)}. "
            "Antivirus may quarantine tool output mid-run. In an administrator PowerShell run: "
            f"Add-MpPreference -ExclusionPath {quoted}"]


def model_credentials_lines(config_dir: Path) -> list[str]:
    """The model_credentials check: per provider in models.yaml, are its credentials set? Advisory
    (WARN, never FAIL: the pipeline runs without a key and skips the AI analysis). Only variable
    names are printed, never a key's value, prefix, length or hash. Never raises."""
    from dfir.llm import credentials as cr
    from dfir.llm import keystore

    name = "model_credentials"
    try:
        statuses = cr.models_yaml_status(Path(config_dir) / "models.yaml")
    except Exception as e:  # noqa: BLE001
        return [f"[WARN] {name}: models.yaml not readable ({type(e).__name__}); "
                "the AI analysis stage may be skipped"]
    if not statuses:
        return [f"[WARN] {name}: no model providers in models.yaml"]
    usable = cr.any_usable(statuses)
    lines = []
    for s in statuses:
        if s.ok is None:
            lines.append(f"[WARN] {name}: {s.provider}: credentials not checked (unknown provider)")
        elif s.ok:
            lines.append(f"[OK] {name}: {s.provider}: credentials present "
                         f"({keystore.describe_source(s.source)})")
        else:
            effect = ("this provider will not be used" if usable
                      else "the AI analysis stage will be skipped")
            how = f"run `dfir keys set {s.provider}` or set" if keystore.known(s.provider) else "set"
            lines.append(f"[WARN] {name}: no credentials for {s.provider}: {effect}; "
                         f"{how} {s.missing_hint}")
    if not keystore.available():
        lines.append(f"[WARN] {name}: no secure credential store available on this system; "
                     "API keys come from environment variables only")
    return lines


DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config"


def default_config_dir() -> Path:
    """The repo's config dir (editable install), else ./config in the current directory."""
    if (DEFAULT_CONFIG / "settings.yaml").is_file():
        return DEFAULT_CONFIG
    return Path.cwd() / "config"


# tool_status reason -> doctor tag
_TAGS = {"ok": "OK", "missing": "MISSING", "not_installed": "MISSING", "bad_signature": "BAD-SIGNATURE",
         "hash_mismatch": "HASH", "changed": "HASH", "runtime_missing": "RUNTIME",
         "optional_absent": "OPTIONAL", "not_windows": "SKIP"}


def registry_lines(settings: Settings) -> list[str]:
    """One line per tool-registry entry, `[WARN] registry: ...` per user-entry problem and the
    `dotnet` line. Advisory only: a registry tool never fails doctor (Dissect and the other
    parsers are the fallback)."""
    try:
        reg = load_registry(settings)
    except Exception as e:  # noqa: BLE001 - a broken built-in file: report it, keep going
        return [f"[WARN] registry: cannot load the tool registry: {type(e).__name__}: {e}"]
    lines = [f"[WARN] registry: {p}" for p in reg.problems]
    for entry in reg.entries.values():
        try:
            st = tool_status(entry.name, settings)
        except Exception as e:  # noqa: BLE001
            lines.append(f"[WARN] tool:{entry.name}: status failed: {type(e).__name__}: {e}")
            continue
        tag = _TAGS.get(st.reason, "WARN")
        if entry.optional and st.reason == "not_installed":
            tag = "OPTIONAL"
        version = st.version or entry.version or ""
        head = f"[{tag}] tool:{entry.name}" + (f" {version}" if version else "")
        lines.append(head if tag == "OK" else f"{head}: {st.detail}")
    try:
        ok, detail = deps.dotnet_summary(settings)
        lines.append(f"[{'OK' if ok else 'WARN'}] dotnet: {detail}")
    except Exception as e:  # noqa: BLE001
        lines.append(f"[WARN] dotnet: cannot list the .NET runtimes: {type(e).__name__}: {e}")
    return lines


def pip_line(settings: Settings) -> str:
    """How many Python packages the tools lockfile records (install.ps1 records them)."""
    try:
        from dfir.toolreg.registry import tools_root
        from dfir.toolreg.status import load_lock
        pip = load_lock(tools_root(settings)).get("pip")
    except Exception as e:  # noqa: BLE001
        return f"[WARN] pip: cannot read the tools lockfile: {type(e).__name__}: {e}"
    if not isinstance(pip, dict) or not isinstance(pip.get("packages"), dict):
        return ("[WARN] pip: no Python packages recorded in tools-lock.json (install.ps1 records them: "
                "python -m dfir.toolreg.install --record-pip <wheel folder>)")
    n, unmatched = len(pip["packages"]), list(pip.get("unmatched") or [])
    if unmatched:
        return f"[WARN] pip: {n} packages recorded; no recorded file for {', '.join(map(str, unmatched))}"
    return f"[OK] pip: {n} packages recorded"


def _fix_tools(settings: Settings, offline: Path | None) -> list[str]:
    """doctor --fix for the registry: record the Hayabusa that deps just installed, then install
    every registry tool (from `offline` when given). One line per result; never raises."""
    lines = []
    hb = record_hayabusa(settings)
    lines.append(f"[fix] hayabusa: {hb.action} {hb.detail}".rstrip())
    offline_dir = offline_archive_dir(offline) if offline is not None else None
    try:
        results = install_all(settings, offline_dir=offline_dir)
    except Exception as e:  # noqa: BLE001 - install_all never raises; belt and braces
        return lines + [f"[fix] tools: install failed: {type(e).__name__}: {e}"]
    for r in results:
        lines.append(f"[fix] tool:{r.name}: {r.action} {r.detail}".rstrip())
    return lines


def run_doctor(config_dir: Path | None = None, fix: bool = False, offline: Path | None = None) -> int:
    """Print one line per dependency and per registry tool; return 1 if a required check fails
    (or config is unusable). Registry tools and .NET never fail doctor. With `fix`, install what is
    missing (registry tools from `offline` when given), then re-check."""
    config_dir = Path(config_dir) if config_dir is not None else default_config_dir()
    settings_path = config_dir / "settings.yaml"
    if not settings_path.is_file():
        print(f"error: settings file not found: {settings_path}", file=sys.stderr)
        return 1
    try:
        settings = load_settings(settings_path)
    except Exception as e:  # noqa: BLE001
        print(f"error: cannot load {settings_path}: {e}", file=sys.stderr)
        return 1

    deps.register_registry_tools(settings)  # user entries too (never raises)
    fix_lines: list[str] = []
    if fix:
        offline = Path(offline) if offline is not None else None
        # with --offline the Hayabusa zip and rules come from the folder too (never downloaded)
        core = deps.with_offline([d for d in deps.REGISTRY if not deps.is_registry_dependency(d.name)],
                                 offline)
        checks = fix_missing(settings, core, allow_install=True)
        fix_lines = _fix_tools(settings, offline)
    else:
        checks = check_tools(settings)
    required = {d.name: d.required for d in deps.REGISTRY}
    failed_required = False
    for c in checks:
        if deps.is_registry_dependency(c.name):
            continue  # printed by the registry section, with its own tags
        needed = required.get(c.name, True)
        # a missing optional tool is a warning: it never fails doctor
        print(f"[{'OK' if c.ok else ('FAIL' if needed else 'WARN')}] {c.name}: {c.detail}")
        if not c.ok and needed:
            failed_required = True
    for line in fix_lines + [pip_line(settings)] + registry_lines(settings):  # advisory: never fails doctor
        print(line)
    for line in defender_lines(settings):  # advisory only: never fails doctor
        print(line)
    for line in model_credentials_lines(config_dir):  # advisory only: never fails doctor
        print(line)
    return 1 if failed_required else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="dfir.doctor", description="Check (and optionally install) dependencies")
    ap.add_argument("--fix", action="store_true", help="install anything missing, then re-check")
    ap.add_argument("--offline", type=Path, default=None, metavar="DIR",
                    help="with --fix: take tool archives from this folder (or expanded bundle), never download")
    ap.add_argument("--config", type=Path, default=None, help="config directory containing settings.yaml")
    args = ap.parse_args(argv)
    return run_doctor(args.config, args.fix, args.offline)


if __name__ == "__main__":
    raise SystemExit(main())
