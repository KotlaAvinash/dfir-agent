from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

from dfir import deps
from dfir.deps import ToolCheck, fix_missing
from dfir.settings import Settings, load_settings

__all__ = ["ToolCheck", "check_tools", "python_version_ok", "run_doctor", "main"]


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


def run_doctor(config_dir: Path | None = None, fix: bool = False) -> int:
    """Print one line per dependency; return 1 if a required check fails (or config is unusable)."""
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

    checks = fix_missing(settings, allow_install=True) if fix else check_tools(settings)
    required = {d.name: d.required for d in deps.REGISTRY}
    failed_required = False
    for c in checks:
        needed = required.get(c.name, True)
        # a missing optional tool is a warning: it never fails doctor
        print(f"[{'OK' if c.ok else ('FAIL' if needed else 'WARN')}] {c.name}: {c.detail}")
        if not c.ok and needed:
            failed_required = True
    for line in defender_lines(settings):  # advisory only: never fails doctor
        print(line)
    for line in model_credentials_lines(config_dir):  # advisory only: never fails doctor
        print(line)
    return 1 if failed_required else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="dfir.doctor", description="Check (and optionally install) dependencies")
    ap.add_argument("--fix", action="store_true", help="install anything missing, then re-check")
    ap.add_argument("--config", type=Path, default=None, help="config directory containing settings.yaml")
    args = ap.parse_args(argv)
    return run_doctor(args.config, args.fix)


if __name__ == "__main__":
    raise SystemExit(main())
