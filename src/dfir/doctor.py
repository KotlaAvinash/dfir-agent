from __future__ import annotations

import argparse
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
        print(f"[{'OK' if c.ok else 'FAIL'}] {c.name}: {c.detail}")
        if not c.ok and required.get(c.name, True):
            failed_required = True
    return 1 if failed_required else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="dfir.doctor", description="Check (and optionally install) dependencies")
    ap.add_argument("--fix", action="store_true", help="install anything missing, then re-check")
    ap.add_argument("--config", type=Path, default=None, help="config directory containing settings.yaml")
    args = ap.parse_args(argv)
    return run_doctor(args.config, args.fix)


if __name__ == "__main__":
    raise SystemExit(main())
