from __future__ import annotations

import importlib
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from dfir.settings import Settings, load_settings


@dataclass
class ToolCheck:
    name: str
    ok: bool
    detail: str


def _check_import(module: str, name: str) -> ToolCheck:
    try:
        importlib.import_module(module)
        return ToolCheck(name, True, "import ok")
    except Exception as e:  # noqa: BLE001
        return ToolCheck(name, False, f"import failed: {e}")


def python_version_ok(v: tuple[int, int]) -> bool:
    return (3, 11) <= tuple(v[:2]) < (3, 14)


def check_tools(settings: Settings) -> list[ToolCheck]:
    checks = []
    v = sys.version_info
    checks.append(ToolCheck("python", python_version_ok((v.major, v.minor)), f"{v.major}.{v.minor}.{v.micro}"))
    checks.append(_check_import("dissect.target", "dissect"))
    checks.append(_check_import("duckdb", "duckdb"))

    exe = settings.tools.get("hayabusa")
    if exe is None or not Path(exe).exists():
        checks.append(ToolCheck("hayabusa", False, f"not found: {exe}"))
        rules = Path(exe).parent / "rules" if exe else None
    else:
        exe = Path(exe)
        try:
            r = subprocess.run([str(exe), "help"], capture_output=True, text=True, timeout=60)
            checks.append(ToolCheck("hayabusa", r.returncode == 0, f"help exit {r.returncode}"))
        except Exception as e:  # noqa: BLE001
            checks.append(ToolCheck("hayabusa", False, f"failed to run: {e}"))
        rules = exe.parent / "rules"
    if rules is not None and rules.is_dir() and any(rules.iterdir()):
        checks.append(ToolCheck("hayabusa_rules", True, str(rules)))
    else:
        checks.append(ToolCheck("hayabusa_rules", False, f"rules dir missing or empty: {rules}"))
    return checks


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    checks = check_tools(load_settings(root / "config" / "settings.yaml"))
    for c in checks:
        print(f"[{'OK' if c.ok else 'FAIL'}] {c.name}: {c.detail}")
    return 0 if all(c.ok for c in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
