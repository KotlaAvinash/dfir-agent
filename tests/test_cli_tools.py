"""`dfir tools update | update-ez | list | bundle` and install.ps1's offline parameters."""
import re
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from dfir.cli import app
from dfir.eztools import catalog
from dfir.toolreg import install, status
from dfir.toolreg.install import InstallResult

RUNTIMES_8_9 = {"Microsoft.NETCore.App": ["8.0.34", "9.0.23"],
                "Microsoft.WindowsDesktop.App": ["8.0.34", "9.0.23"]}
REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    status.clear_caches()
    monkeypatch.setattr(status, "dotnet_runtimes", lambda: RUNTIMES_8_9)
    yield
    status.clear_caches()


@pytest.fixture
def cfg(tmp_path):
    base = tmp_path / "dfir cfg"
    root, user, cfg = base / "tools root", base / "user tools", base / "config"
    for d in (root, user, cfg):
        d.mkdir(parents=True)
    (cfg / "settings.yaml").write_text(yaml.safe_dump(
        {"workers": 1, "tools": {}, "tools_dir": str(root), "user_tools_dir": str(user)}), encoding="utf-8")
    return cfg


class Calls:
    def __init__(self, monkeypatch, results=None):
        self.seen = []
        self.results = results

        def fake_install_all(settings, **kw):
            self.seen.append(("install_all", kw))
            names = kw.get("names") or ["PECmd"]
            return self.results if self.results is not None else [
                InstallResult(n, True, "installed", "ok") for n in names]

        def fake_adopt(settings, **kw):
            self.seen.append(("adopt", kw))
            return [InstallResult(n, True, "adopted", "2026.11.0.0") for n in kw.get("names") or ["PECmd"]]

        def fake_sync(settings, **kw):
            self.seen.append(("sync", kw))
            return [InstallResult("EvtxECmd", True, "updated", "maps synced")]

        def fake_record(settings):
            self.seen.append(("record", {}))
            return InstallResult("hayabusa", False, "skipped", "hayabusa not installed")

        monkeypatch.setattr(install, "install_all", fake_install_all)
        monkeypatch.setattr(install, "adopt_existing", fake_adopt)
        monkeypatch.setattr(install, "sync_maps", fake_sync)
        monkeypatch.setattr(install, "record_hayabusa", fake_record)


def _invoke(*args):
    return CliRunner().invoke(app, list(args))


def test_cli_tools_update_and_alias(cfg, tmp_path, monkeypatch):
    calls = Calls(monkeypatch)
    offline = tmp_path / "my zips"
    offline.mkdir()
    res = _invoke("tools", "update", "--tools", "PECmd, capa", "--offline", str(offline), "--with-optional",
                  "--no-gui", "--config", str(cfg))
    assert res.exit_code == 0, res.output
    name, kw = calls.seen[0]
    assert name == "install_all"
    assert kw["names"] == ["PECmd", "capa"] and kw["offline_dir"] == offline
    assert kw["with_optional"] is True and kw["include_gui"] is False
    assert re.search(r"PECmd\s+installed", res.stdout) and re.search(r"capa\s+installed", res.stdout)
    assert ("record", {}) not in calls.seen          # only named registry tools

    # a requested tool that failed or was rejected: exit 1
    calls.results = [InstallResult("PECmd", True, "installed", "ok"),
                     InstallResult("capa", False, "rejected", "sha256 mismatch")]
    res = _invoke("tools", "update", "--tools", "PECmd,capa", "--config", str(cfg))
    assert res.exit_code == 1 and "sha256 mismatch" in res.stdout

    # everything: hayabusa is recorded too; a skipped optional tool is not a failure
    calls.seen.clear()
    calls.results = [InstallResult("PECmd", True, "unchanged", "ok"),
                     InstallResult("yara-forge-extended", True, "skipped", "optional (add --with-optional)")]
    res = _invoke("tools", "update", "--config", str(cfg))
    assert res.exit_code == 0, res.output
    assert calls.seen[0][1]["names"] is None and calls.seen[0][1]["offline_dir"] is None
    assert ("record", {}) in calls.seen

    # update-ez: every EZ tool by name
    calls.seen.clear()
    calls.results = None
    res = _invoke("tools", "update-ez", "--offline", str(offline), "--config", str(cfg))
    assert res.exit_code == 0, res.output
    kw = calls.seen[0][1]
    assert kw["names"] == list(catalog.TOOLS) and len(kw["names"]) >= 20
    assert kw["offline_dir"] == offline

    # --adopt and --sync-maps
    calls.seen.clear()
    res = _invoke("tools", "update", "--adopt", "--tools", "PECmd", "--config", str(cfg))
    assert res.exit_code == 0 and calls.seen[0] == ("adopt", {"names": ["PECmd"]})
    assert "adopted" in res.stdout
    calls.seen.clear()
    res = _invoke("tools", "update", "--sync-maps", "--config", str(cfg))
    assert res.exit_code == 0 and calls.seen[0][0] == "sync" and "maps synced" in res.stdout


def test_cli_tools_update_bad_config_exit_2(tmp_path):
    res = _invoke("tools", "update", "--config", str(tmp_path / "nope"))
    assert res.exit_code == 2


USER_TOOL = {"tools": [{
    "name": "my-csv-tool", "version": "1.0.0", "kind": "cli",
    "source": {"url": "https://example.com/my-csv-tool-1.0.0.zip", "sha256": "c" * 64},
    "install": {"exe": "my-csv-tool.exe"}, "family": "execution", "pipeline": True, "agent": True,
    "run": {"args": ["--in", "{input}", "--csv", "{out_dir}"], "input_flag_mode": "each_file",
            "inputs": ["Windows/Prefetch/*.pf"]},
    "output": {"format": "csv", "glob": "*.csv", "fields": {"process": "ExecutableName"}}}]}


def test_cli_tools_list_shows_user_tool_origin(cfg):
    user = cfg.parent / "user tools"
    (user / "mine.yaml").write_text(yaml.safe_dump(USER_TOOL, sort_keys=False), encoding="utf-8")
    res = _invoke("tools", "list", "--config", str(cfg))
    assert res.exit_code == 0, res.output
    lines = res.stdout.splitlines()
    mine = next(ln for ln in lines if ln.startswith("my-csv-tool "))
    assert "cli" in mine and "1.0.0" in mine and "not_installed" in mine
    assert "agent,pipeline" in mine and mine.rstrip().endswith("user:mine.yaml")
    pecmd = next(ln for ln in lines if ln.startswith("PECmd "))
    assert pecmd.rstrip().endswith("builtin:eztools.yaml") and "agent" in pecmd
    capa = next(ln for ln in lines if ln.startswith("capa "))
    assert "10.0.0" in capa
    assert re.match(r"name\s+kind\s+version\s+status\s+flags\s+origin", lines[0])


def test_cli_tools_bundle_refuses_repo_path(cfg):
    res = _invoke("tools", "bundle", "--out", str(REPO / "bundle.zip"), "--no-wheels", "--config", str(cfg))
    assert res.exit_code == 2 and "inside the dfir checkout" in res.output
    assert not (REPO / "bundle.zip").exists()


def test_cli_tools_bundle_builds(cfg, tmp_path):
    out = tmp_path / "out dir" / "bundle.zip"
    res = _invoke("tools", "bundle", "--out", str(out), "--no-wheels", "--config", str(cfg))
    assert res.exit_code == 0, res.output
    assert out.is_file() and str(out) in res.stdout


# --- install.ps1 ----------------------------------------------------------------------------------

def test_install_ps1_offline_param_and_alias():
    text = (REPO / "install.ps1").read_text(encoding="utf-8")
    assert re.search(r"param\(\s*\[string\]\$Offline\s*=\s*''\s*,\s*\[string\]\$EzToolsZipDir\s*=\s*''\s*\)",
                     text, re.IGNORECASE), "param block"
    assert re.search(r"if\s*\(\s*-not\s+\$Offline\s+-and\s+\$EzToolsZipDir\s*\)\s*\{\s*\$Offline\s*=\s*"
                     r"\$EzToolsZipDir", text), "-EzToolsZipDir is an alias for -Offline"
    assert "--no-index" in text and "--find-links" in text and "wheels" in text
    assert re.search(r"'--offline',\s*\$Offline", text), "--offline is forwarded to the doctor"
    assert "dfir.doctor" in text and "--fix" in text
    assert ".bundle-" in text and "Expand-Archive" in text
    assert "Microsoft.DotNet.Runtime" in text            # .NET guidance, never installed
    assert not re.search(r"^\s*(&\s*)?winget\s+install\b.*dotnet", text, re.MULTILINE | re.IGNORECASE)
    assert "kape" not in text.lower()
    assert "$ErrorActionPreference = 'Stop'" in text and "exit $LASTEXITCODE" in text
    # a relative -Offline is resolved against the caller's folder, captured before Set-Location
    assert text.index("$CallerDir = $PWD") < text.index("Set-Location $PSScriptRoot")
    assert "Resolve-OfflinePath $Offline $CallerDir" in text
    # trailing separators are trimmed after Resolve-Path (5.1 quoting), drive roots kept
    assert "function Get-TrimmedPath" in text and "TrimEnd('\\', '/')" in text
    assert re.search(r"Get-TrimmedPath \(Resolve-Path -LiteralPath \$Path\)\.ProviderPath", text)
    # offline wheels are verified against the bundle manifest before pip runs
    verify = text.index("'dfir.toolreg.bundle', 'verify'")
    assert verify < text.index("pip install --no-index --find-links $pipFolder -r requirements.lock")
    # online: download into the tools cache, install only from it, then record the packages
    assert "pip download -r requirements.lock 'setuptools>=68' --only-binary ':all:' -d $pipFolder" in text
    assert "--prefer-binary -d $pipFolder" in text
    assert "dfir.toolreg.install --record-pip $pipFolder" in text


def _ps_function(text: str, name: str) -> str:
    m = re.search(rf"^function {name}\b.*?^\}}\r?$", text, re.MULTILINE | re.DOTALL)
    assert m, name
    return m.group(0)


PS51 = Path(__import__("os").environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"


@pytest.mark.skipif(not PS51.is_file(), reason="Windows PowerShell 5.1 (powershell.exe) not available")
def test_install_ps1_offline_path_reaches_python_intact_under_ps51(tmp_path):
    """Run install.ps1's own Get-TrimmedPath / Resolve-OfflinePath under Windows PowerShell 5.1 and
    pass the result to Python, as install.ps1 does: a folder with a space and a trailing
    backslash, given absolute and relative, must arrive intact."""
    import json
    import subprocess
    import sys
    text = (REPO / "install.ps1").read_text(encoding="utf-8")
    base = tmp_path / "caller dir"
    target = base / "my tools"
    target.mkdir(parents=True)
    echo = tmp_path / "echo_args.py"
    echo.write_text("import json, sys\nopen(sys.argv[1], 'w', encoding='utf-8').write(json.dumps(sys.argv[2:]))\n",
                    encoding="utf-8")
    script = tmp_path / "trim test.ps1"
    script.write_text(
        "param([string]$P, [string]$Rel, [string]$Base, [string]$Py, [string]$Echo, [string]$Dir)\n"
        "$ErrorActionPreference = 'Stop'\n"
        + _ps_function(text, "Get-TrimmedPath") + "\n"
        + _ps_function(text, "Resolve-OfflinePath") + "\n"
        "& $Py $Echo (Join-Path $Dir 'abs.json') (Resolve-OfflinePath $P $Base)\n"
        "& $Py $Echo (Join-Path $Dir 'rel.json') (Resolve-OfflinePath $Rel $Base)\n"
        "& $Py $Echo (Join-Path $Dir 'raw.json') $P\n"
        "& $Py $Echo (Join-Path $Dir 'root.json') (Get-TrimmedPath 'C:\\')\n", encoding="utf-8")
    r = subprocess.run([str(PS51), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                        str(script), "-P", str(target) + "\\", "-Rel", "my tools\\", "-Base", str(base),
                        "-Py", sys.executable, "-Echo", str(echo), "-Dir", str(tmp_path)],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr + r.stdout

    def got(name):
        return json.loads((tmp_path / name).read_text(encoding="utf-8"))
    assert got("abs.json") == [str(target)]
    assert got("rel.json") == [str(target)]
    assert got("root.json") == ["C:\\"]
    # the bug the trimming prevents: 5.1 hands Python a stray quote for the untrimmed path
    assert got("raw.json") != [str(target) + "\\"]
