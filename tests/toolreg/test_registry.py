from pathlib import Path

import pytest

from dfir.settings import Settings, load_settings
from dfir.toolreg.registry import load_registry, tools_root

EZ_STEP_TOOLS = ["EvtxECmd", "MFTECmd", "PECmd", "AmcacheParser", "AppCompatCacheParser", "RECmd",
                 "LECmd", "JLECmd", "SBECmd", "RBCmd", "SrumECmd", "SQLECmd", "WxTCmd",
                 "RecentFileCacheParser"]
GUIS = ["TimelineExplorer", "RegistryExplorer", "ShellBagsExplorer", "JumpListExplorer", "EZViewer"]
PINNED = {
    "capa": "8712991044321dbb2a5b0d60f7a5327a50c9c30a295e7ddb5c1088cb17fb59df",
    "floss": "c0c73bb99d043fedd8e913038b65d1591fd6308cd938d8a91df87b733b369af5",
    "yara-forge-core": "edcf7089d95c724bd878dd67f8465989ef081757ccf521e7138db6ec0fabd871",
    "yara-forge-extended": "ed514270a34a3f17185de6a3df59ea53a5ea813b93b19a368996db5c1bb75c0b",
    "signature-base": "dfe831d61e328347485ce1aff923c1a6caf9f222dfd86dcf129443ae1ff79ccf",
}
SHA = "a" * 64


def test_builtins_load_and_cover_scope():
    reg = load_registry()
    assert reg.problems == []
    wanted = EZ_STEP_TOOLS + ["bstrings", "rla", "hasher"] + GUIS + list(PINNED)
    assert set(wanted) <= set(reg.entries)
    for e in reg.entries.values():
        assert e.origin.startswith("builtin:"), e.name
        if e.kind != "pip":
            assert e.source.sha256 or e.authenticode, e.name
    for name in EZ_STEP_TOOLS + ["bstrings", "rla", "hasher"] + GUIS:
        e = reg.get(name)
        assert e.authenticode == ("ZimTech LLC", "Eric R. Zimmerman"), name
        assert e.source.url == f"https://download.ericzimmermanstools.com/net/{name}.zip", name
        assert e.install.dir == f"eztools/{name}", name
    for name, sha in PINNED.items():
        assert reg.get(name).source.sha256 == sha, name
        assert reg.get(name).authenticode == ()
    assert reg.get("yara-forge-core").optional is False
    assert reg.get("yara-forge-extended").optional is True
    sb = reg.get("signature-base")
    assert sb.optional is True and sb.install.rules_glob == "**/yara/*.yar"
    assert sb.archive_url() == ("https://github.com/Neo23x0/signature-base/archive/"
                                "06a9af77fab17c5492b27f7b921fa4907721a1ca.zip")
    assert sb.source.offline_name == "signature-base-06a9af77.zip"
    assert {e.name for e in reg.of_kind("rules")} == {"yara-forge-core", "yara-forge-extended",
                                                      "signature-base"}
    assert {e.name for e in reg.of_kind("gui")} == set(GUIS) | {"hasher"}
    agent = {e.name for e in reg.agent_tools()}
    assert agent >= set(EZ_STEP_TOOLS) | {"bstrings", "rla", "capa", "floss"}
    assert not agent & (set(GUIS) | {"hasher", "yara-forge-core"})
    assert reg.get("RECmd").agent_options["batch"] == {"flag": "--bn", "kind": "batch"}
    assert reg.get("capa").run.stdout == "capa.json" and reg.get("capa").output.format == "raw"
    assert reg.get("capa").family == "malware" and reg.get("floss").agent
    assert reg.get("yara-forge-core").install.rules_glob == "**/*.yar"
    # built-in files are read in name order: eztools.yaml, malware.yaml, yara.yaml
    order = list(reg.entries)
    assert order.index("PECmd") < order.index("capa") < order.index("yara-forge-core")


GOOD = f"""
tools:
  - name: mytool
    version: "1.2"
    kind: cli
    description: demo CSV tool
    source:
      url: https://example.invalid/dl/mytool.zip
      sha256: {SHA}
    install:
      exe: mytool.exe
    family: execution
    pipeline: true
    agent: true
    agent_options:
      limit: {{flag: --limit, kind: int}}
    run:
      args: ["-i", "{{input}}", "--out={{out_dir}}", "{{name}}.csv"]
      input_flag_mode: each_file
      inputs: ["Windows/Prefetch/*.pf"]
    output:
      format: csv
      glob: "*.csv"
      artifact: mytool
      ts: [Time]
      fields: {{process: Exe, user: null, message: "{{Exe}} ran"}}
"""


def _bad(name, args="[\"-f\", \"{input}\"]", source=f"{{url: https://example.invalid/x.zip, sha256: {SHA}}}"):
    return (f"  - name: {name}\n    kind: cli\n    source: {source}\n    install: {{exe: x.exe}}\n"
            f"    agent: true\n    run: {{args: {args}}}\n")


def test_user_entry_added_and_problems_collected(tmp_path):
    user = tmp_path / "user tools"
    user.mkdir()
    (user / "good.yaml").write_text(GOOD, encoding="utf-8")
    (user / "bad.yaml").write_text(
        "tools:\n"
        + _bad("PECmd")
        + _bad("nohash", source="{url: https://example.invalid/x.zip}")
        + _bad("amp", args='["-f", "{input}&calc"]')
        + _bad("evil", args='["{evil}"]')
        + _bad("nonstr", args='["-n", 5]')
        + _bad("good2"),
        encoding="utf-8")
    (user / "broken.yaml").write_text("tools: [\n", encoding="utf-8")
    (user / "README.md").write_text("not a tool\n", encoding="utf-8")
    reg = load_registry(user_dir=user)

    e = reg.get("mytool")
    assert e.origin == "user:good.yaml"
    assert e.install.dir == "mytool" and e.source.offline_name == "mytool.zip"
    assert e.archive_url() == "https://example.invalid/dl/mytool.zip"
    assert e.run.args == ("-i", "{input}", "--out={out_dir}", "{name}.csv")
    assert e.run.input_flag_mode == "each_file" and e.run.inputs == ("Windows/Prefetch/*.pf",)
    assert e.output.fields["process"] == "Exe" and e.output.fields["user"] is None
    assert e.output.ts == ("Time",) and e.agent_options["limit"]["flag"] == "--limit"
    with pytest.raises(TypeError):
        e.output.fields["process"] = "x"  # read-only
    import pickle
    assert pickle.loads(pickle.dumps(e)) == e  # parsers carrying an entry must pickle
    assert e in reg.pipeline_tools() and e in reg.agent_tools()
    assert reg.get("good2").origin == "user:bad.yaml"
    assert reg.get("PECmd").origin == "builtin:eztools.yaml"  # the built-in is kept
    for n in ("nohash", "amp", "evil", "nonstr"):
        assert reg.get(n) is None, n

    probs = reg.problems
    assert len(probs) == 6, probs

    def one(prefix):
        hits = [p for p in probs if p.startswith(prefix)]
        assert len(hits) == 1, (prefix, probs)
        return hits[0]
    assert "name already used by a built-in tool" in one("user:bad.yaml: PECmd: ")
    assert "sha256" in one("user:bad.yaml: nohash: ")
    assert "&" in one("user:bad.yaml: amp: ")
    assert "{evil}" in one("user:bad.yaml: evil: ")
    assert "string" in one("user:bad.yaml: nonstr: ")
    assert one("user:broken.yaml: ")


def test_user_entry_rejects_path_tricks_and_reserved_blocks(tmp_path):
    user = tmp_path / "u"
    user.mkdir()
    base = f"kind: cli, source: {{url: https://example.invalid/x.zip, sha256: {SHA}}}"
    (user / "t.yaml").write_text(
        "tools:\n"
        f"  - {{name: '..', {base}, install: {{exe: x.exe}}}}\n"
        f"  - {{name: updir, {base}, install: {{exe: x.exe, dir: ../outside}}}}\n"
        f"  - {{name: absdir, {base}, install: {{exe: x.exe, dir: 'C:/x'}}}}\n"
        f"  - {{name: subexe, {base}, install: {{exe: ../x.exe}}}}\n"
        f"  - {{name: ezblock, {base}, install: {{exe: x.exe}}, ez: {{step: ez_x}}}}\n"
        f"  - {{name: typo, {base}, install: {{exe: x.exe}}, agnet: true}}\n"
        f"  - {{name: plainhttp, kind: cli, source: {{url: 'http://example.invalid/x.zip', sha256: {SHA}}},"
        " install: {exe: x.exe}}\n"
        f"  - {{name: piperun, {base}, install: {{exe: x.exe}}, pipeline: true}}\n"
        f"  - {{name: mytool, {base}, install: {{exe: x.exe}}}}\n"
        f"  - {{name: mytool, {base}, install: {{exe: y.exe}}}}\n"
        f"  - {{name: batexe, {base}, install: {{exe: run.bat}}}}\n"
        f"  - {{name: cmdexe, {base}, install: {{exe: run.CMD}}}}\n"
        f"  - {{name: ps1exe, {base}, install: {{exe: run.ps1}}}}\n"
        f"  - {{name: starexe, {base}, install: {{exe: '*.exe'}}}}\n"
        f"  - {{name: devexe, {base}, install: {{exe: nul.exe}}}}\n"
        f"  - {{name: upperexe, {base}, install: {{exe: TOOL.EXE}}}}\n"
        "  - {name: signedrules, kind: rules, authenticode: [Some Signer],"
        " source: {url: 'https://example.invalid/r.zip'}, install: {rules_glob: '*.yar'}}\n"
        "  - {name: userpip, kind: pip, package: 'volatility3>=2.26,<3', module: volatility3}\n",
        encoding="utf-8")
    reg = load_registry(user_dir=user)
    assert reg.get("mytool").install.exe == "x.exe"  # the first one wins
    assert reg.get("upperexe").install.exe == "TOOL.EXE"  # .exe is case-insensitive
    for n in ("updir", "absdir", "subexe", "ezblock", "typo", "plainhttp", "piperun", "batexe",
              "cmdexe", "ps1exe", "starexe", "devexe", "signedrules", "userpip"):
        assert reg.get(n) is None, n
    assert len(reg.problems) == 16, reg.problems

    def problem(name):
        return next(p for p in reg.problems if p.startswith(f"user:t.yaml: {name}: "))
    assert "name already used" in problem("mytool")
    for n in ("batexe", "cmdexe", "ps1exe", "starexe", "devexe"):
        assert "<name>.exe" in problem(n), n
    assert "kind rules needs source.sha256" in problem("signedrules")
    assert "kind pip is reserved for built-in entries" in problem("userpip")


def test_builtin_pip_entry_validated():
    from dfir.toolreg.registry import check_entry

    def pip(package, module="volatility3"):
        return check_entry({"name": "vol", "kind": "pip", "package": package, "module": module},
                           "builtin:x.yaml")
    e = pip("volatility3>=2.26,<3")
    assert e.package == "volatility3>=2.26,<3" and e.module == "volatility3"
    assert pip("dpkt[extra]==1.9.8", "dpkt").package == "dpkt[extra]==1.9.8"
    assert pip("scapy ~= 2.6", "scapy.all").module == "scapy.all"
    for bad in ("volatility3", "git+https://github.com/x/y", "vol @ https://example.invalid/v.whl",
                "-e volatility3>=2", "--index-url=https://x volatility3>=2", "vol>=2; os_name=='nt'",
                "vol>=2 && calc"):
        with pytest.raises(ValueError, match="kind pip needs package"):
            pip(bad)
    for bad in ("vol-3", "vol.", ".vol", "vol 3", "vol/x"):
        with pytest.raises(ValueError, match="kind pip needs module"):
            pip("volatility3>=2.26,<3", bad)


def test_shipped_user_example_loads_when_enabled(tmp_path):
    example = Path(__file__).resolve().parents[2] / "config" / "tools" / "example-tool.yaml.disabled"
    (tmp_path / "example.yaml").write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
    reg = load_registry(user_dir=tmp_path)
    assert reg.problems == []
    e = reg.get("my-csv-tool")
    assert e.pipeline and e.agent and e.output.format == "csv" and e.origin == "user:example.yaml"
    assert load_registry(user_dir=example.parent).get("my-csv-tool") is None  # .disabled is not read


def test_builtin_problem_raises(tmp_path):
    (tmp_path / "x.yaml").write_text("tools:\n  - {name: bad, kind: cli}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="builtin:x.yaml: bad: "):
        load_registry(builtin_dir=tmp_path)


def test_registry_cache_follows_file_changes(tmp_path):
    user = tmp_path / "u"
    user.mkdir()
    assert load_registry(user_dir=user).get("mytool") is None
    (user / "good.yaml").write_text(GOOD, encoding="utf-8")
    assert load_registry(user_dir=user).get("mytool") is not None


def test_archive_url_github():
    reg = load_registry()
    capa = reg.get("capa")
    assert capa.archive_url() == ("https://github.com/mandiant/capa/releases/download/v10.0.0/"
                                  "capa-v10.0.0-windows.zip")
    assert capa.source.offline_name == "capa-v10.0.0-windows.zip"
    assert reg.get("yara-forge-core").archive_url() == (
        "https://github.com/YARAHQ/yara-forge/releases/download/20261206/yara-forge-rules-core.zip")
    assert reg.get("PECmd").archive_url() == "https://download.ericzimmermanstools.com/net/PECmd.zip"
    assert reg.get("PECmd").source.offline_name == "PECmd.zip"


def test_tools_root_relative(tmp_path):
    from dfir.case_folder import repo_root
    assert tools_root(Settings(workers=1, tools={})) == (repo_root() or Path.cwd()) / "tools"
    (tmp_path / "config").mkdir()
    f = tmp_path / "config" / "settings.yaml"
    f.write_text("workers: 1\ntools_dir: my tools\n", encoding="utf-8")
    assert tools_root(load_settings(f)) == tmp_path / "my tools"
    absolute = tmp_path / "elsewhere"
    f.write_text(f"workers: 1\ntools_dir: '{absolute.as_posix()}'\n", encoding="utf-8")
    assert tools_root(load_settings(f)) == absolute


def test_builtin_registry_files_tracked():
    """Every shipped built-in registry file is in git (a `*.yaml` ignore rule must never swallow
    them). Skipped outside a git checkout or without git."""
    import shutil
    import subprocess

    from dfir.toolreg.registry import BUILTIN_DIR
    repo = Path(__file__).resolve().parents[2]
    git = shutil.which("git")
    if git is None or not (repo / ".git").exists():
        pytest.skip("not inside a git checkout, or git is unavailable")
    try:
        r = subprocess.run([git, "ls-files", "src/dfir/toolreg/builtin"], cwd=repo, capture_output=True,
                           text=True, timeout=60, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as e:
        pytest.skip(f"git unavailable: {e}")
    if r.returncode != 0:
        pytest.skip(f"git ls-files failed: {r.stderr.strip()}")
    tracked = {Path(line).name for line in r.stdout.splitlines() if line.strip()}
    shipped = {p.name for p in BUILTIN_DIR.glob("*.yaml")}
    assert shipped, BUILTIN_DIR
    assert shipped <= tracked, f"untracked built-in registry files: {sorted(shipped - tracked)}"


@pytest.mark.parametrize("arg,reason", [
    ("-f{input}|calc", "contains forbidden character(s) '|'"),
    ("-f`calc`", "contains forbidden character(s) '`'"),
    ("%TEMP%", "contains forbidden character(s) '%'"),
    ("-f" + chr(0) + "x", "contains forbidden character(s) " + repr(chr(0))),
    ("{input", "has an unmatched brace"),
    ("input}", "has an unmatched brace"),
    ("{{input}", "has an unmatched brace"),
])
def test_run_args_rejects_shell_metacharacters_and_unmatched_braces(arg, reason):
    from dfir.toolreg.registry import _check_arg
    with pytest.raises(ValueError) as ei:
        _check_arg(arg)
    assert reason in str(ei.value) and "run.args item" in str(ei.value)
    assert _check_arg("{input}") == "{input}"
