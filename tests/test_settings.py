from pathlib import Path

import pytest

from dfir.settings import load_settings


def test_load_settings_resolves_tool_paths(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/settings.yaml").write_text(
        "workers: 4\ntools:\n  hayabusa: tools/hayabusa/hayabusa.exe\n"
        "dissect_plugin_groups:\n  logs: [evtx]\n  exec: [prefetch, shimcache]\n")
    s = load_settings(tmp_path / "config/settings.yaml")
    assert s.workers == 4
    assert s.tools["hayabusa"] == tmp_path / "tools/hayabusa/hayabusa.exe"
    assert s.sql_row_cap == 200 and s.tool_output_chars == 20000
    assert s.agent_max_steps == 60 and s.step_timeout_s == 7200
    assert s.dissect_plugin_groups == {"logs": ["evtx"], "exec": ["prefetch", "shimcache"]}
    assert list(s.dissect_plugin_groups) == ["logs", "exec"]  # insertion order kept


def test_dissect_plugin_groups_default_and_validation(tmp_path):
    import pytest
    from dfir.settings import Settings
    assert Settings(workers=1, tools={}).dissect_plugin_groups == {
        "evtx": ["evtx"],
        "execution": ["prefetch", "amcache.applications", "amcache.application_files", "shimcache"],
        "persistence": ["services", "runkeys", "tasks"],
        "accounts": ["users"],
        "filesystem": ["lnk"],
        "browser": ["browser.history"],
        "mft": ["mft.records"],
        "usnjrnl": ["usnjrnl"],
        "registry_activity": ["shellbags", "userassist", "bam", "recentfilecache",
                              "mru.opensave", "mru.lastvisited", "mru.recentdocs", "mru.run",
                              "mru.acmru", "mru.mstsc", "mru.networkdrive", "mru.msoffice"],
        # no defender.evtx: the evtx group already parses the Defender Operational log (F7)
        "defender": ["defender.quarantine", "defender.exclusions",
                     "defender.mplog", "defender.mpcmdrun"],
        "sru": ["sru.application", "sru.network_data", "sru.network_connectivity"],
    }
    (tmp_path / "config").mkdir()
    f = tmp_path / "config/settings.yaml"
    for bad, msg in (("dissect_plugin_groups:\n  bad-name: [evtx]\n", "bad-name"),
                     ("dissect_plugin_groups:\n  ok: []\n", "ok"),
                     ("dissect_plugin_groups:\n  ok: evtx\n", "ok"),
                     ("dissect_plugin_groups:\n  ok: [evtx, '']\n", "ok"),
                     ("dissect_plugin_groups: [evtx]\n", "dissect_plugin_groups")):
        f.write_text("workers: 1\n" + bad)
        with pytest.raises(ValueError, match=msg):
            load_settings(f)
    f.write_text("workers: 1\ndissect_plugins_fast: [evtx]\n")  # the old setting names the new one
    with pytest.raises(ValueError, match="dissect_plugin_groups"):
        load_settings(f)
    with pytest.raises(ValueError, match="identifier"):
        Settings(workers=1, tools={}, dissect_plugin_groups={"a b": ["evtx"]})


def test_plugin_group_whose_step_id_collides_fails_at_settings_load(tmp_path):
    # group evtx_extract -> step dissect_evtx_extract, already a windows_disk step: a startup error
    # naming the group, not a mid-run "duplicate step id" abort of the pipeline stage
    (tmp_path / "config").mkdir()
    f = tmp_path / "config/settings.yaml"
    f.write_text("workers: 1\ndissect_plugin_groups:\n  evtx_extract: [evtx]\n  ok: [lnk]\n")
    with pytest.raises(ValueError, match="evtx_extract") as e:
        load_settings(f)
    assert "dissect_evtx_extract" in str(e.value) and "windows_disk" in str(e.value)
    f.write_text("workers: 1\ndissect_plugin_groups:\n  ok: [lnk]\n")
    assert load_settings(f).dissect_plugin_groups == {"ok": ["lnk"]}


def test_agent_db_limits_defaults_and_repo_config():
    from dfir.settings import Settings
    s = Settings(workers=1, tools={})
    assert s.agent_db_memory_limit == "4GB" and s.agent_db_threads == 4
    st = load_settings(Path(__file__).resolve().parents[1] / "config" / "settings.yaml")
    assert st.agent_db_memory_limit == "4GB" and st.agent_db_threads == 4


def test_loader_memory_limit_default_and_repo_config():
    from dfir.settings import Settings
    assert Settings(workers=1, tools={}).loader_memory_limit == "8GB"
    st = load_settings(Path(__file__).resolve().parents[1] / "config" / "settings.yaml")
    assert st.loader_memory_limit == "8GB"


@pytest.mark.parametrize("field", ["loader_memory_limit", "agent_db_memory_limit"])
def test_memory_limits_validated(field):
    from dfir.settings import Settings, memory_limit_bytes
    for ok in ("8GB", "8 GB", "512mb", "4GiB", "1.5GB", "2G", "75%"):
        Settings(workers=1, tools={}, **{field: ok})
    for bad in ("abc", "8", "8 GBs", "0GB", "1KB", "", "8 gigabytes", 8, "150%"):
        with pytest.raises(ValueError, match=field):
            Settings(workers=1, tools={}, **{field: bad})
    assert memory_limit_bytes("8GB") == 8 * 10**9 and memory_limit_bytes("4GiB") == 4 * 2**30
    assert memory_limit_bytes("50%") is None


def test_repo_dissect_plugins_are_real_functions():
    # M2: `amcache` is only a namespace; the config must name real record functions.
    from dissect.target.plugin import find_functions
    from dfir.settings import Settings
    st = load_settings(Path(__file__).resolve().parents[1] / "config" / "settings.yaml")
    plugins = [p for group in st.dissect_plugin_groups.values() for p in group]
    assert "amcache" not in plugins
    assert {"amcache.applications", "amcache.application_files"} <= set(plugins)
    assert st.dissect_plugin_groups == Settings(workers=1, tools={}).dissect_plugin_groups
    for name in plugins:
        found, _ = find_functions(name)
        assert any(f.name == name and f.output == "record" for f in found), name


def test_media_hash_setting(tmp_path):
    import pytest
    (tmp_path / "config").mkdir()
    f = tmp_path / "config/settings.yaml"
    f.write_text("workers: 1\n")
    assert load_settings(f).media_hash == "auto"
    f.write_text("workers: 1\nmedia_hash: off\n")
    assert load_settings(f).media_hash == "off"
    f.write_text("workers: 1\nmedia_hash: sometimes\n")
    with pytest.raises(ValueError, match="media_hash"):
        load_settings(f)


def test_shipped_yaml_equals_dataclass_defaults():
    import dataclasses
    from dfir.settings import Settings
    cfg = Path(__file__).parents[1] / "config"
    s = load_settings(cfg / "settings.yaml")
    expected = Settings(workers=s.workers, tools=s.tools, log_profiles_dir=cfg / "log_profiles",
                        user_tools_dir=cfg / "tools")
    assert s == expected
    assert dataclasses.replace(expected) == s


def test_documented_values_in_the_yaml_equal_the_defaults(tmp_path):
    """Uncomment the shipped yaml's commented keys: the documented values must still be the defaults."""
    import re
    from dfir.settings import Settings
    cfg = Path(__file__).parents[1] / "config"
    text = (cfg / "settings.yaml").read_text(encoding="utf-8")
    import dataclasses
    keys = "|".join(f.name for f in dataclasses.fields(Settings))
    out = []
    for line in text.splitlines():
        # a commented setting (`# key: value`) or the nested lines under it
        m = re.match(rf"^# ((?:(?:{keys}):(?:\s|$)|  |- ).*)$", line)
        out.append(m.group(1) if m else line)
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "settings.yaml").write_text("\n".join(out) + "\n", encoding="utf-8")
    s = load_settings(tmp_path / "config" / "settings.yaml")
    d = Settings(workers=s.workers, tools=s.tools, log_profiles_dir=tmp_path / "config" / "log_profiles",
                 user_tools_dir=tmp_path / "config" / "tools")
    d.cases_root = s.cases_root  # the one documented example path (no default to compare with)
    assert s.cases_root is not None
    # `team` is a raw mapping parsed by TeamSettings: compare the parsed values instead (skills_dir is
    # a documented example path with no default)
    import dataclasses as dc
    from dfir.team.config import TeamSettings
    assert s.team, "the documented team block should have been uncommented"
    ts, td = TeamSettings.from_settings(s), TeamSettings.from_settings(d)
    assert ts.skills_dir is not None
    assert dc.replace(ts, skills_dir=None) == td
    s.team = d.team
    assert s == d


def test_memory_limit_overflow_rejected_naming_field():
    from dfir.settings import Settings
    for bad in ("1e400GB", "infGB", "nanGB"):
        with pytest.raises(ValueError, match="loader_memory_limit"):
            Settings(workers=1, tools={}, loader_memory_limit=bad)


@pytest.mark.parametrize("field", ["tool_run_timeout_s", "yara_max_file_bytes"])
@pytest.mark.parametrize("bad", [0, -5, 1.5, "600", True, None])
def test_positive_int_tool_settings_are_enforced(field, bad):
    from dfir.settings import Settings
    with pytest.raises(ValueError, match=field):
        Settings(workers=1, tools={}, **{field: bad})
    assert getattr(Settings(workers=1, tools={}, **{field: 7}), field) == 7


def test_tool_settings_defaults_and_relative_dir(tmp_path):
    from dfir.eztools.catalog import DEFAULT_ARTIFACT_ENGINE
    from dfir.settings import DEFAULT_ARTIFACT_CATEGORIES, Settings
    s = Settings(workers=1, tools={})
    assert s.tools_dir is None and s.user_tools_dir is None
    assert s.artifact_engine == DEFAULT_ARTIFACT_ENGINE and s.artifact_engine is not DEFAULT_ARTIFACT_ENGINE
    assert s.ez_recmd_batch == "DFIRBatch.reb" and s.tool_run_timeout_s == 600
    assert s.yara_rule_sets == ["yara-forge-core"] and s.yara_max_file_bytes == 268435456
    for key, cat in (("windows_timeline", "execution"), ("sqlite", "browser"),
                     ("recentfilecache", "execution"), ("shellbags", "filesystem"),
                     ("sru", "execution"), ("yara", "edr"), ("capa", "edr"), ("evtx", "eventlogs")):
        assert DEFAULT_ARTIFACT_CATEGORIES[key] == cat, key
    (tmp_path / "config").mkdir()
    f = tmp_path / "config" / "settings.yaml"
    f.write_text("workers: 1\ntools_dir: tools/x\nartifact_engine:\n  prefetch: dissect\n", encoding="utf-8")
    s = load_settings(f)
    assert s.tools_dir == tmp_path / "tools" / "x"
    assert s.user_tools_dir == tmp_path / "config" / "tools"
    assert s.artifact_engine == {**DEFAULT_ARTIFACT_ENGINE, "prefetch": "dissect"}
    f.write_text("workers: 1\nuser_tools_dir: my tools\n", encoding="utf-8")
    assert load_settings(f).user_tools_dir == tmp_path / "my tools"  # relative: against the repo root
    absolute = tmp_path / "abs tools"
    f.write_text(f"workers: 1\nuser_tools_dir: '{absolute.as_posix()}'\n", encoding="utf-8")
    assert load_settings(f).user_tools_dir == absolute
    f.write_text("workers: 1\nartifact_engine:\n  prefetch: sometimes\n", encoding="utf-8")
    with pytest.raises(ValueError, match="artifact_engine"):
        load_settings(f)


def test_ez_recmd_batch_must_be_bare_name():
    from dfir.settings import Settings
    assert Settings(workers=1, tools={}, ez_recmd_batch="Kroll_Batch.reb").ez_recmd_batch == "Kroll_Batch.reb"
    for bad in ("..\\x.reb", "../x.reb", "sub/x.reb", "C:x.reb", "C:\\x.reb", "..", ".", "", "x\0.reb", 5):
        with pytest.raises(ValueError, match="ez_recmd_batch"):
            Settings(workers=1, tools={}, ez_recmd_batch=bad)


def test_yara_rule_sets_must_name_rules_entries(tmp_path):
    from dfir.settings import Settings
    (tmp_path / "config" / "tools").mkdir(parents=True)
    f = tmp_path / "config" / "settings.yaml"
    f.write_text("workers: 1\nyara_rule_sets: [yara-forge-core, yara-forge-extended]\n", encoding="utf-8")
    assert load_settings(f).yara_rule_sets == ["yara-forge-core", "yara-forge-extended"]
    for bad in ("capa", "nope", "my-rules"):
        f.write_text(f"workers: 1\nyara_rule_sets: [{bad}]\n", encoding="utf-8")
        with pytest.raises(ValueError, match=f"yara_rule_sets.*{bad}"):
            load_settings(f)
    # a user rules entry (config/tools next to the settings file) may be named
    (tmp_path / "config" / "tools" / "rules.yaml").write_text(
        "tools:\n  - name: my-rules\n    kind: rules\n"
        f"    source: {{url: https://example.invalid/r.zip, sha256: {'b' * 64}}}\n"
        "    install: {rules_glob: '**/*.yar'}\n", encoding="utf-8")
    assert load_settings(f).yara_rule_sets == ["my-rules"]
    for bad in ("yara-forge-core", [""], [5], None):
        with pytest.raises(ValueError, match="yara_rule_sets"):
            Settings(workers=1, tools={}, yara_rule_sets=bad)


def test_memory_plugin_groups_default_and_validation():
    from dfir.settings import Settings
    s = Settings(workers=1, tools={})
    assert s.memory_plugin_groups["processes"] == ["windows.pslist.PsList", "windows.pstree.PsTree"]
    assert "handles" not in s.memory_plugin_groups
    with pytest.raises(ValueError, match="memory_plugin_groups"):
        Settings(workers=1, tools={}, memory_plugin_groups={"bad name": ["x"]})


def test_volatility_symbols_dir_relative_to_repo_root(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/settings.yaml").write_text(
        "workers: 1\nvolatility_symbols_dir: tools/vol/symbols\n", encoding="utf-8")
    s = load_settings(tmp_path / "config/settings.yaml")
    assert s.volatility_symbols_dir == tmp_path / "tools/vol/symbols"


def test_volatility_offline_must_be_bool(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/settings.yaml").write_text("workers: 1\nvolatility_offline: maybe\n", encoding="utf-8")
    with pytest.raises(ValueError, match="volatility_offline"):
        load_settings(tmp_path / "config/settings.yaml")


def test_default_memory_plugins_exist_and_not_deprecated():
    import volatility3.framework as fw
    import volatility3.plugins as vp
    from volatility3.framework import deprecation
    from dfir.settings import DEFAULT_MEMORY_PLUGIN_GROUPS
    fw.require_interface_version(2, 0, 0)
    fw.import_files(vp, True)
    avail = fw.list_plugins()
    for group in DEFAULT_MEMORY_PLUGIN_GROUPS.values():
        for name in group:
            assert name in avail and not issubclass(avail[name], deprecation.PluginRenameClass), name
    assert "windows.handles.Handles" in avail and "windows.info.Info" in avail and "windows.envars.Envars" in avail
