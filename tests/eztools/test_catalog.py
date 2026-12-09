import pytest

from dfir.eztools.catalog import (DEFAULT_ARTIFACT_ENGINE, ENGINE_KEYS, ENGINES, TOOLS,
                                  check_artifact_engine, cli_tools, engine_for,
                                  engine_key_for_plugin, family_for_key, gui_tools, tool_for_step)
from dfir.settings import Settings


def test_every_cli_step_tool_has_unique_step_and_keys():
    step_tools = [t for t in cli_tools() if t.step]
    steps = [t.step for t in step_tools]
    assert len(steps) == 14 and len(set(steps)) == 14
    keys = [k for t in step_tools for k in t.engine_keys]
    assert len(keys) == len(set(keys))
    assert set(keys) == set(ENGINE_KEYS)
    for t in step_tools:
        assert t.kind == "cli" and t.step == "ez_" + t.name.lower()
        assert t.inputs and t.install_dir == f"eztools/{t.name}"
        assert tool_for_step(t.step) is t
        for k in t.engine_keys:
            assert ENGINE_KEYS[k][0] == t.name
    assert tool_for_step("nope") is None
    assert {t.name for t in cli_tools() if not t.step} == {"bstrings", "rla"}
    assert DEFAULT_ARTIFACT_ENGINE == {k: "ez" for k in ENGINE_KEYS}
    assert ENGINES == ("ez", "dissect", "both")
    assert "capa" not in TOOLS and "yara-forge-core" not in TOOLS

    assert TOOLS["MFTECmd"].engine_keys == ("mft", "usnjrnl")
    assert TOOLS["MFTECmd"].inputs == ("$MFT", "$Extend/$J")
    assert ENGINE_KEYS["mft"] == ("MFTECmd", ("mft",), ("mft.records",))
    assert ENGINE_KEYS["registry"] == ("RECmd", ("runkeys", "services", "userassist", "bam", "mru"),
                                       ("runkeys", "services", "userassist", "bam", "mru.opensave",
                                        "mru.lastvisited", "mru.recentdocs", "mru.run", "mru.acmru",
                                        "mru.mstsc", "mru.networkdrive", "mru.msoffice"))
    assert ENGINE_KEYS["sru"][2] == ("sru.application", "sru.network_data", "sru.network_connectivity")
    assert ENGINE_KEYS["jumplist"] == ("JLECmd", ("jumplist",), ())
    assert TOOLS["EvtxECmd"].data_dirs == ("Maps",) and TOOLS["SQLECmd"].data_dirs == ("Maps",)
    assert TOOLS["RECmd"].data_dirs == ("BatchExamples",)
    assert TOOLS["EvtxECmd"].exe == "EvtxECmd.exe" and TOOLS["EvtxECmd"].family == "eventlogs"

    guis = {t.name: t for t in gui_tools()}
    assert set(guis) == {"TimelineExplorer", "RegistryExplorer", "ShellBagsExplorer",
                         "JumpListExplorer", "EZViewer", "hasher"}
    assert guis["hasher"].gui_opens == () and guis["hasher"].step is None
    assert guis["TimelineExplorer"].gui_opens == ("*.csv", "*.tsv", "*.xlsx")
    assert guis["ShellBagsExplorer"].gui_opens == ("ntuser.dat", "usrclass.dat")
    assert "amcache.hve" in guis["RegistryExplorer"].gui_opens


def test_fallback_plugins_are_real_dissect_functions():
    from dissect.target.plugin import find_functions
    for key, (_tool, _prefixes, fallback) in ENGINE_KEYS.items():
        for name in fallback:
            found, _ = find_functions(name)
            assert any(f.name == name and f.output == "record" for f in found), (key, name)


def test_engine_key_for_plugin():
    assert engine_key_for_plugin("mft.records") == "mft"
    assert engine_key_for_plugin("evtx") == "evtx"
    assert engine_key_for_plugin("defender.evtx") is None
    assert engine_key_for_plugin("mru.opensave") == "registry"
    assert engine_key_for_plugin("tasks") is None
    assert engine_key_for_plugin("users") is None
    # the plugin names the other branch adds to the Dissect groups
    for plugin, key in (("usnjrnl", "usnjrnl"), ("shellbags", "shellbags"), ("userassist", "registry"),
                        ("bam", "registry"), ("recentfilecache", "recentfilecache"),
                        ("sru.application", "sru"), ("sru.network_data", "sru"),
                        ("sru.network_connectivity", "sru"), ("amcache.applications", "amcache"),
                        ("browser.history", "browser"), ("activitiescache", "windows_timeline"),
                        ("prefetch", "prefetch"), ("lnk", "lnk"), ("shimcache", "shimcache")):
        assert engine_key_for_plugin(plugin) == key, plugin
    assert engine_key_for_plugin("mftx") is None  # a prefix must end at a dot


def test_check_artifact_engine_rejects_unknown():
    with pytest.raises(ValueError, match="prefetch"):
        check_artifact_engine({"prefetch": "fast"})
    with pytest.raises(ValueError, match="nope"):
        check_artifact_engine({"nope": "ez"})
    with pytest.raises(ValueError, match="mapping"):
        check_artifact_engine(["prefetch"])
    merged = check_artifact_engine({"prefetch": "dissect"})
    assert merged == {**DEFAULT_ARTIFACT_ENGINE, "prefetch": "dissect"}
    assert check_artifact_engine(None) == DEFAULT_ARTIFACT_ENGINE
    assert check_artifact_engine(None) is not DEFAULT_ARTIFACT_ENGINE
    s = Settings(workers=1, tools={}, artifact_engine={"mft": "both"})
    assert engine_for("mft", s) == "both" and engine_for("prefetch", s) == "ez"
    assert engine_for("unknown", s) == "ez"
    with pytest.raises(ValueError, match="artifact_engine"):
        Settings(workers=1, tools={}, artifact_engine={"mft": "never"})


def test_family_for_key():
    assert family_for_key("evtx") == "eventlogs"
    assert family_for_key("prefetch") == "execution"
    assert family_for_key("registry") == "persistence"
    assert family_for_key("usnjrnl") == "filesystem"
    assert family_for_key("jumplist") == "user_activity"
    assert family_for_key("sru") == "network"
    assert family_for_key("browser") == "browser"
    assert family_for_key("nope") == "other"
