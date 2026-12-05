from pathlib import Path

from dfir.settings import load_settings


def test_load_settings_resolves_tool_paths(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/settings.yaml").write_text(
        "workers: 4\ntools:\n  hayabusa: tools/hayabusa/hayabusa.exe\n"
        "dissect_plugins_fast: [evtx, prefetch]\n")
    s = load_settings(tmp_path / "config/settings.yaml")
    assert s.workers == 4
    assert s.tools["hayabusa"] == tmp_path / "tools/hayabusa/hayabusa.exe"
    assert s.sql_row_cap == 200 and s.tool_output_chars == 20000
    assert s.agent_max_steps == 60 and s.step_timeout_s == 7200
    assert s.dissect_plugins_fast == ["evtx", "prefetch"]


def test_agent_db_limits_defaults_and_repo_config():
    from dfir.settings import Settings
    s = Settings(workers=1, tools={})
    assert s.agent_db_memory_limit == "4GB" and s.agent_db_threads == 4
    st = load_settings(Path(__file__).resolve().parents[1] / "config" / "settings.yaml")
    assert st.agent_db_memory_limit == "4GB" and st.agent_db_threads == 4


def test_repo_dissect_plugins_are_real_functions():
    # M2: `amcache` is only a namespace; the config must name real record functions.
    from dissect.target.plugin import find_functions
    st = load_settings(Path(__file__).resolve().parents[1] / "config" / "settings.yaml")
    assert "amcache" not in st.dissect_plugins_fast
    assert {"amcache.applications", "amcache.application_files"} <= set(st.dissect_plugins_fast)
    for name in st.dissect_plugins_fast:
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
