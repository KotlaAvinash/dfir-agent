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
