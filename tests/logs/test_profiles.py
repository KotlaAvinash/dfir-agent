import re
import subprocess
import sys
from importlib import resources
from pathlib import Path

from dfir.logs.profiles import load_profiles, map_value, parse_profile

BUILTINS = [
    "crowdstrike_fdr", "crowdstrike_event_search_csv", "crowdstrike_detections_json",
    "zscaler_nss_web_csv", "zscaler_nss_web_json", "zscaler_zia_export_csv", "syslog_rfc3164",
    "syslog_rfc5424", "linux_auth", "windows_firewall", "iis_w3c", "apache_combined",
    "aws_cloudtrail", "sysinternals_autoruns_csv", "ftk_listing", "cef", "leef",
    "generic_jsonl", "generic_csv", "generic_text", "windows_evtx",
]


def test_windows_evtx_pseudo_profile_builtin():
    ps = load_profiles()
    p = ps.by_name["windows_evtx"]
    assert (p.format, p.category, p.generic, p.group) == ("evtx", "eventlogs", False, "per_folder")
    assert p not in ps.specific  # never scored


def test_all_builtin_profiles_load():
    ps = load_profiles()
    assert ps.errors == []
    for name in BUILTINS:
        assert name in ps.by_name, name
        p = ps.by_name[name]
        assert re.fullmatch(r"[0-9a-f]{64}", p.content_hash)
    assert {n for n, p in ps.by_name.items() if p.generic} == {"generic_jsonl", "generic_csv",
                                                               "generic_text"}
    assert ps.by_name["linux_auth"].category == "auth"
    assert ps.by_name["windows_firewall"].category == "network"
    assert ps.by_name["aws_cloudtrail"].category == "cloud"
    assert {"nginx", "apache", "httpd"} <= set(ps.by_name["apache_combined"].path_hints)
    aut = ps.by_name["sysinternals_autoruns_csv"]
    assert (aut.category, aut.naive_ts, aut.group) == ("persistence", True, "per_file")
    assert aut.host_from_filename == r"autorunsc?-(?P<host>[^.]+)\.csv$"
    assert aut.ts_spec == "strptime:%m/%d/%Y %I:%M %p|%m/%d/%Y %H:%M"
    assert re.search(aut.host_from_filename, "autorunsc-dc01.csv").group("host") == "dc01"
    ftk = ps.by_name["ftk_listing"]
    assert (ftk.category, ftk.group) == ("filesystem", "per_file")


def test_profiles_ship_as_package_data():
    """The YAMLs are read through importlib.resources, so they work from an installed package."""
    root = resources.files("dfir.logs") / "profile_data"
    names = {e.name for e in root.iterdir()}
    assert {f"{n}.yaml" for n in BUILTINS} <= names
    assert 'logs/profile_data/*.yaml' in (Path(__file__).parents[2] / "pyproject.toml").read_text("utf-8")
    code = ("from dfir.logs.profiles import load_profiles; p = load_profiles(); "
            "print(len(p.by_name), len(p.errors))")
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                         cwd=str(Path(__file__).parent))
    assert out.stdout.split() == [str(len(BUILTINS)), "0"], out.stderr


def test_user_profile_overrides_builtin(tmp_path):
    base = load_profiles()
    (tmp_path / "mine.yaml").write_text(
        "name: cef\ntitle: My CEF\ncategory: network\nformat: cef\nrequired_keys: [cef_vendor]\n"
        "ts_spec: epoch_auto\nfields:\n  ts: rt\n", encoding="utf-8")
    (tmp_path / "new.yaml").write_text(
        "name: custom_log\nformat: csv\nheader_regex: '^X'\n", encoding="utf-8")
    ps = load_profiles(tmp_path)
    assert ps.errors == []
    assert ps.by_name["cef"].title == "My CEF"
    assert ps.by_name["cef"].required_keys == ["cef_vendor"]
    assert ps.by_name["cef"].content_hash != base.by_name["cef"].content_hash
    assert "custom_log" in ps.by_name
    assert ps.fingerprint != base.fingerprint
    assert load_profiles().fingerprint == base.fingerprint


def test_invalid_user_profile_reported(tmp_path):
    (tmp_path / "bad_yaml.yaml").write_text("name: [unclosed\n", encoding="utf-8")
    (tmp_path / "bad_format.yaml").write_text("name: x\nformat: nope\nrequired_keys: [a]\n", encoding="utf-8")
    (tmp_path / "bad_regex.yaml").write_text("name: y\nformat: csv\nheader_regex: '('\n", encoding="utf-8")
    (tmp_path / "no_rule.yaml").write_text("name: z\nformat: csv\n", encoding="utf-8")
    (tmp_path / "good.yaml").write_text("name: g\nformat: csv\nrequired_keys: [a]\n", encoding="utf-8")
    ps = load_profiles(tmp_path)
    assert len(ps.errors) == 4
    assert any("bad_yaml.yaml" in e for e in ps.errors)
    assert "g" in ps.by_name and len(ps.by_name) == len(BUILTINS) + 1


def test_evtx_pseudo_profile_accepted():
    p = parse_profile("name: windows_evtx\nformat: evtx\ncategory: windows_eventlog\n")
    assert p.format == "evtx"


def test_field_map_join_and_case_insensitive():
    p = parse_profile("name: t\nformat: w3c\nrequired_keys: [date]\nts_spec: w3c\n"
                      "fields:\n  ts: {sources: [date, time], parse: join}\n  user: UserName\n")
    assert map_value(p.fields["ts"], {"Date": "2020-09-18", "TIME": "04:17:00"}) == "2020-09-18 04:17:00"
    assert map_value(p.fields["user"], {"username": "bob"}) == "bob"
    assert map_value(p.fields["user"], {}) == ""


def test_ineffective_rules_rejected(tmp_path):
    bad = {
        "hdr_on_text": "name: a1\nformat: text\nheader_regex: '^X'\n",
        "hdr_on_jsonl": "name: a2\nformat: jsonl\nheader_regex: '^X'\nrequired_keys: [k]\n",
        "line_on_csv": "name: a3\nformat: csv\nline_regex: '^X'\nrequired_keys: [k]\n",
        "minfields_on_regex": "name: a4\nformat: regex\nline_regex: '^(?P<a>.)'\nmin_fields: 2\n",
        "no_effective_rule": "name: a5\nformat: text\nmin_fields: 1\n",
    }
    for k, v in bad.items():
        (tmp_path / f"{k}.yaml").write_text(v, encoding="utf-8")
    (tmp_path / "ok.yaml").write_text("name: ok1\nformat: tsv\nheader_regex: '^X'\n", encoding="utf-8")
    ps = load_profiles(tmp_path)
    assert len(ps.errors) == 5, ps.errors
    assert "ok1" in ps.by_name
    assert not {"a1", "a2", "a3", "a4", "a5"} & set(ps.by_name)
