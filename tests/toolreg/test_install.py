import hashlib
import os
from pathlib import Path

import pytest

from dfir.toolreg import install as inst
from dfir.toolreg import status
from dfir.toolreg.install import InstallResult, Signature, adopt_existing, install_all, install_tool
from dfir.toolreg.registry import load_registry

from .fakes import (EZ_SIGNERS, FakeOpener, FakeResponse, ez_entry, fake_builtin_registry, md5,
                    not_modified, pinned_entry, read_lock, runs_prober, settings_for, sha256, spaced,
                    valid_verifier, write_lock, write_zip)

PECMD_EXE = b"MZ fake PECmd bytes"


@pytest.fixture(autouse=True)
def _fresh():
    status.clear_caches()
    yield
    status.clear_caches()


@pytest.fixture
def d(tmp_path):
    return spaced(tmp_path)


def test_install_authenticode_tool_from_offline_folder_records_lock(d):
    offline, root = d / "offline zips", d / "tools root"
    data = write_zip(offline / "pecmd.ZIP", {"PECmd.exe": PECMD_EXE, "readme.txt": "hi"})
    verify = valid_verifier("ZimTech LLC", "2026.11.0.0")
    res = install_tool(ez_entry("PECmd"), root, offline_dir=offline, verifier=verify,
                       prober=runs_prober(True, "help exit 0"))
    assert isinstance(res, InstallResult)
    assert (res.ok, res.action) == (True, "installed"), res.detail
    exe = root / "eztools" / "PECmd" / "PECmd.exe"
    assert exe.read_bytes() == PECMD_EXE
    lock = read_lock(root)
    assert lock["schema"] == 1
    e = lock["tools"]["PECmd"]
    assert e["archive_sha256"] == hashlib.sha256(data).hexdigest()
    assert e["archive_md5"] == hashlib.md5(data).hexdigest()
    assert e["exe_sha256"] == hashlib.sha256(PECMD_EXE).hexdigest()
    assert e["exe_md5"] == hashlib.md5(PECMD_EXE).hexdigest()
    assert e["verified_by"] == "authenticode:ZimTech LLC"
    assert e["signature"] == "Valid" and e["version"] == "2026.11.0.0"
    assert e["source"] == "local" and e["archive"] == "pecmd.ZIP"
    assert e["path"] == "eztools/PECmd" and e["exe"] == "PECmd.exe"
    assert e["kind"] == "cli" and e["runs"] is True and e["runs_detail"] == "help exit 0"
    assert e["installed_utc"].endswith("Z")
    assert e["url"] == "https://download.ericzimmermanstools.com/net/PECmd.zip"
    assert [p.name for p in verify.calls] == ["PECmd.exe"]
    assert not (root / ".staging" / "PECmd").exists()
    assert not (root / "tools-lock.json.tmp").exists()
    # same archive again: nothing to do
    again = install_tool(ez_entry("PECmd"), root, offline_dir=offline, verifier=verify,
                         prober=runs_prober())
    assert (again.ok, again.action) == (True, "unchanged")


def test_install_offline_archive_missing(d):
    (d / "offline").mkdir()
    res = install_tool(ez_entry("PECmd"), d / "root", offline_dir=d / "offline", verifier=valid_verifier(),
                       prober=runs_prober())
    assert (res.ok, res.action) == (False, "failed")
    assert "archive PECmd.zip not in" in res.detail


def test_install_rejects_bad_signer_and_keeps_old(d):
    offline, root = d / "offline", d / "root"
    write_zip(offline / "PECmd.zip", {"PECmd.exe": PECMD_EXE})
    assert install_tool(ez_entry("PECmd"), root, offline_dir=offline, verifier=valid_verifier(),
                        prober=runs_prober()).action == "installed"
    before = read_lock(root)
    write_zip(offline / "PECmd.zip", {"PECmd.exe": b"MZ evil", "helper.exe": b"MZ helper"})

    def verifier(path):
        return Signature("Valid", "Mallory Inc", "1.0") if path.name == "helper.exe" else \
            Signature("Valid", "ZimTech LLC", "9.9")

    res = install_tool(ez_entry("PECmd"), root, offline_dir=offline, verifier=verifier, prober=runs_prober())
    assert (res.ok, res.action) == (False, "rejected")
    assert "helper.exe" in res.detail and "Mallory Inc" in res.detail
    assert (root / "eztools" / "PECmd" / "PECmd.exe").read_bytes() == PECMD_EXE
    assert read_lock(root) == before
    assert not (root / ".staging" / "PECmd").exists()

    def unsigned(path):
        return Signature("NotSigned", "", "")

    res = install_tool(ez_entry("PECmd"), root, offline_dir=offline, verifier=unsigned, prober=runs_prober())
    assert res.action == "rejected" and "NotSigned" in res.detail
    assert (root / "eztools" / "PECmd" / "PECmd.exe").read_bytes() == PECMD_EXE


def test_install_rejects_when_exe_missing_from_archive(d):
    write_zip(d / "off" / "PECmd.zip", {"Other.exe": b"MZ"})
    res = install_tool(ez_entry("PECmd"), d / "root", offline_dir=d / "off", verifier=valid_verifier(),
                       prober=runs_prober())
    assert res.action == "rejected" and "PECmd.exe" in res.detail


def test_install_pinned_sha_mismatch_rejected(d):
    root = d / "root"
    entry = pinned_entry("capa", "0" * 64, exe="capa.exe", version="10.0.0")
    url = entry.archive_url()
    opener = FakeOpener({url: write_zip(d / "src.zip", {"capa.exe": b"MZ capa"})})
    res = install_tool(entry, root, opener=opener, verifier=valid_verifier(), prober=runs_prober())
    assert (res.ok, res.action) == (False, "rejected")
    assert "sha256 mismatch" in res.detail
    assert not (root / "capa").exists()
    assert not (root / ".cache" / "capa" / entry.source.offline_name).exists()
    assert "capa" not in (status.load_lock(root).get("tools") or {})


def test_install_pinned_sha_ok_no_authenticode(d):
    root = d / "root"
    data = write_zip(d / "off" / "capa-v10.0.0-windows.zip", {"capa.exe": b"MZ capa"})
    entry = pinned_entry("capa", sha256(data), exe="capa.exe", version="10.0.0")

    def no_verifier(path):
        raise AssertionError("authenticode must not be called for a sha256-pinned tool")

    res = install_tool(entry, root, offline_dir=d / "off", verifier=no_verifier, prober=runs_prober())
    assert (res.ok, res.action) == (True, "installed"), res.detail
    e = read_lock(root)["tools"]["capa"]
    assert e["verified_by"] == "sha256" and e["version"] == "10.0.0"
    assert e["archive_sha256"] == sha256(data) and e["archive_md5"] == md5(data)
    assert e["signature"] is None
    assert (root / "capa" / "capa.exe").read_bytes() == b"MZ capa"


@pytest.mark.parametrize("member", ["../evil.exe", "/abs.exe", "C:/evil.exe", "a/../../evil.exe",
                                    "a/b:stream.txt", "..\\evil.exe"])
def test_install_rejects_zip_slip(d, member):
    root = d / "root"
    data = write_zip(d / "off" / "tool-v1.0.0-windows.zip", {"tool.exe": b"MZ", member: b"x"})
    entry = pinned_entry("tool", sha256(data), exe="tool.exe")
    res = install_tool(entry, root, offline_dir=d / "off", verifier=valid_verifier(), prober=runs_prober())
    assert (res.ok, res.action) == (False, "rejected"), res.detail
    assert "unsafe" in res.detail
    assert not (d / "evil.exe").exists() and not (root / "evil.exe").exists()
    assert not (root / "tool").exists()


def test_install_rejects_too_many_members(d, monkeypatch):
    monkeypatch.setattr(inst, "MAX_MEMBERS", 3)
    data = write_zip(d / "off" / "tool-v1.0.0-windows.zip", {f"f{i}.txt": b"x" for i in range(5)})
    entry = pinned_entry("tool", sha256(data), exe="tool.exe")
    res = install_tool(entry, d / "root", offline_dir=d / "off", verifier=valid_verifier(),
                       prober=runs_prober())
    assert res.action == "rejected" and "members" in res.detail


def test_install_requires_data_dirs(d):
    root = d / "root"
    write_zip(d / "off" / "EvtxECmd.zip", {"EvtxeCmd/EvtxECmd.exe": b"MZ evtx"})
    entry = ez_entry("EvtxECmd", data_dirs=["Maps"])
    res = install_tool(entry, root, offline_dir=d / "off", verifier=valid_verifier(), prober=runs_prober())
    assert (res.ok, res.action) == (False, "rejected")
    assert "Maps" in res.detail
    write_zip(d / "off" / "EvtxECmd.zip", {"EvtxeCmd/EvtxECmd.exe": b"MZ evtx",
                                           "EvtxeCmd/Maps/a.map": "x"})
    res = install_tool(entry, root, offline_dir=d / "off", verifier=valid_verifier(), prober=runs_prober())
    assert res.action == "installed", res.detail
    e = read_lock(root)["tools"]["EvtxECmd"]
    assert e["exe"] == "EvtxeCmd/EvtxECmd.exe"
    assert status.find_exe(root / "eztools" / "EvtxECmd", "EvtxECmd.exe").is_file()


def test_install_rules_writes_notice_and_counts(d):
    root = d / "root"
    data = write_zip(d / "off" / "rules-v20261206-windows.zip", {
        "rules-x/LICENSE": "DRL 1.1 text",
        "rules-x/yara/a.yar": "rule a { condition: true }",
        "rules-x/yara/b.yar": "rule b { condition: true }",
        "rules-x/other/c.yara": "not matched"})
    entry = pinned_entry("rules", sha256(data), kind="rules", rules_glob="**/yara/*.yar",
                         version="20261206", dir="yara/rules")
    res = install_tool(entry, root, offline_dir=d / "off", verifier=valid_verifier(), prober=runs_prober())
    assert (res.ok, res.action) == (True, "installed"), res.detail
    e = read_lock(root)["tools"]["rules"]
    assert e["rules_files"] == 2 and e["kind"] == "rules" and e["verified_by"] == "sha256"
    assert e["version"] == "20261206" and e["exe"] is None
    notice = (root / "yara" / "rules" / "NOTICE.txt").read_text(encoding="utf-8")
    assert entry.archive_url() in notice and "20261206" in notice and sha256(data) in notice
    assert "rule licences are listed per source repository inside the rule file comments" in notice
    assert "DRL 1.1 text" in (root / "yara" / "rules" / "LICENSE").read_text(encoding="utf-8")


def test_install_rules_without_matching_files_rejected(d):
    data = write_zip(d / "off" / "rules-v1.0.0-windows.zip", {"readme.md": "no rules"})
    entry = pinned_entry("rules", sha256(data), kind="rules", rules_glob="**/*.yar")
    res = install_tool(entry, d / "root", offline_dir=d / "off", verifier=valid_verifier(),
                       prober=runs_prober())
    assert res.action == "rejected" and "**/*.yar" in res.detail


def test_download_url_headers_and_etag(d):
    root = d / "root"
    reg = load_registry()
    pecmd, capa = reg.get("PECmd"), reg.get("capa")
    ez_url = "https://download.ericzimmermanstools.com/net/PECmd.zip"
    capa_url = "https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-windows.zip"
    zip_bytes = write_zip(d / "src" / "PECmd.zip", {"PECmd.exe": PECMD_EXE})
    opener = FakeOpener({ez_url: FakeResponse(zip_bytes, headers={"ETag": '"abc123"'}),
                         capa_url: write_zip(d / "src" / "capa.zip", {"capa.exe": b"MZ"})})
    res = install_tool(pecmd, root, opener=opener, verifier=valid_verifier(), prober=runs_prober())
    assert res.action == "installed", res.detail
    res2 = install_tool(capa, root, opener=opener, verifier=valid_verifier(), prober=runs_prober())
    assert res2.action == "rejected"  # fake bytes never match the real pin
    assert [r.full_url for r in opener.requests] == [ez_url, capa_url]
    assert all(r.get_header("User-agent") == "dfir-install" for r in opener.requests)
    assert opener.requests[0].get_header("If-none-match") is None
    e = read_lock(root)["tools"]["PECmd"]
    assert e["etag"] == '"abc123"' and e["source"] == "url" and e["url"] == ez_url
    assert (root / ".cache" / "PECmd" / "PECmd.zip").read_bytes() == zip_bytes

    opener.routes[ez_url] = not_modified
    res3 = install_tool(pecmd, root, opener=opener, verifier=valid_verifier(), prober=runs_prober())
    assert (res3.ok, res3.action) == (True, "unchanged"), res3.detail
    assert opener.requests[-1].get_header("If-none-match") == '"abc123"'

    opener.routes[ez_url] = FakeResponse(b"", status=304)
    assert install_tool(pecmd, root, opener=opener, verifier=valid_verifier(),
                        prober=runs_prober()).action == "unchanged"


def test_install_tool_never_raises(d):
    def opener(req, timeout=None):
        raise OSError("network down")

    res = install_tool(ez_entry("PECmd"), d / "root", opener=opener, verifier=valid_verifier(),
                       prober=runs_prober())
    assert (res.ok, res.action) == (False, "failed") and "network down" in res.detail


def test_install_records_runtime_probe(d):
    write_zip(d / "off" / "PECmd.zip", {"PECmd.exe": PECMD_EXE})
    res = install_tool(ez_entry("PECmd"), d / "root", offline_dir=d / "off", verifier=valid_verifier(),
                       prober=runs_prober(False, "You must install or update .NET to run this application."))
    assert res.ok and res.action == "installed"
    e = read_lock(d / "root")["tools"]["PECmd"]
    assert e["runs"] is False and "install or update .NET" in e["runs_detail"]


def _world(d, monkeypatch, extra=()):
    fake_builtin_registry(monkeypatch, d / "builtin", [
        {"name": "PECmd", "kind": "cli",
         "source": {"url": "https://download.ericzimmermanstools.com/net/PECmd.zip"},
         "authenticode": EZ_SIGNERS, "install": {"dir": "eztools/PECmd", "exe": "PECmd.exe"}},
        {"name": "Viewer", "kind": "gui",
         "source": {"url": "https://download.ericzimmermanstools.com/net/Viewer.zip"},
         "authenticode": EZ_SIGNERS, "install": {"dir": "eztools/Viewer", "exe": "Viewer.exe"}},
        {"name": "extra-rules", "version": "1", "kind": "rules", "optional": True,
         "source": {"url": "https://example.invalid/extra.zip", "sha256": "c" * 64},
         "install": {"dir": "yara/extra", "rules_glob": "**/*.yar"}},
        *extra])
    write_zip(d / "off" / "PECmd.zip", {"PECmd.exe": PECMD_EXE})
    write_zip(d / "off" / "Viewer.zip", {"Viewer.exe": b"MZ viewer"})
    return settings_for(d / "root")


def test_optional_skipped_unless_requested(d, monkeypatch):
    settings = _world(d, monkeypatch)
    res = {r.name: r for r in install_all(settings, offline_dir=d / "off", verifier=valid_verifier(),
                                          prober=runs_prober())}
    assert res["PECmd"].action == "installed" and res["Viewer"].action == "installed"
    assert (res["extra-rules"].ok, res["extra-rules"].action) == (True, "skipped")
    assert "optional" in res["extra-rules"].detail
    res = {r.name: r for r in install_all(settings, offline_dir=d / "off", verifier=valid_verifier(),
                                          prober=runs_prober(), with_optional=True, include_gui=False)}
    assert res["extra-rules"].action == "failed"  # requested, but its archive is not in the folder
    assert "extra.zip" in res["extra-rules"].detail
    assert res["Viewer"].action == "skipped"
    res = install_all(settings, offline_dir=d / "off", verifier=valid_verifier(), prober=runs_prober(),
                      names=["extra-rules", "nope"])
    assert [(r.name, r.action) for r in res] == [("extra-rules", "failed"), ("nope", "failed")]
    assert "unknown" in res[1].detail


def test_adopt_existing(d, monkeypatch):
    settings = _world(d, monkeypatch, extra=[
        {"name": "capa", "version": "10.0.0", "kind": "cli",
         "source": {"url": "https://example.invalid/capa.zip", "sha256": "d" * 64},
         "install": {"dir": "capa", "exe": "capa.exe"}}])
    root = d / "root"
    pe = root / "eztools" / "PECmd" / "sub dir" / "PECmd.exe"
    pe.parent.mkdir(parents=True)
    pe.write_bytes(PECMD_EXE)
    viewer = root / "eztools" / "Viewer" / "Viewer.exe"
    viewer.parent.mkdir(parents=True)
    viewer.write_bytes(b"MZ viewer")
    (viewer.parent / "plugin.exe").write_bytes(b"MZ plugin")
    (root / "capa").mkdir()
    (root / "capa" / "capa.exe").write_bytes(b"MZ capa")

    def verifier(path):
        if path.name == "plugin.exe":
            return Signature("HashMismatch", "ZimTech LLC", "")
        return Signature("Valid", "Eric R. Zimmerman", "2026.11.0.0")

    res = {r.name: r for r in adopt_existing(settings, verifier=verifier)}
    assert (res["PECmd"].ok, res["PECmd"].action) == (True, "adopted")
    assert "2026.11.0.0" in res["PECmd"].detail
    assert res["Viewer"].action == "rejected" and "plugin.exe" in res["Viewer"].detail
    assert res["capa"].action == "skipped"
    assert res["extra-rules"].action == "skipped"
    lock = read_lock(root)["tools"]
    assert set(lock) == {"PECmd"}
    e = lock["PECmd"]
    assert e["source"] == "adopted" and e["verified_by"] == "authenticode:Eric R. Zimmerman"
    assert e["exe"] == "sub dir/PECmd.exe" and e["exe_sha256"] == sha256(PECMD_EXE)
    assert e["exe_md5"] == md5(PECMD_EXE) and e["archive_sha256"] is None
    assert status.tool_status("PECmd", settings).reason == "ok"
    # adopting again: already recorded, same bytes
    again = {r.name: r for r in adopt_existing(settings, names=["PECmd"], verifier=verifier)}
    assert again["PECmd"].action == "unchanged"


def test_record_hayabusa(d, monkeypatch):
    root = d / "root"
    exe = root / "hayabusa" / "hayabusa.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ hayabusa")
    rules = exe.parent / "rules" / "sigma"
    rules.mkdir(parents=True)
    (rules / "r.yml").write_text("title: x", encoding="utf-8")
    monkeypatch.setattr(inst, "_hayabusa_version", lambda exe: "4.5.1")
    settings = settings_for(root, tools={"hayabusa": exe})
    res = inst.record_hayabusa(settings)
    assert (res.ok, res.action) == (True, "installed"), res.detail
    e = read_lock(root)["tools"]["hayabusa"]
    assert e["version"] == "4.5.1" and e["exe_sha256"] == sha256(b"MZ hayabusa")
    assert e["exe_md5"] == md5(b"MZ hayabusa") and e["path"] == "hayabusa"
    assert len(e["rules_fingerprint"]) == 64
    assert inst.record_hayabusa(settings).action == "unchanged"
    missing = inst.record_hayabusa(settings_for(root, tools={"hayabusa": root / "none" / "hayabusa.exe"}))
    assert (missing.ok, missing.action) == (False, "skipped")


def test_sync_maps_runs_sync(d, monkeypatch):
    settings = _world(d, monkeypatch, extra=[
        {"name": "EvtxECmd", "kind": "cli",
         "source": {"url": "https://download.ericzimmermanstools.com/net/EvtxECmd.zip"},
         "authenticode": EZ_SIGNERS,
         "install": {"dir": "eztools/EvtxECmd", "exe": "EvtxECmd.exe", "data_dirs": ["Maps"]}}])
    write_zip(d / "off" / "EvtxECmd.zip", {"EvtxECmd.exe": b"MZ evtx", "Maps/a.map": "m"})
    install_all(settings, offline_dir=d / "off", verifier=valid_verifier(), prober=runs_prober(),
                names=["EvtxECmd"])
    calls = []

    def runner(argv, *, cwd, log_path, timeout_s, stdout_path=None):
        calls.append(argv)
        return inst.ToolRun(0, False, 0.1, None)

    monkeypatch.setattr(status, "dotnet_runtimes", lambda: {})
    res = {r.name: r for r in inst.sync_maps(settings, runner=runner)}
    assert res["EvtxECmd"].ok and res["EvtxECmd"].action == "updated"
    assert calls == [[str(d / "root" / "eztools" / "EvtxECmd" / "EvtxECmd.exe"), "--sync"]]
    assert "synced_utc" in read_lock(d / "root")["tools"]["EvtxECmd"]


def test_main_adopt_lists_versions(d, monkeypatch, capsys):
    settings = _world(d, monkeypatch)
    pe = d / "root" / "eztools" / "PECmd" / "PECmd.exe"
    pe.parent.mkdir(parents=True)
    pe.write_bytes(PECMD_EXE)
    monkeypatch.setattr(inst, "_load_settings", lambda config: settings)
    monkeypatch.setattr(inst, "authenticode", valid_verifier())
    rc = inst.main(["--adopt", "--tools", "PECmd", "--config", str(d / "cfg")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "PECmd" in out and "adopted" in out and "2026.11.0.0" in out


def test_install_pip_entry(d, monkeypatch):
    from dfir.toolreg.registry import check_entry
    present = check_entry({"name": "pyyaml-hook", "kind": "pip", "package": "pyyaml>=6,<7", "module": "yaml"},
                          "builtin:test.yaml")
    absent = check_entry({"name": "nothing", "kind": "pip", "package": "nothing-xyz>=1,<2",
                          "module": "nothing_xyz_mod"}, "builtin:test.yaml")
    calls = []
    monkeypatch.setattr(inst, "_pip_run", lambda argv: (calls.append(argv), (1, "no matching dist"))[1])
    root = d / "root"
    res = install_tool(present, root)
    assert (res.ok, res.action) == (True, "installed") and calls == []
    assert read_lock(root)["tools"]["pyyaml-hook"]["source"] == "pip"
    assert install_tool(present, root).action == "unchanged"
    res = install_tool(absent, root, offline_dir=d / "wheels")
    assert (res.ok, res.action) == (False, "failed") and "no matching dist" in res.detail
    assert calls[0][1:] == ["-m", "pip", "install", "nothing-xyz>=1,<2", "--no-index", "--find-links",
                            str(d / "wheels")]


@pytest.mark.skipif(os.name != "nt", reason="Authenticode is Windows only")
def test_authenticode_real_signed_system_file():
    ps = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    sig = inst.authenticode(ps)
    assert sig.status == "Valid" and sig.signer_cn.startswith("Microsoft") and sig.version


def test_authenticode_passes_path_out_of_band(d, monkeypatch):
    seen = {}

    class R:
        returncode = 0
        stdout = '{"status":"Valid","signer_cn":"ZimTech LLC","version":"1.2.3.4"}\n'
        stderr = ""

    def fake_run(argv, **kw):
        seen["argv"], seen["env"] = argv, kw.get("env") or {}
        return R()

    monkeypatch.setattr(inst.subprocess, "run", fake_run)
    monkeypatch.setattr(inst.os, "name", "nt")
    monkeypatch.setenv("PSModulePath", r"C:\Program Files\PowerShell\7\Modules")
    target = d / "it's a $(evil) `name`.exe"
    sig = inst.authenticode(target)
    assert sig == Signature("Valid", "ZimTech LLC", "1.2.3.4")
    assert all(str(target) not in a for a in seen["argv"])
    assert seen["env"]["DFIR_AUTHENTICODE_PATH"] == str(target)
    assert not any(k.upper() == "PSMODULEPATH" for k in seen["env"])
