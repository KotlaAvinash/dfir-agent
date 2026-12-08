"""The Python packages in the tools lockfile: install.ps1 installs from a pip download folder (or a
bundle's verified wheels) and `python -m dfir.toolreg.install --record-pip <folder>` records each
requirements.lock pin with its file, sha256 and md5. Fake wheel files only."""
import json

import yaml

from dfir import doctor
from dfir.toolreg import install
from dfir.toolreg.install import record_pip, write_lock_entry
from dfir.toolreg.pipcache import canonical, dist_of, match_folder, parse_lock

from .fakes import md5, read_lock, settings_for, sha256, spaced

LOCK = "PyYAML==6.0.4\ntyper==0.29.3\nfusepy==3.0.1\ndissect==3.22\n# a comment\n"
FILES = {
    "pyyaml-6.0.4-cp312-cp312-win_amd64.whl": b"fake wheel yaml",
    "typer-0.29.3-py3-none-any.whl": b"fake wheel typer",
    "fusepy-3.0.1.tar.gz": b"fake sdist fusepy",
    "dissect-3.22.0-py3-none-any.whl": b"fake wheel dissect",
    "setuptools-80.9.0-py3-none-any.whl": b"fake wheel setuptools",
}


def _folder(base, files=FILES):
    folder = base / "pip cache"
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (folder / name).write_bytes(data)
    return folder


def test_pipcache_helpers():
    assert canonical("PyYAML") == canonical("pyyaml") == "pyyaml"
    assert canonical("dissect.target") == canonical("dissect_target") == "dissect-target"
    assert dist_of("backports_zstd-1.8.1-cp312-cp312-win_amd64.whl") == ("backports-zstd", "1.8.1")
    assert dist_of("fusepy-3.0.1.tar.gz") == ("fusepy", "3.0.1")
    assert dist_of("README.txt") is None


def test_record_pip_writes_the_pip_section_and_keeps_tools(tmp_path):
    d = spaced(tmp_path)
    root = d / "tools root"
    settings = settings_for(root)
    write_lock_entry(root, "PECmd", {"name": "PECmd", "version": "2026.11.0.0"})
    lockfile = d / "requirements.lock"
    lockfile.write_text(LOCK, encoding="utf-8")
    folder = _folder(d)
    r = record_pip(settings, folder, lockfile=lockfile)
    assert (r.ok, r.action) == (True, "installed"), r
    lock = read_lock(root)
    assert lock["tools"]["PECmd"]["version"] == "2026.11.0.0"     # other sections kept
    pkgs = lock["pip"]["packages"]
    assert set(pkgs) == {"pyyaml", "typer", "fusepy", "dissect"}
    y = pkgs["pyyaml"]
    assert y == {"name": "PyYAML", "version": "6.0.4", "file": "pyyaml-6.0.4-cp312-cp312-win_amd64.whl",
                 "sha256": sha256(FILES[y["file"]]), "md5": md5(FILES[y["file"]])}
    assert pkgs["fusepy"]["file"] == "fusepy-3.0.1.tar.gz"
    assert pkgs["dissect"]["file"] == "dissect-3.22.0-py3-none-any.whl"   # 3.22 == 3.22.0
    assert lock["pip"]["unmatched"] == [] and lock["pip"]["recorded_utc"].endswith("Z")
    # a later tool install keeps the pip section
    write_lock_entry(root, "WxTCmd", {"name": "WxTCmd"})
    assert set(read_lock(root)["pip"]["packages"]) == set(pkgs)


def test_record_pip_reports_unmatched_pins(tmp_path):
    d = spaced(tmp_path)
    lockfile = d / "requirements.lock"
    lockfile.write_text(LOCK + "yara-python==4.5.4\n", encoding="utf-8")
    r = record_pip(settings_for(d / "root"), _folder(d), lockfile=lockfile)
    assert r.ok is False and "yara-python" in r.detail and "4 of 5" in r.detail
    assert read_lock(d / "root")["pip"]["unmatched"] == ["yara-python"]
    assert record_pip(settings_for(d / "root"), d / "nope", lockfile=lockfile).ok is False


def test_record_pip_command_line_and_doctor_line(tmp_path, monkeypatch, capsys):
    d = spaced(tmp_path)
    root, cfg = d / "tools root", d / "config"
    cfg.mkdir()
    (cfg / "settings.yaml").write_text(yaml.safe_dump({"workers": 1, "tools": {}, "tools_dir": str(root)}),
                                       encoding="utf-8")
    lockfile = d / "requirements.lock"
    lockfile.write_text(LOCK, encoding="utf-8")
    settings = settings_for(root)
    assert doctor.pip_line(settings).startswith("[WARN] pip: no Python packages recorded")
    rc = install.main(["--record-pip", str(_folder(d)), "--requirements", str(lockfile), "--config", str(cfg)])
    assert rc == 0 and "4 of 4 package(s) recorded" in capsys.readouterr().out
    assert doctor.pip_line(settings) == "[OK] pip: 4 packages recorded"
    data = json.loads((root / "tools-lock.json").read_text(encoding="utf-8"))
    data["pip"]["unmatched"] = ["yara-python"]
    (root / "tools-lock.json").write_text(json.dumps(data), encoding="utf-8")
    assert doctor.pip_line(settings) == "[WARN] pip: 4 packages recorded; no recorded file for yara-python"


def test_match_folder_prefers_wheels(tmp_path):
    folder = _folder(tmp_path, {"pycryptodome-4.7.0.tar.gz": b"s",
                                "pycryptodome-4.7.0-cp39-abi3-win_amd64.whl": b"w"})
    matched, unmatched = match_folder(parse_lock_text(tmp_path, "pycryptodome==4.7.0\nnope==1\n"), folder)
    assert matched["pycryptodome"][2].name.endswith(".whl") and unmatched == ["nope"]


def parse_lock_text(tmp_path, text):
    p = tmp_path / "lock.txt"
    p.write_text(text, encoding="utf-8")
    return parse_lock(p)
