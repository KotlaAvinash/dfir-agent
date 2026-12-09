"""memory-pcap Task 6: memory images and packet captures from intake through the real runner,
playbooks, loader and exports. Inputs are synthetic and built at runtime in tmp_path; the memory
steps use the fake Volatility backend (tests/parsers/fake_vol.py)."""
from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "parsers"))  # spawned workers inherit sys.path
import pcap_builders as pb  # noqa: E402
from fake_vol import HOSTNAME  # noqa: E402

from dfir.case import Case  # noqa: E402
from dfir.export.parsed import export_detections, export_parsed  # noqa: E402
from dfir.intake.labels import assign_labels  # noqa: E402
from dfir.intake.manifest import build_manifest  # noqa: E402
from dfir.parsers.memory import SYMBOLS_LIMITATION  # noqa: E402
from dfir.pipeline.runner import run_pipeline  # noqa: E402
from dfir.settings import DEFAULT_MEMORY_PLUGIN_GROUPS, Settings  # noqa: E402
from dfir.store.schema import open_store  # noqa: E402

T0 = 1_700_000_000.0


def _frames() -> list:
    """Flows with HTTP, TLS and DNS, plus ten regular connections (a beacon)."""
    get = b"GET /a HTTP/1.1\r\nHost: site.example\r\nUser-Agent: test-agent/1.0\r\n\r\n"
    mixed = [
        pb.tcp_frame("10.0.0.1", 50000, "10.0.0.2", 80, pb.TCP_SYN),
        pb.tcp_frame("10.0.0.1", 50000, "10.0.0.2", 80, pb.TCP_PSH | pb.TCP_ACK, get),
        pb.tcp_frame("10.0.0.2", 80, "10.0.0.1", 50000, pb.TCP_ACK),
        pb.tcp_frame("10.0.0.1", 50001, "10.0.0.3", 443, pb.TCP_PSH | pb.TCP_ACK,
                     pb.client_hello("c2.example")),
        pb.udp_frame("10.0.0.1", 53000, "10.0.0.53", 53, pb.dns_query("beacon.example")),
        pb.udp_frame("10.0.0.53", 53, "10.0.0.1", 53000, pb.dns_response("beacon.example")),
    ]
    frames = [(T0 + i, f) for i, f in enumerate(mixed)]
    rng = random.Random(42)
    t = T0 + 100
    for i in range(10):
        t += 60.0 + rng.uniform(-1.0, 1.0)
        frames.append((t, pb.tcp_frame("10.0.0.5", 40000 + i, "10.0.0.9", 8443, pb.TCP_SYN)))
        frames.append((t + 0.01, pb.tcp_frame("10.0.0.9", 8443, "10.0.0.5", 40000 + i,
                                              pb.TCP_SYN | pb.TCP_ACK)))
    return frames


def _image(path: Path) -> Path:
    """A synthetic memory image (identified by extension; the fake backend ignores content)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(random.Random(3).randbytes(64 * 1024))
    return path


@pytest.fixture
def setup(tmp_path):
    opened = []

    def make(files: list[Path]):
        case = Case.open(tmp_path / "case", "C1")
        manifest = build_manifest([tmp_path / "evidence"])
        assign_labels(manifest)
        manifest.save(case.manifest_path)
        assert {i.path.name for i in manifest.items} == {f.name for f in files}
        settings = Settings(workers=2, tools={}, step_timeout_s=120,
                            volatility_backend="fake_vol:run_plugin")
        con = open_store(case.db_path)
        opened.append(con)
        return case, manifest, settings, con

    yield make
    for con in opened:
        con.close()


def _steps(recs, evidence_id: str) -> dict[str, tuple[str, list[str]]]:
    return {r.step_id: (r.status, r.notes) for r in recs if r.evidence_id == evidence_id}


def test_pcap_end_to_end(tmp_path, setup):
    (tmp_path / "evidence").mkdir()
    cap = pb.write_pcap(tmp_path / "evidence" / "cap.pcap", _frames())
    case, manifest, settings, con = setup([cap])
    (item,) = manifest.items
    assert (item.kind, item.playbook, item.status) == ("pcap", "pcap", "pending")
    assert item.label.startswith("N")

    recs = run_pipeline(case, manifest, settings, con)
    steps = _steps(recs, item.evidence_id)
    assert {k: v[0] for k, v in steps.items()} == {"hash": "done", "pcap_parse": "done"}, steps

    arts = dict(con.execute(
        "SELECT artifact, count(*) FROM events WHERE evidence_id = ? GROUP BY 1",
        [item.evidence_id]).fetchall())
    for a in ("pcap.flow", "pcap.dns", "pcap.http", "pcap.tls"):
        assert arts.get(a, 0) >= 1, arts
    cats = {r[0] for r in con.execute(
        "SELECT DISTINCT category FROM events WHERE artifact IN "
        "('pcap.flow', 'pcap.dns', 'pcap.http', 'pcap.tls')").fetchall()}
    assert cats == {"network"}
    rules = [r[0] for r in con.execute(
        "SELECT rule_id FROM detections WHERE evidence_id = ?", [item.evidence_id]).fetchall()]
    assert "pcap.beacon" in rules

    export_parsed(con, case, manifest, settings)
    flow_csv = case.parsed_dir / item.label / "network" / "pcap.flow.csv"
    assert flow_csv.is_file()
    assert len(flow_csv.read_text(encoding="utf-8-sig").splitlines()) == 1 + arts["pcap.flow"]
    dets = export_detections(con, case, manifest)
    assert dets
    assert list((case.detections_dir / item.label).glob("*.csv"))


def test_memory_end_to_end_with_fake_backend(tmp_path, setup):
    img = _image(tmp_path / "evidence" / "ws.mem")
    case, manifest, settings, con = setup([img])
    (item,) = manifest.items
    assert (item.kind, item.playbook, item.status) == ("memory", "memory", "pending")
    assert item.label.startswith("M")

    recs = run_pipeline(case, manifest, settings, con)
    steps = _steps(recs, item.evidence_id)
    expected = {"hash", "memory_info"} | {f"volatility_{g}" for g in DEFAULT_MEMORY_PLUGIN_GROUPS}
    assert set(steps) == expected
    assert all(status == "done" for status, _ in steps.values()), steps

    rows = con.execute(
        "SELECT DISTINCT host, category FROM events WHERE artifact = 'memory.pslist'").fetchall()
    assert rows == [(HOSTNAME, "memory")]
    assert con.execute("SELECT count(*) FROM events WHERE artifact = 'memory.pslist'"
                       ).fetchone()[0] == 4
    assert con.execute("SELECT count(*) FROM events WHERE artifact = 'memory.info'"
                       ).fetchone()[0] == 1
    rules = [r[0] for r in con.execute("SELECT rule_id FROM detections").fetchall()]
    assert "memory.malfind" in rules


def test_memory_without_symbols_is_limitation_not_abort(tmp_path, setup):
    img = _image(tmp_path / "evidence" / "nosymbols.mem")
    cap = pb.write_pcap(tmp_path / "evidence" / "cap.pcap", _frames())
    case, manifest, settings, con = setup([img, cap])
    mem = next(i for i in manifest.items if i.kind == "memory")
    pcap = next(i for i in manifest.items if i.kind == "pcap")
    assert mem.playbook == "memory" and pcap.playbook == "pcap"

    recs = run_pipeline(case, manifest, settings, con)  # returns normally: no abort

    msteps = _steps(recs, mem.evidence_id)
    status, notes = msteps["memory_info"]
    assert status == "failed"
    head = SYMBOLS_LIMITATION.split("(")[0]
    assert any(n.startswith(head) and "symbol pack" in n for n in notes), notes
    vol = {k: v for k, v in msteps.items() if k.startswith("volatility_")}
    assert set(vol) == {f"volatility_{g}" for g in DEFAULT_MEMORY_PLUGIN_GROUPS}
    for sid, (st, nts) in vol.items():
        assert st == "skipped", (sid, st, nts)
        assert nts and nts[0].startswith("dependency memory_info"), (sid, nts)
    assert msteps["hash"][0] == "done"

    psteps = _steps(recs, pcap.evidence_id)
    assert {k: v[0] for k, v in psteps.items()} == {"hash": "done", "pcap_parse": "done"}
    assert con.execute("SELECT count(*) FROM events WHERE evidence_id = ?",
                       [pcap.evidence_id]).fetchone()[0] > 0
    assert con.execute("SELECT count(*) FROM events WHERE evidence_id = ?",
                       [mem.evidence_id]).fetchone()[0] == 0
