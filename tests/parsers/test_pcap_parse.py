"""Task 3: the pcap_parse step -- flow / DNS / HTTP / TLS rows and network detections."""
from __future__ import annotations

import base64
import json
import random
import struct
from pathlib import Path

import pcap_builders as pb
from dfir.intake.manifest import EvidenceItem
from dfir.parsers.pcap_parse import PcapParse
from dfir.pipeline.base import StepContext
from dfir.pipeline.playbooks import load_playbook
from dfir.settings import Settings

T0 = 1_700_000_000.0
# synthetic credential, built at runtime so secret scanners never see a credential-shaped literal
_PW6 = b"z" * 6


def _run(tmp_path, frames, writer=pb.write_pcap, linktype=1, path=None, **item_kw):
    p = path or writer(tmp_path / "cap.pcap", frames, linktype=linktype)
    item = EvidenceItem("E001", p, kind="pcap", playbook="pcap", **item_kw)
    ctx = StepContext(case_dir=tmp_path, work_dir=tmp_path / "w",
                      settings=Settings(workers=1, tools={}))
    out = PcapParse().run(item, ctx)
    rows = []
    if out.rows_file and Path(out.rows_file).exists():
        rows = [json.loads(x) for x in
                Path(out.rows_file).read_text(encoding="utf-8").splitlines()]
    return out, rows


def _arts(rows):
    out: dict[str, int] = {}
    for r in rows:
        a = r["artifact"] if r["kind"] == "event" else r["event"]["artifact"]
        out[a] = out.get(a, 0) + 1
    return out


def _detections(rows, rule_id=None):
    return [r for r in rows if r["kind"] == "detection"
            and (rule_id is None or r["rule_id"] == rule_id)]


def _ip_len(frame: bytes) -> int:
    return len(frame) - 14  # Ethernet header


def _mixed_frames():
    get = b"GET /a HTTP/1.1\r\nHost: site.example\r\nUser-Agent: test-agent/1.0\r\n\r\n"
    f_http = [
        pb.tcp_frame("10.0.0.1", 50000, "10.0.0.2", 80, pb.TCP_SYN),
        pb.tcp_frame("10.0.0.1", 50000, "10.0.0.2", 80, pb.TCP_PSH | pb.TCP_ACK, get),
        pb.tcp_frame("10.0.0.2", 80, "10.0.0.1", 50000, pb.TCP_ACK),
    ]
    f_tls = [pb.tcp_frame("10.0.0.1", 50001, "10.0.0.3", 443, pb.TCP_PSH | pb.TCP_ACK,
                          pb.client_hello("c2.example"))]
    f_dns = [
        pb.udp_frame("10.0.0.1", 53000, "10.0.0.53", 53, pb.dns_query("beacon.example")),
        pb.udp_frame("10.0.0.53", 53, "10.0.0.1", 53000, pb.dns_response("beacon.example")),
    ]
    frames = [(T0 + i, f) for i, f in enumerate(f_http + f_tls + f_dns)]
    return frames, f_http, f_tls, f_dns


def test_pcap_rows_flow_dns_http_tls(tmp_path):
    frames, f_http, f_tls, f_dns = _mixed_frames()
    out, rows = _run(tmp_path, frames)
    assert out.status == "done", out.notes
    assert _arts(rows) == {"pcap.flow": 3, "pcap.dns": 2, "pcap.http": 1, "pcap.tls": 1}
    assert out.artifacts == {"host": "E001", "packets": 6, "flows": 3}
    for r in rows:
        assert r["ts_utc"].endswith("+00:00")
        assert r["raw_ref"].startswith("E001:pcap:frame#")
        assert r["ts_source_tz"] == "UTC" and r["host"] == "E001" and r["source_file"] == "cap.pcap"

    flows = {r["extra"]["dst_port"]: r for r in rows if r["artifact"] == "pcap.flow"}
    h = flows[80]
    assert (h["src_ip"], h["dst_ip"], h["action"]) == ("10.0.0.1", "10.0.0.2", "tcp")
    assert h["extra"]["src_port"] == 50000 and h["extra"]["proto"] == "tcp"
    assert (h["extra"]["packets_fwd"], h["extra"]["packets_rev"]) == (2, 1)
    assert h["extra"]["bytes_fwd"] == _ip_len(f_http[0]) + _ip_len(f_http[1])
    assert h["extra"]["bytes_rev"] == _ip_len(f_http[2])
    assert h["extra"]["duration_s"] == 2.0 and h["raw_ref"] == "E001:pcap:frame#1"
    total = sum(_ip_len(f) for f in f_http)
    assert h["message"] == f"flow tcp 10.0.0.1:50000 -> 10.0.0.2:80 packets=3 bytes={total}"
    d = flows[53]
    assert (d["src_ip"], d["extra"]["src_port"], d["action"]) == ("10.0.0.1", 53000, "udp")
    assert (d["extra"]["packets_fwd"], d["extra"]["packets_rev"]) == (1, 1)
    assert flows[443]["extra"]["packets_fwd"] == 1

    dns = [r for r in rows if r["artifact"] == "pcap.dns"]
    q, a = sorted(dns, key=lambda r: r["event_type"])  # dns.query < dns.response
    assert q["event_type"] == "dns.query" and q["object_path"] == "beacon.example"
    assert q["action"] == "A" and q["message"] == "dns query A beacon.example"
    assert a["event_type"] == "dns.response" and a["src_ip"] == "10.0.0.53"
    assert a["message"] == "dns response A beacon.example -> 192.0.2.10"
    assert a["extra"]["answers"][0]["data"] == "192.0.2.10" and a["extra"]["rcode"] == 0

    (http,) = [r for r in rows if r["artifact"] == "pcap.http"]
    assert http["event_type"] == "http.request" and http["action"] == "GET"
    assert http["object_path"] == "http://site.example/a"
    assert http["extra"]["user_agent"] == "test-agent/1.0" and http["extra"]["host"] == "site.example"
    assert http["message"] == "http GET http://site.example/a UA=test-agent/1.0"
    assert http["raw_ref"] == "E001:pcap:frame#2"

    (tls,) = [r for r in rows if r["artifact"] == "pcap.tls"]
    assert tls["event_type"] == "tls.client_hello" and tls["object_path"] == "c2.example"
    assert tls["action"] == "TLS1.2" and tls["extra"]["sni"] == "c2.example"
    assert tls["message"] == "tls client hello sni=c2.example"
    assert tls["dst_ip"] == "10.0.0.3" and tls["extra"]["dst_port"] == 443


def test_host_from_item(tmp_path):
    frames, *_ = _mixed_frames()
    out, rows = _run(tmp_path, frames, label="gw-capture")
    assert {r["host"] for r in rows} == {"gw-capture"} and out.artifacts["host"] == "gw-capture"


def test_pcapng_input(tmp_path):
    frames, *_ = _mixed_frames()
    p = pb.write_pcapng(tmp_path / "cap.pcapng", frames)
    out, rows = _run(tmp_path, frames, path=p)
    assert out.status == "done"
    assert _arts(rows) == {"pcap.flow": 3, "pcap.dns": 2, "pcap.http": 1, "pcap.tls": 1}


def test_detection_rare_tld_once_per_name(tmp_path):
    frames = [
        (T0, pb.udp_frame("10.0.0.1", 53001, "10.0.0.53", 53, pb.dns_query("x.top", txid=1))),
        (T0 + 1, pb.udp_frame("10.0.0.1", 53002, "10.0.0.53", 53, pb.dns_query("x.top", txid=2))),
        (T0 + 2, pb.udp_frame("10.0.0.1", 53003, "10.0.0.53", 53, pb.dns_query("ok.example", txid=3))),
    ]
    out, rows = _run(tmp_path, frames)
    dets = _detections(rows, "pcap.dns_rare_tld")
    assert len(dets) == 1
    d = dets[0]
    assert d["rule_name"] == "DNS query to a rarely used TLD" and d["severity"] == "low"
    assert d["mitre"] == ["T1071.004"]
    ev = d["event"]
    assert ev["artifact"] == "pcap.detection" and ev["event_type"] == "pcap.dns_rare_tld"
    assert ev["object_path"] == "x.top" and ev["raw_ref"] == "E001:pcap:frame#1"
    assert ev["ts_utc"].endswith("+00:00") and ev["src_ip"] == "10.0.0.1"


def _beacon_frames(gaps):
    frames, t = [], T0
    for i, gap in enumerate(gaps):
        t += gap
        frames.append((t, pb.tcp_frame("10.0.0.5", 40000 + i, "10.0.0.9", 8443, pb.TCP_SYN)))
        frames.append((t + 0.01, pb.tcp_frame("10.0.0.9", 8443, "10.0.0.5", 40000 + i,
                                              pb.TCP_SYN | pb.TCP_ACK)))
    return frames


def test_detection_beacon(tmp_path):
    rng = random.Random(42)
    regular = [0.0] + [60.0 + rng.uniform(-1.0, 1.0) for _ in range(9)]
    out, rows = _run(tmp_path, _beacon_frames(regular))
    dets = _detections(rows, "pcap.beacon")
    assert len(dets) == 1
    d = dets[0]
    assert d["rule_name"] == "Beacon-like regular connections" and d["severity"] == "medium"
    assert d["mitre"] == ["T1071"]
    ev = d["event"]
    assert ev["extra"]["count"] == 10
    assert 59.0 <= ev["extra"]["mean_interval_s"] <= 61.0 and ev["extra"]["jitter"] <= 0.1
    assert (ev["src_ip"], ev["dst_ip"], ev["extra"]["dst_port"]) == ("10.0.0.5", "10.0.0.9", 8443)
    assert ev["event_type"] == "pcap.beacon" and ev["raw_ref"] == "E001:pcap:frame#1"

    rng = random.Random(7)
    irregular = [0.0] + [rng.uniform(5.0, 300.0) for _ in range(9)]
    (tmp_path / "b").mkdir()
    out, rows = _run(tmp_path / "b", _beacon_frames(irregular))
    assert out.status == "done"
    assert _detections(rows, "pcap.beacon") == []


def test_detection_credentials_redacted(tmp_path):
    auth = base64.b64encode(b"bob:" + _PW6).decode()
    get = (f"GET /admin HTTP/1.1\r\nHost: site.example\r\nAuthorization: Basic {auth}\r\n\r\n"
           ).encode()
    frames = [
        (T0, pb.tcp_frame("10.0.0.1", 50010, "10.0.0.2", 21, pb.TCP_PSH | pb.TCP_ACK,
                          b"USER alice\r\n")),
        (T0 + 1, pb.tcp_frame("10.0.0.2", 21, "10.0.0.1", 50010, pb.TCP_PSH | pb.TCP_ACK,
                              b"331 Password required\r\n")),
        (T0 + 2, pb.tcp_frame("10.0.0.1", 50010, "10.0.0.2", 21, pb.TCP_PSH | pb.TCP_ACK,
                              b"PASS " + _PW6 + b"\r\n")),
        (T0 + 3, pb.tcp_frame("10.0.0.1", 50011, "10.0.0.2", 80, pb.TCP_PSH | pb.TCP_ACK, get)),
    ]
    out, rows = _run(tmp_path, frames)
    dets = _detections(rows, "pcap.cleartext_credentials")
    assert len(dets) == 2
    by_proto = {d["event"]["extra"]["protocol"]: d for d in dets}
    assert set(by_proto) == {"ftp", "http-basic"}
    ftp = by_proto["ftp"]
    assert ftp["rule_name"] == "Cleartext credentials on the wire" and ftp["severity"] == "medium"
    assert ftp["mitre"] == ["T1552"]
    assert ftp["event"]["extra"]["username"] == "alice"
    assert ftp["event"]["extra"]["password_length"] == 6
    assert ftp["event"]["raw_ref"] == "E001:pcap:frame#3"
    assert by_proto["http-basic"]["event"]["extra"]["username"] == "bob"
    text = Path(out.rows_file).read_text(encoding="utf-8")
    assert _PW6.decode() not in text


def test_truncated_pcap_keeps_rows_partial(tmp_path):
    frames, *_ = _mixed_frames()
    p = pb.write_pcap(tmp_path / "cap.pcap", frames)
    p.write_bytes(p.read_bytes() + struct.pack("<IIII", int(T0) + 9, 0, 80, 80) + b"\x00" * 10)
    out, rows = _run(tmp_path, frames, path=p)
    assert out.status == "partial"
    assert any("truncated" in n for n in out.notes)
    arts = _arts(rows)
    assert arts["pcap.dns"] == 2 and arts["pcap.http"] == 1 and arts["pcap.flow"] == 3


def test_undecodable_packets_counted_partial(tmp_path):
    frames, *_ = _mixed_frames()
    frames = frames + [(T0 + 20, pb.ethernet(b"\x45\x00"))]  # IPv4 ethertype, broken header
    out, rows = _run(tmp_path, frames)
    assert out.status == "partial"
    assert any("1 packet(s) could not be decoded" in n for n in out.notes)
    assert _arts(rows)["pcap.flow"] == 3


def test_non_ip_frames_are_not_failures(tmp_path):
    frames, *_ = _mixed_frames()
    arp = pb.ethernet(b"\x00\x01\x08\x00\x06\x04\x00\x01" + b"\x00" * 20, ethertype=0x0806)
    out, rows = _run(tmp_path, frames + [(T0 + 20, arp)])
    assert out.status == "done", out.notes
    assert any("non-IP" in n for n in out.notes)


def test_unknown_linktype_fails_with_note(tmp_path):
    out, rows = _run(tmp_path, [(T0, b"\x00" * 30)], linktype=147)
    assert out.status == "failed"
    assert any("147" in n for n in out.notes)
    assert rows == []


def test_unreadable_file_fails_with_note(tmp_path):
    p = tmp_path / "junk.pcap"
    p.write_bytes(b"this is not a capture")
    out, rows = _run(tmp_path, [], path=p)
    assert out.status == "failed" and out.notes and rows == []


def test_capture_blocked_by_antivirus_is_the_av_limitation(tmp_path, monkeypatch):
    # benchmark2 B1: a capture holding malware payloads may be blocked by antivirus on open
    import builtins

    from dfir.pipeline.avblock import quarantine_note
    p = pb.write_pcap(tmp_path / "cap.pcap", [], linktype=1)
    real_open = builtins.open

    def fake_open(path, *a, **kw):
        if Path(path) == p:
            e = OSError(22, "Operation did not complete successfully because the file contains a virus")
            e.winerror = 225
            raise e
        return real_open(path, *a, **kw)
    monkeypatch.setattr(builtins, "open", fake_open)
    out, rows = _run(tmp_path, [], path=p)
    assert out.status == "failed" and out.notes == [quarantine_note("cap.pcap")]
    assert out.blocked == ["cap.pcap"]


def test_outputs_declared(tmp_path):
    frames, *_ = _mixed_frames()
    out, rows = _run(tmp_path, frames)
    (rows_out,) = [o for o in out.outputs if o.file == "rows.jsonl"]
    assert rows_out.format == "jsonl" and rows_out.rows == len(rows) == 7
    d = PcapParse().describe(EvidenceItem("E001", tmp_path / "cap.pcap"), None)
    assert d["tool"] == "dpkt" and d["tool_version"]
    assert d["command"] == ["dpkt", "pcap_parse", str(tmp_path / "cap.pcap")]
    assert out.tool == "dpkt" and out.command == d["command"]


def _ftp(t, sport, payload, src="10.0.0.1"):
    return (t, pb.tcp_frame(src, sport, "10.0.0.2", 21, pb.TCP_PSH | pb.TCP_ACK, payload))


def _ftp_users(rows):
    return [d["event"]["extra"]["username"]
            for d in _detections(rows, "pcap.cleartext_credentials")]


def test_ftp_user_dropped_when_flow_evicted(tmp_path):
    frames = [
        _ftp(T0, 50020, b"USER alice\r\n"),
        # 400 s later another packet: the idle FTP flow (300 s) is evicted with its USER
        (T0 + 400, pb.udp_frame("10.0.0.7", 5000, "10.0.0.8", 5001, b"x")),
        _ftp(T0 + 401, 50020, b"PASS " + _PW6 + b"\r\n"),
    ]
    out, rows = _run(tmp_path, frames)
    assert _ftp_users(rows) == [None]


def test_ftp_user_map_overflow_drops_oldest(tmp_path, monkeypatch):
    from dfir.parsers import pcap_parse

    monkeypatch.setattr(pcap_parse, "_MAX_USERS", 1)
    frames = [
        _ftp(T0, 50030, b"USER alice\r\n"),
        _ftp(T0 + 1, 50031, b"USER carol\r\n"),  # map full: alice's entry is dropped
        _ftp(T0 + 2, 50030, b"PASS " + _PW6 + b"\r\n"),
        _ftp(T0 + 3, 50031, b"PASS " + _PW6 + b"\r\n"),
    ]
    out, rows = _run(tmp_path, frames)
    assert _ftp_users(rows) == [None, "carol"]


def test_rare_tld_memory_full_stops_detection(tmp_path, monkeypatch):
    from dfir.parsers import pcap_parse

    monkeypatch.setattr(pcap_parse, "_MAX_RARE_NAMES", 1)
    frames = [(T0 + i, pb.udp_frame("10.0.0.1", 53001 + i, "10.0.0.53", 53,
                                    pb.dns_query(name, txid=i)))
              for i, name in enumerate(["a.top", "a.top", "b.xyz", "a.top"])]
    out, rows = _run(tmp_path, frames)
    dets = _detections(rows, "pcap.dns_rare_tld")
    assert [d["event"]["object_path"] for d in dets] == ["a.top"]
    assert "rare-TLD detection stopped after 1 distinct names" in out.notes


def test_rows_flushed_while_packets_produce_no_rows(tmp_path, monkeypatch):
    """A row must reach the file within _FLUSH_S even if no later packet writes a row."""
    from types import SimpleNamespace

    from dfir.parsers import pcap_decode, pcap_parse

    clock = SimpleNamespace(t=0.0)
    clock.monotonic = lambda: clock.t
    monkeypatch.setattr(pcap_parse, "time", clock)
    seen: list[str] = []
    rows_file = tmp_path / "w" / "rows.jsonl"
    dns = pb.udp_frame("10.0.0.1", 53000, "10.0.0.53", 53, pb.dns_query("beacon.example"))
    bulk = pb.tcp_frame("10.0.0.1", 50000, "10.0.0.2", 443, pb.TCP_ACK)

    def fake_iter(path):
        yield 1, T0, dns          # writes a dns row (buffered)
        clock.t = 5.0
        yield 2, T0 + 1, bulk     # no row: the packet loop itself must flush
        seen.append(rows_file.read_text(encoding="utf-8"))

    monkeypatch.setattr(pcap_decode, "iter_packets", fake_iter)
    frames, *_ = _mixed_frames()
    out, rows = _run(tmp_path, frames)
    assert out.status == "done"
    assert "dns query A beacon.example" in seen[0]


def test_beacon_start_memory_capped(tmp_path, monkeypatch):
    from dfir.parsers import pcap_parse

    monkeypatch.setattr(pcap_parse, "_BEACON_MAX_TOTAL_STARTS", 5)
    out, rows = _run(tmp_path, _beacon_frames([0.0] + [60.0] * 9))
    assert out.status == "done"
    assert _detections(rows, "pcap.beacon") == []  # only 5 starts kept: below the minimum
    assert any("beacon check stopped keeping flow start times after 5" in n for n in out.notes)


def test_write_failure_stops_cleanly(tmp_path, monkeypatch):
    from dfir.parsers import pcap_parse

    real_open = pcap_parse._open_rows

    def opener(ok_writes):
        def _open(path):
            fh = real_open(path)
            state = {"n": 0}
            real_write = fh.write

            class Wrapped:
                def write(self, s):
                    state["n"] += 1
                    if state["n"] > ok_writes:
                        raise OSError(28, "No space left on device")
                    return real_write(s)

                def __getattr__(self, name):
                    return getattr(fh, name)

            return Wrapped()
        return _open

    monkeypatch.setattr(pcap_parse, "_open_rows", opener(2))
    frames, *_ = _mixed_frames()
    out, rows = _run(tmp_path, frames)  # must not raise
    assert out.status == "partial"
    assert any(n.startswith("could not write rows:") and "No space" in n for n in out.notes)
    assert not any("could not be decoded" in n or "failed" in n for n in out.notes)
    assert len(rows) == 2  # the rows written before the error are kept

    monkeypatch.setattr(pcap_parse, "_open_rows", opener(0))
    (tmp_path / "x").mkdir()
    out, rows = _run(tmp_path / "x", frames)
    assert out.status == "failed"
    assert any(n.startswith("could not write rows:") for n in out.notes)


def test_write_failure_on_flush_and_close_never_raises(tmp_path, monkeypatch):
    import io

    from dfir.parsers import pcap_parse

    class Boom(io.StringIO):
        def flush(self):
            raise OSError(28, "No space left on device")

        def close(self):
            raise OSError(28, "No space left on device")

    monkeypatch.setattr(pcap_parse, "_open_rows", lambda path: Boom())
    frames, *_ = _mixed_frames()
    out, rows = _run(tmp_path, frames)
    assert out.status in ("partial", "failed")
    assert any(n.startswith("could not write rows:") for n in out.notes)


def test_flow_and_beacon_failures_noted_separately(tmp_path, monkeypatch):
    from dfir.parsers import pcap_parse

    def bad_flow(self, f):
        raise ValueError("flow boom")

    def bad_beacon(self, *a):
        raise ValueError("beacon boom")

    monkeypatch.setattr(pcap_parse._Parse, "_flow", bad_flow)
    frames, *_ = _mixed_frames()
    out, rows = _run(tmp_path, frames)
    assert out.status == "partial"
    assert any(n.startswith("3 flow row(s) failed") and "flow boom" in n
               for n in out.notes)
    assert not any("could not be decoded" in n for n in out.notes)

    monkeypatch.undo()
    monkeypatch.setattr(pcap_parse._Parse, "_beacon", bad_beacon)
    (tmp_path / "b").mkdir()
    out, rows = _run(tmp_path / "b", _beacon_frames([0.0] + [60.0] * 9))
    assert out.status == "partial"
    assert any("beacon analysis failed for 1" in n and "beacon boom" in n for n in out.notes)


def test_null_linktype_non_ip_family_is_not_a_failure(tmp_path):
    udp4 = pb.ipv4_packet("10.0.0.1", "10.0.0.2", 17, pb.udp_datagram(5000, 53, b"hi"))
    frames = [(T0, pb.null_frame(udp4)), (T0 + 1, pb.null_frame(b"\x00" * 30, family=7))]
    out, rows = _run(tmp_path, frames, linktype=0)
    assert out.status == "done", out.notes
    assert any("1 non-IP frame(s)" in n for n in out.notes)


def test_playbook_pcap_loads():
    pb_ = load_playbook("pcap")
    assert [s.id for s in pb_.steps] == ["hash", "pcap_parse"]
    steps = {s.id: s for s in pb_.steps}
    assert steps["hash"].timeout_s is None
    assert steps["pcap_parse"].needs == [] and steps["pcap_parse"].parser == "pcap_parse"


# --- final review fixes ---

def test_http_query_secrets_masked_and_detected(tmp_path):
    secret, key = "q" * 16, "k" * 16  # synthetic, built at runtime
    get = (f"GET /login?User=alice.test&PassWord={secret}&x=1&api_key={key} HTTP/1.1\r\n"
           f"Host: site.example\r\n\r\n").encode()
    proxy = (f"GET http://proxy.example/p?token={key} HTTP/1.1\r\n"
             f"Host: proxy.example\r\n\r\n").encode()
    frames = [(T0, pb.tcp_frame("10.0.0.1", 50020, "10.0.0.2", 80, pb.TCP_PSH | pb.TCP_ACK, get)),
              (T0 + 1, pb.tcp_frame("10.0.0.1", 50021, "10.0.0.3", 8080,
                                    pb.TCP_PSH | pb.TCP_ACK, proxy))]
    out, rows = _run(tmp_path, frames)
    assert out.status == "done", out.notes
    text = Path(out.rows_file).read_text(encoding="utf-8")
    assert secret not in text and key not in text
    http = {r["dst_ip"]: r for r in rows if r["kind"] == "event" and r["artifact"] == "pcap.http"}
    h = http["10.0.0.2"]
    masked = "/login?User=alice.test&PassWord=***&x=1&api_key=***"
    assert h["extra"]["uri"] == masked
    assert h["object_path"] == "http://site.example" + masked
    assert h["message"] == "http GET http://site.example" + masked
    assert http["10.0.0.3"]["object_path"] == "http://proxy.example/p?token=***"
    dets = _detections(rows, "pcap.cleartext_credentials")
    assert len(dets) == 2
    by_dst = {d["event"]["dst_ip"]: d["event"] for d in dets}
    ev = by_dst["10.0.0.2"]
    assert ev["extra"]["protocol"] == "http-query" and ev["action"] == "http-query"
    assert ev["extra"]["username"] == "alice.test"
    assert ev["extra"]["password_length"] == len(secret)
    assert ev["object_path"] == "http://site.example" + masked
    assert by_dst["10.0.0.3"]["extra"]["username"] is None
    assert by_dst["10.0.0.3"]["extra"]["password_length"] == len(key)


def test_http_query_without_secrets_untouched(tmp_path):
    get = b"GET /search?q=pass&user=bob HTTP/1.1\r\nHost: site.example\r\n\r\n"
    frames = [(T0, pb.tcp_frame("10.0.0.1", 50030, "10.0.0.2", 80, pb.TCP_PSH | pb.TCP_ACK, get))]
    out, rows = _run(tmp_path, frames)
    (h,) = [r for r in rows if r["kind"] == "event" and r["artifact"] == "pcap.http"]
    assert h["extra"]["uri"] == "/search?q=pass&user=bob"
    assert _detections(rows, "pcap.cleartext_credentials") == []


def _udp_polls(dport, gaps):
    frames, t = [], T0
    for i, gap in enumerate(gaps):
        t += gap
        frames.append((t, pb.udp_frame("10.0.0.5", 41000 + i, "10.0.0.9", dport,
                                       b"\x23" + b"\x00" * 47)))
    return frames


def test_ntp_polls_are_not_beacons(tmp_path):
    gaps = [0.0] + [64.0] * 11
    out, rows = _run(tmp_path, _udp_polls(123, gaps))
    assert out.status == "done", out.notes
    assert _detections(rows, "pcap.beacon") == []
    (tmp_path / "ctl").mkdir()  # the same polls on another port are a beacon
    out, rows = _run(tmp_path / "ctl", _udp_polls(1234, gaps))
    assert len(_detections(rows, "pcap.beacon")) == 1


def test_run_never_raises_on_unexpected_error(tmp_path, monkeypatch):
    from dfir.parsers import pcap_parse

    def boom(*a, **k):
        raise RuntimeError("synthetic declare failure")

    monkeypatch.setattr(pcap_parse, "declare_file", boom)
    frames, *_ = _mixed_frames()
    out, rows = _run(tmp_path, frames)  # must not raise
    assert out.status == "partial"
    assert any("pcap_parse failed: RuntimeError: synthetic declare failure" in n
               for n in out.notes)
    assert len(rows) == 7 and out.tool == "dpkt"
    assert out.artifacts["packets"] == 6

    monkeypatch.undo()

    def bad_init(self, *a, **k):
        raise RuntimeError("synthetic init failure")

    monkeypatch.setattr(pcap_parse._Parse, "__init__", bad_init)
    (tmp_path / "b").mkdir()
    out, rows = _run(tmp_path / "b", frames)
    assert out.status == "failed" and out.rows_file is None
    assert any("synthetic init failure" in n for n in out.notes)
