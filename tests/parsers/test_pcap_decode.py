from __future__ import annotations

import base64

import pytest

import pcap_builders as pb
from dfir.parsers import pcap_decode as pd

# Synthetic, low-entropy credentials built at runtime, so secret scanners never see a
# credential-shaped literal. They only exercise the detector; nothing here is real.
_PW6 = b"z" * 6
_PW_SPACED = b"zz%20zz"  # URL-decodes to a 5-character value
_BASIC = base64.b64encode(b"user1:" + _PW6)


def _udp(n=1):
    return pb.udp_frame("10.0.0.1", 5000, "10.0.0.2", 53, b"x" * n)


@pytest.mark.parametrize("writer", [pb.write_pcap, pb.write_pcapng])
def test_iter_packets_pcap_and_pcapng(tmp_path, writer):
    frames = [(1700000000.0, _udp()), (1700000001.5, _udp()), (1700000002.25, _udp())]
    p = writer(tmp_path / "a.cap", frames)
    got = list(pd.iter_packets(p))
    assert [g[0] for g in got] == [1, 2, 3]
    assert [g[1] for g in got] == pytest.approx([1700000000.0, 1700000001.5, 1700000002.25])
    assert got[0][2] == frames[0][1]
    assert pd.linktype(p) == 1


def test_iter_packets_link_types(tmp_path):
    udp4 = pb.ipv4_packet("10.0.0.1", "10.0.0.2", 17, pb.udp_datagram(5000, 53, b"hi"))
    udp6 = pb.ipv6_packet("fd00::1", "fd00::2", 17, pb.udp_datagram(5000, 53, b"hi"))
    cases = [
        (1, pb.ethernet(udp4), "10.0.0.1"),
        (1, pb.ethernet(udp4, vlan=7), "10.0.0.1"),
        (101, udp4, "10.0.0.1"),
        (113, pb.linux_sll(udp4), "10.0.0.1"),
        (0, pb.null_frame(udp4), "10.0.0.1"),
        (1, pb.ethernet(udp6, 0x86DD), "fd00::1"),
        (101, udp6, "fd00::1"),
    ]
    for i, (lt, frame, src) in enumerate(cases):
        p = pb.write_pcap(tmp_path / f"{i}.pcap", [(1.0, frame)], linktype=lt)
        assert pd.linktype(p) == lt
        (n, ts, data), = list(pd.iter_packets(p))
        pkt = pd.to_packet(n, ts, pd.decode_ip(lt, data))
        assert pkt is not None, (lt, i)
        assert pkt.src == src
        assert pkt.dst == src[:-1] + "2"
        assert (pkt.proto, pkt.sport, pkt.dport) == ("udp", 5000, 53)
        assert pkt.payload == b"hi"


def test_unknown_linktype_raises_clear_error(tmp_path):
    p = pb.write_pcap(tmp_path / "x.pcap", [(1.0, b"\x00" * 20)], linktype=147)
    with pytest.raises(pd.LinkTypeError) as e:
        pd.linktype(p)
    assert "147" in str(e.value)


def test_truncated_capture(tmp_path):
    p = pb.write_pcap(tmp_path / "t.pcap", [(1.0, _udp()), (2.0, _udp()), (3.0, _udp())])
    raw = p.read_bytes()
    last = 16 + len(_udp())
    p.write_bytes(raw[: len(raw) - last + 16 + 10])  # 10 bytes into the last packet's data
    seen = []
    with pytest.raises(pd.TruncatedCapture) as e:
        for item in pd.iter_packets(p):
            seen.append(item[0])
    assert seen == [1, 2]
    assert e.value.frames_read == 2


def test_truncated_pcapng(tmp_path):
    p = pb.write_pcapng(tmp_path / "t.pcapng", [(1.0, _udp()), (2.0, _udp())])
    p.write_bytes(p.read_bytes()[:-10])
    seen = []
    with pytest.raises(pd.TruncatedCapture) as e:
        for item in pd.iter_packets(p):
            seen.append(item[0])
    assert seen == [1] and e.value.frames_read == 1


def test_parse_dns_query_and_response():
    q = pd.parse_dns(pb.dns_query("beacon.example"))
    assert q["qr"] == "query" and q["qtype"] == "A" and q["qname"] == "beacon.example"
    r = pd.parse_dns(pb.dns_response(
        "beacon.example", [("CNAME", "edge.example"), ("A", "192.0.2.10")]))
    assert r["qr"] == "response" and r["rcode"] == 0
    types = {a["type"]: a for a in r["answers"]}
    assert set(types) == {"A", "CNAME"}
    assert types["A"]["data"] == "192.0.2.10"
    assert types["CNAME"]["data"] == "edge.example"
    assert types["A"]["ttl"] == 60
    assert pd.parse_dns(bytes(range(7, 60))) is None
    assert pd.parse_dns(b"") is None


def test_parse_http_request():
    raw = (b"POST /a?b=1 HTTP/1.1\r\nHost: web.example\r\nUser-Agent: curl/8\r\n"
           b"Authorization: Basic " + _BASIC + b"\r\n\r\nk=v")
    h = pd.parse_http_request(raw)
    assert h == {"method": "POST", "uri": "/a?b=1", "host": "web.example",
                 "user_agent": "curl/8", "authorization": "Basic " + _BASIC.decode(),
                 "body": "k=v"}
    assert pd.parse_http_request(b"\x16\x03\x01\x00\x05hello") is None
    assert pd.parse_http_request(b"HTTP/1.1 200 OK\r\n\r\n") is None


def test_parse_tls_sni():
    ch = pb.client_hello("c2.example")
    assert pd.parse_tls_sni(ch) == {"sni": "c2.example", "version": "TLS1.2"}
    assert pd.parse_tls_sni(pb.client_hello("c2.example", tls13=True))["version"] == "TLS1.3"
    assert pd.parse_tls_sni(pb.client_hello(None))["sni"] is None
    assert pd.parse_tls_sni(ch[: len(ch) // 2]) is None
    assert pd.parse_tls_sni(b"GET / HTTP/1.1\r\n") is None
    assert pd.parse_tls_sni(b"") is None


def _pkt(dport, payload, proto="tcp"):
    return pd.Packet(frame=1, ts=1.0, src="10.0.0.1", dst="10.0.0.2", proto=proto,
                     sport=40000, dport=dport, length=40 + len(payload), tcp_flags=0x18,
                     payload=payload)


def test_find_credentials():
    http = pd.parse_http_request(
        b"GET / HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic " + _BASIC + b"\r\n\r\n")
    c = pd.find_credentials(_pkt(80, b""), http)
    assert c == {"protocol": "http-basic", "username": "user1", "password_length": 6}
    ftp = pd.find_credentials(_pkt(21, b"USER bob\r\nPASS " + _PW6 + b"\r\n"), None)
    assert ftp["protocol"] == "ftp" and ftp["password_length"] == 6 and ftp["username"] == "bob"
    ftp2 = pd.find_credentials(_pkt(21, b"PASS " + _PW6 + b"\r\n"), None)
    assert ftp2["protocol"] == "ftp" and ftp2["password_length"] == 6
    assert _PW6.decode() not in repr([c, ftp, ftp2])
    form = pd.parse_http_request(
        b"POST /login HTTP/1.1\r\nHost: a.example\r\n\r\nuser=al&password=" + _PW_SPACED)
    f = pd.find_credentials(_pkt(80, b""), form)
    assert f == {"protocol": "http-form", "username": "al", "password_length": 5}
    pop = pd.find_credentials(_pkt(110, b"PASS " + b"z" * 8 + b"\r\n"), None)
    assert pop["protocol"] == "pop3" and pop["password_length"] == 8
    imap = pd.find_credentials(_pkt(143, b'a1 LOGIN carol "' + _PW6 + b'"\r\n'), None)
    assert imap == {"protocol": "imap", "username": "carol", "password_length": 6}
    assert pd.find_credentials(_pkt(80, b"nothing"), None) is None
    assert pd.find_credentials(_pkt(21, b"USER bob\r\n"), None) is None


def _tcp(ts, src, sport, dst, dport, flags, length=60):
    return pd.Packet(frame=1, ts=ts, src=src, dst=dst, proto="tcp", sport=sport,
                     dport=dport, length=length, tcp_flags=flags, payload=b"")


def test_flow_table_bidirectional():
    ft = pd.FlowTable()
    a, b = "10.0.0.1", "10.0.0.2"
    assert ft.add(_tcp(1.0, a, 50000, b, 443, pb.TCP_SYN)) == []
    ft.add(_tcp(1.1, b, 443, a, 50000, pb.TCP_SYN | pb.TCP_ACK))
    ft.add(_tcp(1.2, a, 50000, b, 443, pb.TCP_ACK))
    (f,) = ft.drain()
    assert (f.src, f.sport, f.dst, f.dport) == (a, 50000, b, 443)
    assert (f.packets_fwd, f.packets_rev) == (2, 1)
    assert f.bytes_fwd == 120 and f.bytes_rev == 60
    assert f.tcp_flags == pb.TCP_SYN | pb.TCP_ACK
    assert (f.first_ts, f.last_ts, f.first_frame) == (1.0, 1.2, 1)
    assert ft.drain() == []


def test_flow_table_idle_eviction():
    ft = pd.FlowTable(idle_s=300)
    a, b = "10.0.0.1", "10.0.0.2"
    ft.add(_tcp(0.0, a, 1, b, 2, pb.TCP_ACK))
    out = ft.add(_tcp(400.0, a, 1, b, 2, pb.TCP_ACK))
    assert len(out) == 1 and out[0].last_ts == 0.0
    (rest,) = ft.drain()
    assert rest.first_ts == 400.0


def test_flow_table_evicts_when_full():
    ft = pd.FlowTable(max_flows=2)
    ft.add(_tcp(1.0, "10.0.0.1", 1, "10.0.0.9", 80, 0))
    ft.add(_tcp(2.0, "10.0.0.2", 1, "10.0.0.9", 80, 0))
    out = ft.add(_tcp(3.0, "10.0.0.3", 1, "10.0.0.9", 80, 0))
    assert [f.src for f in out] == ["10.0.0.1"]
    assert len(ft.drain()) == 2


def test_malformed_packet_counted():
    ip = pb.ipv4_packet("10.0.0.1", "10.0.0.2", 6, pb.tcp_segment(1, 2))
    bad = bytearray(ip)
    bad[2:4] = (2000).to_bytes(2, "big")  # claims far more than present
    for lt, buf in [(1, pb.ethernet(bytes(bad))), (1, b"\x01\x02\x03"), (101, b"\x45"),
                    (113, b"\x00"), (0, b""), (1, pb.ethernet(b"\x45" + b"\x00" * 5))]:
        ip_obj = pd.decode_ip(lt, buf)
        pkt = pd.to_packet(1, 1.0, ip_obj) if ip_obj is not None else None
        assert pkt is None or isinstance(pkt, pd.Packet)
    assert pd.to_packet(1, 1.0, None) is None


def test_random_bytes_never_raise():
    import random

    rng = random.Random(1234)
    http_seed = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"
    for i in range(400):
        n = rng.choice([0, 1, 3, 7, 14, 20, 40, 64, 200, 600])
        buf = bytes(rng.getrandbits(8) for _ in range(n))
        variants = [buf, b"\x16\x03\x01" + buf, http_seed[: rng.randint(0, len(http_seed))] + buf]
        for b in variants:
            for lt in (1, 101, 113, 0, 108, 12, 147):
                ip = pd.decode_ip(lt, b)
                pkt = pd.to_packet(i, 1.0, ip)
                assert pkt is None or isinstance(pkt, pd.Packet)
            pd.parse_dns(b)
            h = pd.parse_http_request(b)
            pd.parse_tls_sni(b)
            pk = pd.Packet(1, 1.0, "10.0.0.1", "10.0.0.2", "tcp", 1, rng.choice([21, 110, 143, 80]),
                           40, 0x18, b)
            pd.find_credentials(pk, h)


def test_ipv6_extension_header_protocol():
    hbh = bytes([17, 0, 1, 4, 0, 0, 0, 0])  # hop-by-hop, next header UDP
    udp = pb.udp_datagram(5000, 53, b"hi")
    fr = pb.ethernet(pb.ipv6_packet("fd00::1", "fd00::2", 0, hbh + udp), 0x86DD)
    pkt = pd.to_packet(1, 1.0, pd.decode_ip(1, fr))
    assert (pkt.proto, pkt.sport, pkt.dport, pkt.payload) == ("udp", 5000, 53, b"hi")
    hbh_tcp = bytes([6, 0, 1, 4, 0, 0, 0, 0])
    tcp = pb.tcp_segment(40000, 443, pb.TCP_SYN)
    fr = pb.ethernet(pb.ipv6_packet("fd00::1", "fd00::2", 0, hbh_tcp + tcp), 0x86DD)
    pkt = pd.to_packet(1, 1.0, pd.decode_ip(1, fr))
    assert (pkt.proto, pkt.sport, pkt.dport, pkt.tcp_flags) == ("tcp", 40000, 443, pb.TCP_SYN)
    hbh_icmp = bytes([58, 0, 1, 4, 0, 0, 0, 0])
    fr = pb.ethernet(pb.ipv6_packet("fd00::1", "ff02::16", 0, hbh_icmp + b"\x8f\x00\x00\x00"), 0x86DD)
    pkt = pd.to_packet(1, 1.0, pd.decode_ip(1, fr))
    assert pkt.proto == "icmp6"


def test_bogus_record_length_is_truncation_without_huge_allocation(tmp_path):
    import tracemalloc

    p = pb.write_pcap(tmp_path / "b.pcap", [(1.0, _udp())])
    import struct
    p.write_bytes(p.read_bytes() + struct.pack("<IIII", 2, 0, 0xFFFFFFF0, 0xFFFFFFF0))
    tracemalloc.start()
    with pytest.raises(pd.TruncatedCapture) as e:
        list(pd.iter_packets(p))
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert e.value.frames_read == 1
    assert peak < 50_000_000

    q = pb.write_pcapng(tmp_path / "b.pcapng", [(1.0, _udp())])
    q.write_bytes(q.read_bytes() + struct.pack("<II", 6, 0xFFFFFFF0))
    with pytest.raises(pd.TruncatedCapture) as e:
        list(pd.iter_packets(q))
    assert e.value.frames_read == 1


def test_big_endian_and_nanosecond_pcap(tmp_path):
    import struct

    frame = _udp()
    be = struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    be += struct.pack(">IIII", 1700000000, 250000, len(frame), len(frame)) + frame
    p = tmp_path / "be.pcap"
    p.write_bytes(be)
    (n, ts, data), = list(pd.iter_packets(p))
    assert ts == pytest.approx(1700000000.25) and data == frame
    q = pb.write_pcap(tmp_path / "ns.pcap", [(1700000000.5, frame)], nano=True)
    (n, ts, data), = list(pd.iter_packets(q))
    assert ts == pytest.approx(1700000000.5)


def test_incomplete_record_header_is_truncation(tmp_path):
    p = pb.write_pcap(tmp_path / "h.pcap", [(1.0, _udp()), (2.0, _udp())])
    p.write_bytes(p.read_bytes() + b"\x01" * 9)  # 9 of 16 header bytes
    with pytest.raises(pd.TruncatedCapture) as e:
        list(pd.iter_packets(p))
    assert e.value.frames_read == 2


def test_sni_must_be_a_hostname():
    bad = pb.client_hello("a\x01b\x7f.example")
    assert pd.parse_tls_sni(bad)["sni"] is None
    assert pd.parse_tls_sni(pb.client_hello("a" * 300 + ".example"))["sni"] is None
    # `$` would accept a trailing newline: the whole name must be hostname characters
    assert pd.parse_tls_sni(pb.client_hello("evil.example\n"))["sni"] is None
