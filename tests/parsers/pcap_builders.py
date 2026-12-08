"""Helpers that build synthetic pcap / pcapng files and frames at runtime.

Shared by tests/parsers/test_pcap_decode.py, the pcap_parse step tests and the
end-to-end test. Values are synthetic (10.0.0.x, fd00::, 192.0.2.x, *.example);
no capture file is ever committed.
"""
from __future__ import annotations

import socket
import struct
from pathlib import Path

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10


# --------------------------------------------------------------------------- files
def write_pcap(path: Path, frames, linktype: int = 1, nano: bool = False) -> Path:
    """Classic pcap (little endian) from a list of (ts, frame_bytes)."""
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = bytearray(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535, linktype))
    scale = 1_000_000_000 if nano else 1_000_000
    for ts, data in frames:
        whole = int(ts)
        frac = int(round((ts - whole) * scale))
        out += struct.pack("<IIII", whole, frac, len(data), len(data)) + data
    path.write_bytes(bytes(out))
    return path


def _pad4(b: bytes) -> bytes:
    return b + b"\x00" * (-len(b) % 4)


def _block(btype: int, body: bytes) -> bytes:
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def write_pcapng(path: Path, frames, linktype: int = 1) -> Path:
    """pcapng (little endian, one interface, microsecond resolution)."""
    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _block(1, struct.pack("<HHI", linktype, 0, 65535))
    out = bytearray(shb + idb)
    for ts, data in frames:
        micros = int(round(ts * 1_000_000))
        body = struct.pack(
            "<IIIII", 0, micros >> 32, micros & 0xFFFFFFFF, len(data), len(data)
        ) + _pad4(data)
        out += _block(6, body)
    path.write_bytes(bytes(out))
    return path


# --------------------------------------------------------------------------- frames
def tcp_segment(sport: int, dport: int, flags: int = TCP_ACK, payload: bytes = b"",
                seq: int = 1, ack: int = 0) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 8192, 0, 0) + payload


def udp_datagram(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def ipv4_packet(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    hdr = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return hdr + payload


def ipv6_packet(src: str, dst: str, nxt: int, payload: bytes) -> bytes:
    hdr = struct.pack(
        "!IHBB16s16s", 6 << 28, len(payload), nxt, 64,
        socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst),
    )
    return hdr + payload


def ethernet(payload: bytes, ethertype: int = 0x0800, vlan: int | None = None) -> bytes:
    macs = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
    if vlan is not None:
        return macs + struct.pack("!HHH", 0x8100, vlan, ethertype) + payload
    return macs + struct.pack("!H", ethertype) + payload


def linux_sll(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return struct.pack("!HHH8sH", 0, 1, 6, b"\x02\x00\x00\x00\x00\x01\x00\x00", ethertype) + payload


def null_frame(payload: bytes, family: int = 2) -> bytes:
    return struct.pack("<I", family) + payload


def tcp_frame(src: str, sport: int, dst: str, dport: int, flags: int = TCP_ACK,
              payload: bytes = b"", vlan: int | None = None) -> bytes:
    """Ethernet/IPv4/TCP frame."""
    ip = ipv4_packet(src, dst, 6, tcp_segment(sport, dport, flags, payload))
    return ethernet(ip, 0x0800, vlan)


def udp_frame(src: str, sport: int, dst: str, dport: int, payload: bytes = b"",
              vlan: int | None = None) -> bytes:
    """Ethernet/IPv4/UDP frame."""
    ip = ipv4_packet(src, dst, 17, udp_datagram(sport, dport, payload))
    return ethernet(ip, 0x0800, vlan)


def udp6_frame(src: str, sport: int, dst: str, dport: int, payload: bytes = b"") -> bytes:
    """Ethernet/IPv6/UDP frame."""
    ip = ipv6_packet(src, dst, 17, udp_datagram(sport, dport, payload))
    return ethernet(ip, 0x86DD)


# --------------------------------------------------------------------------- payloads
def client_hello(sni: str | None = "c2.example", tls13: bool = False) -> bytes:
    """A TLS ClientHello record (TLS 1.2 unless tls13 adds supported_versions)."""
    exts = b""
    if sni is not None:
        name = sni.encode()
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        lst = struct.pack("!H", len(entry)) + entry
        exts += struct.pack("!HH", 0x0000, len(lst)) + lst
    exts += struct.pack("!HHH", 0x000A, 4, 2) + b"\x00\x1d"  # supported_groups (x25519)
    if tls13:
        exts += struct.pack("!HHB", 0x002B, 3, 2) + b"\x03\x04"
    body = (
        b"\x03\x03" + b"\x11" * 32 + b"\x00"  # version, random, empty session id
        + struct.pack("!H", 4) + b"\x13\x01\xc0\x2f"  # cipher suites
        + b"\x01\x00"  # compression
        + struct.pack("!H", len(exts)) + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def dns_query(qname: str = "beacon.example", qtype: int = 1, txid: int = 0x1234) -> bytes:
    import dpkt

    return bytes(dpkt.dns.DNS(
        id=txid, op=dpkt.dns.DNS_RD,
        qd=[dpkt.dns.DNS.Q(name=qname, type=qtype)],
    ))


def dns_response(qname: str = "beacon.example", answers=(("A", "192.0.2.10"),),
                 txid: int = 0x1234, rcode: int = 0) -> bytes:
    """answers: ("A", ip) / ("CNAME", target) / ("AAAA", ip6) tuples."""
    import dpkt

    rrs = []
    for kind, data in answers:
        if kind == "A":
            rrs.append(dpkt.dns.DNS.RR(name=qname, type=1, ttl=60, ip=socket.inet_aton(data)))
        elif kind == "AAAA":
            rrs.append(dpkt.dns.DNS.RR(
                name=qname, type=28, ttl=60, ip6=socket.inet_pton(socket.AF_INET6, data)))
        elif kind == "CNAME":
            rrs.append(dpkt.dns.DNS.RR(name=qname, type=5, ttl=60, cname=data))
        else:
            raise ValueError(kind)
    return bytes(dpkt.dns.DNS(
        id=txid, op=dpkt.dns.DNS_RA | dpkt.dns.DNS_QR | rcode,
        qd=[dpkt.dns.DNS.Q(name=qname, type=1)], an=rrs,
    ))
