"""Streaming pcap / pcapng decoding and protocol extractors (library only).

The pipeline step ``pcap_parse`` builds on this module. Nothing here raises on
malformed traffic: undecodable frames yield ``None``. ``dpkt`` is imported inside
functions only, because every pipeline step process imports every parser module.

Capture container parsing is done here (not by dpkt) so that a cut-off tail can be
told apart from a clean end of file.

Limitation: a pcapng file with several interfaces is decoded entirely with the FIRST
interface's link type (``linktype``); frames of a later interface with another link type
are decoded wrongly or counted as undecodable.
"""
from __future__ import annotations

import base64
import re
import socket
import struct
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote_plus

# link types decode_ip understands
_ETHERNET = 1
_RAW_IP = {12, 101, 228, 229}
_LINUX_SLL = 113
_NULL = {0, 108}
SUPPORTED_LINKTYPES = {_ETHERNET, _LINUX_SLL} | _RAW_IP | _NULL

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


_MAX_PCAP_REC = 16 * 1024 * 1024
_MAX_PCAPNG_BLOCK = 16 * 1024 * 1024


class LinkTypeError(ValueError):
    """The capture's link type cannot be decoded."""


class TruncatedCapture(Exception):
    """The capture ends in the middle of a record; ``frames_read`` complete frames came first."""

    def __init__(self, frames_read: int):
        super().__init__(f"capture truncated after {frames_read} complete frames")
        self.frames_read = frames_read


# --------------------------------------------------------------------------- container
def _check_linktype(lt: int) -> int:
    if lt not in SUPPORTED_LINKTYPES:
        raise LinkTypeError(f"unsupported pcap link type {lt}")
    return lt


def _parse_idb(body: bytes, endian: str) -> tuple[int, float]:
    """(linktype, seconds per timestamp unit) from an Interface Description Block body."""
    lt = struct.unpack_from(endian + "H", body, 0)[0]
    unit = 1e-6
    pos = 8
    while pos + 4 <= len(body):
        code, ln = struct.unpack_from(endian + "HH", body, pos)
        pos += 4
        if code == 0:
            break
        if code == 9 and ln >= 1 and pos < len(body):
            v = body[pos]
            unit = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
        pos += ln + (-ln % 4)
    return lt, unit


def _iter_pcapng(f) -> Iterator[tuple[int, bytes, float | None, int | None]]:
    """Yield ('idb'|'pkt') records: (kind_code, data, ts, linktype) -- see callers."""
    endian = "<"
    ifaces: list[tuple[int, float]] = []
    while True:
        head = f.read(8)
        if not head:
            return
        if len(head) < 8:
            raise EOFError
        raw_type = head[:4]
        if raw_type == _PCAPNG_MAGIC:
            # section header: byte order is in the body, so peek before trusting the length
            bom = f.read(4)
            if len(bom) < 4:
                raise EOFError
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            total = struct.unpack(endian + "I", head[4:])[0]
            if total < 12 or total > _MAX_PCAPNG_BLOCK:
                raise EOFError
            rest = f.read(total - 12)
            if len(rest) < total - 12:
                raise EOFError
            ifaces = []
            continue
        btype, total = struct.unpack(endian + "II", head)
        if total < 12 or total > _MAX_PCAPNG_BLOCK:
            raise EOFError  # corrupt length: treated as a cut capture
        rest = f.read(total - 8)
        if len(rest) < total - 8:
            raise EOFError
        body = rest[:-4]
        if btype == 1 and len(body) >= 8:
            ifaces.append(_parse_idb(body, endian))
            yield (1, b"", None, ifaces[-1][0])
        elif btype == 6 and len(body) >= 20:
            iface, th, tl, cap, _orig = struct.unpack_from(endian + "IIIII", body, 0)
            unit = ifaces[iface][1] if iface < len(ifaces) else 1e-6
            data = body[20:20 + cap]
            if len(data) < cap:
                raise EOFError
            yield (6, data, ((th << 32) | tl) * unit, None)
        elif btype == 3 and len(body) >= 4:
            orig = struct.unpack_from(endian + "I", body, 0)[0]
            yield (6, body[4:4 + orig], 0.0, None)


def _open_kind(f) -> str:
    magic = f.read(4)
    f.seek(0)
    if magic in _PCAP_MAGICS:
        return "pcap"
    if magic == _PCAPNG_MAGIC:
        return "pcapng"
    raise ValueError("not a pcap or pcapng file")


def linktype(path: Path) -> int:
    """Link type of the capture (the first interface for pcapng).

    Raises LinkTypeError when ``decode_ip`` cannot handle it, so a step can fail
    before reading any packet. pcapng files whose later interfaces use another link
    type are not distinguished: every frame is decoded with the first one.
    """
    with open(path, "rb") as f:
        kind = _open_kind(f)
        if kind == "pcap":
            hdr = f.read(24)
            if len(hdr) < 24:
                raise ValueError("pcap header truncated")
            endian = _PCAP_MAGICS[hdr[:4]][0]
            return _check_linktype(struct.unpack_from(endian + "I", hdr, 20)[0] & 0x0FFFFFFF)
        try:
            for code, _d, _t, lt in _iter_pcapng(f):
                if code == 1:
                    return _check_linktype(lt)
        except EOFError:
            pass
        raise ValueError("pcapng has no interface description block")


def iter_packets(path: Path) -> Iterator[tuple[int, float, bytes]]:
    """Stream (frame number from 1, epoch seconds, link-layer bytes).

    A cut-off final record raises TruncatedCapture after every complete frame was
    yielded. Format (pcap / pcapng) is chosen by magic number.
    """
    with open(path, "rb") as f:
        kind = _open_kind(f)
        frames = 0
        if kind == "pcap":
            hdr = f.read(24)
            if len(hdr) < 24:
                raise TruncatedCapture(0)
            endian, unit = _PCAP_MAGICS[hdr[:4]]
            snaplen = struct.unpack_from(endian + "I", hdr, 16)[0]
            max_rec = max(min(snaplen, _MAX_PCAP_REC), 262144)
            while True:
                rec = f.read(16)
                if not rec:
                    return
                if len(rec) < 16:
                    raise TruncatedCapture(frames)
                sec, frac, incl, _orig = struct.unpack(endian + "IIII", rec)
                if incl > max_rec:  # corrupt length: do not allocate it
                    raise TruncatedCapture(frames)
                data = f.read(incl)
                if len(data) < incl:
                    raise TruncatedCapture(frames)
                frames += 1
                yield frames, sec + frac * unit, data
        else:
            try:
                for code, data, ts, _lt in _iter_pcapng(f):
                    if code == 6:
                        frames += 1
                        yield frames, ts, data
            except EOFError:
                raise TruncatedCapture(frames) from None
            except (struct.error, ValueError):
                raise TruncatedCapture(frames) from None


# --------------------------------------------------------------------------- decoding
def decode_ip(linktype: int, buf: bytes):
    """dpkt IP / IP6 object for a frame, or None. Never raises."""
    try:
        import dpkt

        if linktype == _ETHERNET:
            data = dpkt.ethernet.Ethernet(buf).data
        elif linktype in _RAW_IP:
            data = _ip_by_version(buf)
        elif linktype == _LINUX_SLL:
            if len(buf) < 16 or buf[14:16] not in (b"\x08\x00", b"\x86\xdd"):
                return None
            data = _ip_by_version(buf[16:])
        elif linktype in _NULL:
            data = _ip_by_version(buf[4:])
        else:
            return None
        if isinstance(data, (dpkt.ip.IP, dpkt.ip6.IP6)):
            return data
        return None
    except Exception:
        return None


def _ip_by_version(buf: bytes):
    import dpkt

    if not buf:
        return None
    ver = buf[0] >> 4
    if ver == 4:
        return dpkt.ip.IP(buf)
    if ver == 6:
        return dpkt.ip6.IP6(buf)
    return None


@dataclass
class Packet:
    frame: int
    ts: float
    src: str
    dst: str
    proto: str
    sport: int | None
    dport: int | None
    length: int
    tcp_flags: int | None
    payload: bytes


def to_packet(frame: int, ts: float, ip) -> Packet | None:
    """Flatten a dpkt IP/IP6 object into a Packet; None if it cannot be done. Never raises."""
    if ip is None:
        return None
    try:
        import dpkt

        if isinstance(ip, dpkt.ip.IP):
            fam, proto_n, length = socket.AF_INET, ip.p, ip.len
        elif isinstance(ip, dpkt.ip6.IP6):
            # ip.p is the final protocol after dpkt walks extension headers (ip.nxt is the first)
            fam, proto_n, length = socket.AF_INET6, ip.p, ip.plen + 40
        else:
            return None
        src = socket.inet_ntop(fam, ip.src)
        dst = socket.inet_ntop(fam, ip.dst)
        if not length:
            length = len(bytes(ip))
        data = ip.data
        sport = dport = flags = None
        payload = b""
        if isinstance(data, dpkt.tcp.TCP):
            proto, sport, dport, flags, payload = "tcp", data.sport, data.dport, data.flags, bytes(data.data)
        elif isinstance(data, dpkt.udp.UDP):
            proto, sport, dport, payload = "udp", data.sport, data.dport, bytes(data.data)
        elif proto_n == 6:
            proto = "tcp"
        elif proto_n == 17:
            proto = "udp"
        elif proto_n == 1:
            proto = "icmp"
        elif proto_n == 58:
            proto = "icmp6"
        else:
            proto = f"ip:{proto_n}"
        return Packet(frame, ts, src, dst, proto, sport, dport, int(length), flags, payload)
    except Exception:
        return None


# --------------------------------------------------------------------------- DNS
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
              28: "AAAA", 33: "SRV", 255: "ANY"}
_NAME_RE = re.compile(r"^[A-Za-z0-9_*.\-]+$")


def _dns_type(n: int) -> str:
    return _DNS_TYPES.get(n, f"TYPE{n}")


def _rr_data(rr) -> str:
    t = rr.type
    if t == 1:
        return socket.inet_ntop(socket.AF_INET, rr.ip)
    if t == 28:
        return socket.inet_ntop(socket.AF_INET6, rr.ip6)
    if t == 5:
        return rr.cname
    if t == 2:
        return rr.nsname
    if t == 12:
        return rr.ptrname
    if t == 15:
        return rr.mxname
    if t == 16:
        return " ".join(x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x)
                        for x in rr.text)
    return bytes(rr.rdata).hex()


def parse_dns(payload: bytes) -> dict | None:
    """Parse a DNS message; None if the bytes do not look like DNS."""
    try:
        import dpkt

        if len(payload) < 12:
            return None
        d = dpkt.dns.DNS(payload)
        if not d.qd or len(d.qd) > 8 or d.opcode > 5:
            return None
        q = d.qd[0]
        if not q.name or not _NAME_RE.match(q.name):
            return None
        answers = []
        for rr in d.an:
            try:
                data = _rr_data(rr)
            except Exception:
                data = ""
            answers.append({"name": rr.name, "type": _dns_type(rr.type), "data": data,
                            "ttl": rr.ttl})
        return {"id": d.id, "qr": "response" if d.qr else "query", "qname": q.name,
                "qtype": _dns_type(q.type), "rcode": d.rcode, "answers": answers}
    except Exception:
        return None


# --------------------------------------------------------------------------- HTTP
_HTTP_REQ = re.compile(
    rb"^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE) (\S+) HTTP/1\.[01]\r?\n")


def parse_http_request(payload: bytes) -> dict | None:
    """Parse the request line, a few headers and the body of the first segment."""
    try:
        m = _HTTP_REQ.match(payload)
        if not m:
            return None
        head, sep, body = payload.partition(b"\r\n\r\n")
        if not sep:
            head, sep, body = payload.partition(b"\n\n")
        headers: dict[str, str] = {}
        for line in head.split(b"\n")[1:]:
            name, colon, value = line.decode("latin-1").rstrip("\r").partition(":")
            if colon:
                headers.setdefault(name.strip().lower(), value.strip())
        return {
            "method": m.group(1).decode(),
            "uri": m.group(2).decode("latin-1"),
            "host": headers.get("host"),
            "user_agent": headers.get("user-agent"),
            "authorization": headers.get("authorization"),
            "body": body.decode("utf-8", "replace"),
        }
    except Exception:
        return None


# --------------------------------------------------------------------------- TLS
_HOST_RE = re.compile(r"[A-Za-z0-9._\-]+")  # used with fullmatch (`$` would allow a trailing \n)
_TLS_VERSIONS = {0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}


def parse_tls_sni(payload: bytes) -> dict | None:
    """SNI and version from a ClientHello at the start of ``payload``; None otherwise."""
    try:
        if len(payload) < 9 or payload[0] != 0x16 or payload[1] != 3:
            return None
        rec_len = struct.unpack_from("!H", payload, 3)[0]
        rec = payload[5:5 + rec_len]
        if len(rec) < rec_len or rec[0] != 1:
            return None
        hs_len = int.from_bytes(rec[1:4], "big")
        body = rec[4:4 + hs_len]
        if len(body) < hs_len:
            return None
        version = struct.unpack_from("!H", body, 0)[0]
        pos = 34
        pos += 1 + body[pos]                                   # session id
        pos += 2 + struct.unpack_from("!H", body, pos)[0]      # cipher suites
        pos += 1 + body[pos]                                   # compression
        sni = None
        if pos + 2 <= len(body):
            ext_len = struct.unpack_from("!H", body, pos)[0]
            pos += 2
            end = min(pos + ext_len, len(body))
            while pos + 4 <= end:
                etype, elen = struct.unpack_from("!HH", body, pos)
                pos += 4
                edata = body[pos:pos + elen]
                pos += elen
                if etype == 0 and len(edata) >= 5 and sni is None:
                    nlen = struct.unpack_from("!H", edata, 3)[0]
                    if edata[2] == 0:
                        cand = edata[5:5 + nlen].decode("ascii", "replace")
                        if 0 < len(cand) <= 253 and _HOST_RE.fullmatch(cand):
                            sni = cand
                elif etype == 0x2B and edata:
                    vers = [struct.unpack_from("!H", edata, i)[0]
                            for i in range(1, 1 + min(edata[0], len(edata) - 1) - 1, 2)]
                    real = [v for v in vers if v in _TLS_VERSIONS]
                    if real:
                        version = max(real)
        return {"sni": sni, "version": _TLS_VERSIONS.get(version, f"0x{version:04x}")}
    except Exception:
        return None


# --------------------------------------------------------------------------- credentials
_FORM_PW = re.compile(r"(?:^|&)(?:password|passwd|pwd|pass)=([^&]*)", re.I)
_FORM_USER = re.compile(r"(?:^|&)(?:username|user|login|email|uname|usr)=([^&]*)", re.I)
_FTP_USER = re.compile(rb"^USER[ \t]+(\S+)", re.I | re.M)
_FTP_PASS = re.compile(rb"^PASS[ \t]+([^\r\n]*)", re.I | re.M)
_IMAP_LOGIN = re.compile(rb"^\S+[ \t]+LOGIN[ \t]+(\"[^\"]*\"|\S+)[ \t]+(\"[^\"]*\"|\S+)", re.I | re.M)


def _unquote(b: bytes) -> str:
    s = b.decode("utf-8", "replace")
    return s[1:-1] if len(s) >= 2 and s[0] == s[-1] == '"' else s


def find_credentials(pkt: Packet, http: dict | None) -> dict | None:
    """Detect cleartext credentials. The password is never returned, only its length."""
    try:
        if http:
            auth = http.get("authorization") or ""
            if auth[:6].lower() == "basic ":
                try:
                    user, colon, pw = base64.b64decode(auth[6:].strip()).decode(
                        "utf-8", "replace").partition(":")
                except Exception:
                    user, colon, pw = "", "", ""
                if colon:
                    return {"protocol": "http-basic", "username": user or None,
                            "password_length": len(pw)}
            body = http.get("body") or ""
            m = _FORM_PW.search(body)
            if m:
                u = _FORM_USER.search(body)
                return {"protocol": "http-form",
                        "username": unquote_plus(u.group(1)) if u else None,
                        "password_length": len(unquote_plus(m.group(1)))}
        if pkt.proto == "tcp" and pkt.payload:
            if pkt.dport in (21, 110):
                pm = _FTP_PASS.search(pkt.payload)
                if pm:
                    um = _FTP_USER.search(pkt.payload)
                    return {"protocol": "ftp" if pkt.dport == 21 else "pop3",
                            "username": um.group(1).decode("utf-8", "replace") if um else None,
                            "password_length": len(pm.group(1).decode("utf-8", "replace").rstrip())}
            elif pkt.dport == 143:
                im = _IMAP_LOGIN.search(pkt.payload)
                if im:
                    return {"protocol": "imap", "username": _unquote(im.group(1)),
                            "password_length": len(_unquote(im.group(2)))}
    except Exception:
        return None
    return None


# --------------------------------------------------------------------------- flows
@dataclass(slots=True)
class Flow:
    proto: str
    src: str
    sport: int | None
    dst: str
    dport: int | None
    first_ts: float
    last_ts: float
    first_frame: int
    packets_fwd: int = 0
    packets_rev: int = 0
    bytes_fwd: int = 0
    bytes_rev: int = 0
    tcp_flags: int = 0


class FlowTable:
    """Bidirectional flow aggregation with idle eviction and a hard size bound."""

    def __init__(self, idle_s: float = 300.0, max_flows: int = 200_000):
        self.idle_s = idle_s
        self.max_flows = max_flows
        self._flows: OrderedDict[tuple, Flow] = OrderedDict()

    @staticmethod
    def _key(pkt: Packet) -> tuple:
        a, b = (pkt.src, pkt.sport or 0), (pkt.dst, pkt.dport or 0)
        return (pkt.proto, a, b) if a <= b else (pkt.proto, b, a)

    def add(self, pkt: Packet) -> list[Flow]:
        """Account one packet; return the flows evicted by this call."""
        evicted: list[Flow] = []
        horizon = pkt.ts - self.idle_s
        while self._flows:
            oldest = next(iter(self._flows.values()))
            if oldest.last_ts < horizon:
                self._flows.popitem(last=False)
                evicted.append(oldest)
            else:
                break
        key = self._key(pkt)
        flow = self._flows.get(key)
        if flow is None:
            while len(self._flows) >= self.max_flows and self._flows:
                evicted.append(self._flows.popitem(last=False)[1])
            flow = Flow(pkt.proto, pkt.src, pkt.sport, pkt.dst, pkt.dport,
                        pkt.ts, pkt.ts, pkt.frame)
            self._flows[key] = flow
        else:
            self._flows.move_to_end(key)
        flow.last_ts = max(flow.last_ts, pkt.ts)
        if (pkt.src, pkt.sport) == (flow.src, flow.sport):
            flow.packets_fwd += 1
            flow.bytes_fwd += pkt.length
        else:
            flow.packets_rev += 1
            flow.bytes_rev += pkt.length
        flow.tcp_flags |= pkt.tcp_flags or 0
        return evicted

    def drain(self) -> list[Flow]:
        """Return and clear every remaining flow."""
        out = list(self._flows.values())
        self._flows.clear()
        return out
