"""Packet captures (pcap / pcapng) -> flow, DNS, HTTP and TLS rows plus network detections.

One streaming pass over the capture (``dfir.parsers.pcap_decode``): every packet is decoded,
accounted in a bounded flow table and handed to the DNS / HTTP / TLS / credential extractors.
Event rows are written to ``rows.jsonl`` as they are produced and flushed at least every
``_FLUSH_S`` seconds, so a step killed on timeout keeps them. Flow rows are written when the
flow table evicts a flow (idle or full) and for every remaining flow at the end of the capture;
flows still in the table when the step is killed are lost, and so are the beacon detections,
which are computed from the flow start times after the last packet.

Detections (``kind: detection``, nested event with artifact ``pcap.detection``):
``pcap.dns_rare_tld`` (once per distinct query name), ``pcap.beacon`` (regular connections per
(src, dst, dst port, proto)) and ``pcap.cleartext_credentials`` (the password itself is never
written, only its length).

Limitations: a pcapng file with several interfaces is decoded with the first interface's link
type. Non-IP frames (ARP, STP, ...) are skipped and counted, not treated as decode failures.
``dpkt`` is only imported inside ``pcap_decode``'s functions (every step process imports every
parser module).
"""
from __future__ import annotations

import importlib.metadata
import json
import re
import statistics
import time
from datetime import datetime, timezone

from dfir.activity import declare_file
from dfir.intake.manifest import EvidenceItem
from dfir.parsers import pcap_decode as pd
from dfir.pipeline.base import StepContext, StepOutput, register

RARE_TLDS: frozenset[str] = frozenset({
    "top", "xyz", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "icu", "cyou", "buzz",
    "monster", "rest", "su", "work", "party", "loan", "gdn",
})
BEACON_MIN_CONNECTIONS = 8
BEACON_MIN_INTERVAL_S = 5.0
BEACON_MAX_JITTER = 0.1

_FLUSH_S = 1.0  # rows reach the file at least this often (kept if the step is killed on timeout)
_BEACON_MAX_STARTS = 10_000  # flow start times kept per (src, dst, dport, proto)
_BEACON_MAX_PAIRS = 100_000
_MAX_RARE_NAMES = 100_000  # distinct rare-TLD names remembered for the once-per-name rule
_MAX_USERS = 100_000  # last FTP/POP3 USER per flow, for a PASS sent in a later packet
_USER_RE = re.compile(rb"^USER[ \t]+(\S+)", re.I | re.M)
_TCP_FLAG_NAMES = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")
_VLAN_TYPES = (0x8100, 0x88A8, 0x9100)

_RULES = {
    "pcap.dns_rare_tld": ("DNS query to a rarely used TLD", "low", ["T1071.004"]),
    "pcap.beacon": ("Beacon-like regular connections", "medium", ["T1071"]),
    "pcap.cleartext_credentials": ("Cleartext credentials on the wire", "medium", ["T1552"]),
}


def _version() -> str:
    try:
        return importlib.metadata.version("dpkt")
    except Exception:
        return ""


def _iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _ep(ip: str, port: int | None) -> str:
    """``ip:port`` (``[ip6]:port``), or the bare address when there is no port."""
    if port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _flags(v: int | None) -> str | None:
    if v is None:
        return None
    return ",".join(n for i, n in enumerate(_TCP_FLAG_NAMES) if v & (1 << i)) or "none"


def _key(proto: str, a: str, ap: int | None, b: str, bp: int | None) -> tuple:
    """Direction-free flow key, the same as ``FlowTable``'s."""
    x, y = (a, ap or 0), (b, bp or 0)
    return (proto, x, y) if x <= y else (proto, y, x)


def _non_ip(linktype: int, buf: bytes) -> bool:
    """True when the link layer says the frame does not carry IPv4/IPv6 (ARP, STP, LLDP, ...)."""
    if linktype == 1:
        off = 12
        while len(buf) >= off + 2:
            et = int.from_bytes(buf[off:off + 2], "big")
            if et in _VLAN_TYPES:
                off += 4
                continue
            return et not in (0x0800, 0x86DD)
        return False
    if linktype == 113:
        return len(buf) >= 16 and buf[14:16] not in (b"\x08\x00", b"\x86\xdd")
    return False


class _Parse:
    """State of one pass: row writer, flow table, detection memories, counters."""

    def __init__(self, out, item: EvidenceItem, host: str, linktype: int):
        self.out = out
        self.eid = item.evidence_id
        self.host = host
        self.source_file = item.path.name
        self.linktype = linktype
        self.rows = 0
        self.packets = 0
        self.flows_out = 0
        self.bad = 0
        self.first_error: BaseException | None = None
        self.non_ip = 0
        self.last_flush = time.monotonic()
        self.table = pd.FlowTable()
        self.rare_seen: set[str] = set()
        self.users: dict[tuple, str] = {}
        self.beacons: dict[tuple, list[tuple[float, int]]] = {}
        self.beacon_pairs_full = False

    # ------------------------------------------------------------------ rows
    def _write(self, row: dict) -> None:
        line = json.dumps(row, ensure_ascii=True) + "\n"
        self.out.write(line)
        self.rows += 1
        if time.monotonic() - self.last_flush >= _FLUSH_S:
            self.out.flush()
            self.last_flush = time.monotonic()

    def _event(self, artifact: str, event_type: str, ts: float | None, frame: int,
               src: str | None, dst: str | None, obj: str | None, action: str | None,
               message: str, extra: dict) -> dict:
        return {
            "kind": "event",
            "ts_utc": _iso(ts),
            "ts_source_tz": "UTC",
            "host": self.host,
            "artifact": artifact,
            "event_type": event_type,
            "user": None,
            "process": None,
            "pid": None,
            "parent_process": None,
            "src_ip": src,
            "dst_ip": dst,
            "object_path": obj,
            "action": action,
            "message": message,
            "extra": extra,
            "raw_ref": f"{self.eid}:pcap:frame#{frame}",
            "source_file": self.source_file,
        }

    def _detect(self, rule_id: str, ts: float | None, frame: int, src: str | None,
                dst: str | None, obj: str | None, action: str | None, message: str,
                extra: dict) -> None:
        name, severity, mitre = _RULES[rule_id]
        ev = self._event("pcap.detection", rule_id, ts, frame, src, dst, obj, action,
                         message, extra)
        ev.pop("kind")
        self._write({"kind": "detection", "rule_id": rule_id, "rule_name": name,
                     "severity": severity, "mitre": list(mitre), "event": ev})

    @staticmethod
    def _ports(pkt: pd.Packet) -> dict:
        return {"src_port": pkt.sport, "dst_port": pkt.dport, "proto": pkt.proto}

    # ------------------------------------------------------------------ packets
    def packet(self, frame: int, ts: float, buf: bytes) -> None:
        self.packets += 1
        try:
            self._packet(frame, ts, buf)
        except Exception as e:  # one bad packet must not cost the rest of the capture
            self.bad += 1
            self.first_error = self.first_error or e

    def _packet(self, frame: int, ts: float, buf: bytes) -> None:
        ip = pd.decode_ip(self.linktype, buf)
        pkt = pd.to_packet(frame, ts, ip) if ip is not None else None
        if pkt is None:
            if _non_ip(self.linktype, buf):
                self.non_ip += 1
            else:
                self.bad += 1
            return
        for flow in self.table.add(pkt):
            self.flow(flow)
        payload = pkt.payload
        if not payload:
            return
        if pkt.proto == "udp" and 53 in (pkt.sport, pkt.dport):
            self._dns(pkt, pd.parse_dns(payload))
        elif pkt.proto == "tcp":
            if 53 in (pkt.sport, pkt.dport) and len(payload) > 2:
                self._dns(pkt, pd.parse_dns(payload[2:]))  # DNS over TCP: 2-byte length prefix
            http = pd.parse_http_request(payload)
            url = None
            if http:
                url = self._http(pkt, http)
            elif payload[0] == 0x16:
                self._tls(pkt, pd.parse_tls_sni(payload))
            self._credentials(pkt, http, url)

    def _dns(self, pkt: pd.Packet, d: dict | None) -> None:
        if not d:
            return
        qname, qtype = d["qname"], d["qtype"]
        if d["qr"] == "query":
            msg = f"dns query {qtype} {qname}"
        else:
            data = ", ".join(str(a.get("data")) for a in d["answers"] if a.get("data"))
            msg = f"dns response {qtype} {qname}" + (f" -> {data}" if data else "")
            if d["rcode"]:
                msg += f" rcode={d['rcode']}"
        extra = {**self._ports(pkt), "id": d["id"], "rcode": d["rcode"], "answers": d["answers"]}
        self._write(self._event("pcap.dns", f"dns.{d['qr']}", pkt.ts, pkt.frame, pkt.src,
                                pkt.dst, qname, qtype, msg, extra))
        name = qname.rstrip(".").lower()
        tld = name.rsplit(".", 1)[-1]
        if tld in RARE_TLDS and name not in self.rare_seen:
            if len(self.rare_seen) < _MAX_RARE_NAMES:
                self.rare_seen.add(name)
            self._detect("pcap.dns_rare_tld", pkt.ts, pkt.frame, pkt.src, pkt.dst, qname, qtype,
                         f"dns {d['qr']} for {qname}: rarely used TLD .{tld}",
                         {**self._ports(pkt), "qname": qname, "tld": tld})

    def _http(self, pkt: pd.Packet, http: dict) -> str:
        method, uri, host, ua = http["method"], http["uri"], http.get("host"), http.get("user_agent")
        if method == "CONNECT" or uri.lower().startswith(("http://", "https://")):
            url = uri  # proxy request: the target is in the request line
        else:
            authority = host or (_ep(pkt.dst, pkt.dport) if pkt.dport != 80 else
                                 (f"[{pkt.dst}]" if ":" in pkt.dst else pkt.dst))
            url = f"http://{authority}{uri}"
        msg = f"http {method} {url}" + (f" UA={ua}" if ua else "")
        extra = {**self._ports(pkt), "host": host, "uri": uri, "user_agent": ua}
        self._write(self._event("pcap.http", "http.request", pkt.ts, pkt.frame, pkt.src, pkt.dst,
                                url, method, msg, extra))
        return url

    def _tls(self, pkt: pd.Packet, tls: dict | None) -> None:
        if not tls:
            return
        sni = tls.get("sni")
        extra = {**self._ports(pkt), "sni": sni}
        self._write(self._event("pcap.tls", "tls.client_hello", pkt.ts, pkt.frame, pkt.src,
                                pkt.dst, sni, tls.get("version"),
                                f"tls client hello sni={sni or '-'}", extra))

    def _credentials(self, pkt: pd.Packet, http: dict | None, url: str | None) -> None:
        key = None
        if pkt.dport in (21, 110):
            key = _key(pkt.proto, pkt.src, pkt.sport, pkt.dst, pkt.dport)
            m = _USER_RE.search(pkt.payload)
            if m:
                self.users.pop(key, None)
                if len(self.users) >= _MAX_USERS:
                    self.users.pop(next(iter(self.users)))
                self.users[key] = m.group(1).decode("utf-8", "replace")
        cred = pd.find_credentials(pkt, http)
        if not cred:
            return
        user = cred.get("username")
        if user is None and key is not None and cred.get("protocol") in ("ftp", "pop3"):
            user = self.users.get(key)  # USER came in an earlier packet of the same flow
        proto, n = cred.get("protocol"), cred.get("password_length")
        extra = {**self._ports(pkt), "protocol": proto, "username": user, "password_length": n}
        self._detect("pcap.cleartext_credentials", pkt.ts, pkt.frame, pkt.src, pkt.dst, url,
                     proto, f"cleartext credentials {proto} {_ep(pkt.src, pkt.sport)} -> "
                     f"{_ep(pkt.dst, pkt.dport)} user={user or '-'} password_length={n}", extra)

    # ------------------------------------------------------------------ flows
    def flow(self, f: pd.Flow) -> None:
        try:
            self._flow(f)
        except Exception as e:
            self.bad += 1
            self.first_error = self.first_error or e

    def _flow(self, f: pd.Flow) -> None:
        self.flows_out += 1
        self.users.pop(_key(f.proto, f.src, f.sport, f.dst, f.dport), None)
        self._beacon_add(f)
        packets, nbytes = f.packets_fwd + f.packets_rev, f.bytes_fwd + f.bytes_rev
        extra = {
            "src_port": f.sport, "dst_port": f.dport, "proto": f.proto,
            "packets_fwd": f.packets_fwd, "packets_rev": f.packets_rev,
            "bytes_fwd": f.bytes_fwd, "bytes_rev": f.bytes_rev,
            "first_seen": _iso(f.first_ts), "last_seen": _iso(f.last_ts),
            "duration_s": round(f.last_ts - f.first_ts, 6),
            "tcp_flags": _flags(f.tcp_flags) if f.proto == "tcp" else None,
        }
        msg = (f"flow {f.proto} {_ep(f.src, f.sport)} -> {_ep(f.dst, f.dport)} "
               f"packets={packets} bytes={nbytes}")
        self._write(self._event("pcap.flow", "pcap.flow", f.first_ts, f.first_frame, f.src, f.dst,
                                None, f.proto, msg, extra))

    def _beacon_add(self, f: pd.Flow) -> None:
        pair = (f.src, f.dst, f.dport, f.proto)
        starts = self.beacons.get(pair)
        if starts is None:
            if len(self.beacons) >= _BEACON_MAX_PAIRS:
                self.beacon_pairs_full = True
                return
            starts = self.beacons[pair] = []
        if len(starts) < _BEACON_MAX_STARTS:
            starts.append((f.first_ts, f.first_frame))

    def finish(self) -> None:
        """Write the flows still in the table, then the beacon detections."""
        for f in self.table.drain():
            self.flow(f)
        for (src, dst, dport, proto), starts in self.beacons.items():
            try:
                self._beacon(src, dst, dport, proto, starts)
            except Exception as e:
                self.bad += 1
                self.first_error = self.first_error or e
        self.out.flush()

    def _beacon(self, src, dst, dport, proto, starts) -> None:
        if len(starts) < BEACON_MIN_CONNECTIONS:
            return
        starts.sort()
        times = [t for t, _ in starts]
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = sum(gaps) / len(gaps)
        if mean < BEACON_MIN_INTERVAL_S:
            return
        jitter = statistics.pstdev(gaps) / mean
        if jitter > BEACON_MAX_JITTER:
            return
        extra = {"src_port": None, "dst_port": dport, "proto": proto, "count": len(starts),
                 "mean_interval_s": round(mean, 3), "jitter": round(jitter, 4)}
        self._detect("pcap.beacon", times[0], starts[0][1], src, dst, None, proto,
                     f"beacon-like {proto} {src} -> {_ep(dst, dport)} count={len(starts)} "
                     f"mean_interval_s={mean:.1f} jitter={jitter:.3f}", extra)


@register
class PcapParse:
    """A packet capture -> flow / DNS / HTTP / TLS rows and network detections (dpkt)."""

    name = "pcap_parse"

    def describe(self, item: EvidenceItem, ctx: StepContext | None) -> dict:
        """Tool, version and command, known before the step runs (recorded on a timeout kill)."""
        return {"tool": "dpkt", "tool_version": _version(),
                "command": ["dpkt", "pcap_parse", str(item.path)]}

    def run(self, item: EvidenceItem, ctx: StepContext) -> StepOutput:
        info = self.describe(item, ctx)
        tool, version, command = info["tool"], info["tool_version"], info["command"]
        host = item.host or item.label or item.evidence_id

        def failed(note: str) -> StepOutput:
            return StepOutput("failed", None, {"host": host, "packets": 0, "flows": 0}, [note],
                              tool=tool, tool_version=version, command=command)

        try:
            lt = pd.linktype(item.path)
        except pd.LinkTypeError as e:
            return failed(f"{e}: the capture cannot be decoded (supported link types: "
                          f"{', '.join(str(x) for x in sorted(pd.SUPPORTED_LINKTYPES))})")
        except Exception as e:  # unreadable, not a capture, header cut off
            return failed(f"could not read capture {item.path.name}: {e}")

        ctx.work_dir.mkdir(parents=True, exist_ok=True)
        rows_file = ctx.work_dir / "rows.jsonl"
        notes: list[str] = []
        partial = False
        with rows_file.open("w", encoding="utf-8", newline="\n") as out:
            st = _Parse(out, item, host, lt)
            try:
                for frame, ts, buf in pd.iter_packets(item.path):
                    st.packet(frame, ts, buf)
            except pd.TruncatedCapture as e:
                partial = True
                notes.append(f"capture truncated after {e.frames_read} packets: "
                             f"rows up to there are kept")
            except Exception as e:  # e.g. a read error mid-file
                partial = True
                notes.append(f"capture unreadable after {st.packets} packets ({e}): "
                             f"rows up to there are kept")
            st.finish()

        if st.bad:
            partial = True
            note = f"{st.bad} packet(s) could not be decoded"
            if st.first_error is not None:
                note += f" (first error: {type(st.first_error).__name__}: {st.first_error})"
            notes.append(note)
        if st.non_ip:
            notes.append(f"{st.non_ip} non-IP frame(s) skipped (ARP, STP and other "
                         f"link-layer traffic)")
        if st.beacon_pairs_full:
            notes.append(f"beacon check limited to the first {_BEACON_MAX_PAIRS} "
                         f"(src, dst, port, proto) pairs")
        if st.packets == 0 and not partial:
            notes.append("capture contains no packets")
        return StepOutput("partial" if partial else "done", rows_file,
                          {"host": host, "packets": st.packets, "flows": st.flows_out}, notes,
                          tool=tool, tool_version=version, command=command,
                          outputs=[declare_file(rows_file, "jsonl", rows=st.rows)])
