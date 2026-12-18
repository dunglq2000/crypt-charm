"""Check a packet capture of the compose bridge (phase 3).

Standard library only: classic pcap (Ethernet, Linux SLL/SLL2, raw IP),
IPv4/IPv6, TCP reassembly per direction, and as much of the TLS record layer
as is needed to see which version a session negotiated.

Every TCP session gets one verdict:

``tls1.3``
    The server answered with a ServerHello selecting TLS 1.3, and from then on
    both sides sent only encrypted records (application data, alerts,
    change_cipher_spec).
``refused``
    The server sent no handshake at all: nothing, or alerts only. This is how a
    plaintext probe or a TLS 1.2 ClientHello ends. No data was exchanged.
``empty``
    No payload in either direction (port check, reset).
``violation``
    Anything else: the server spoke something that is not TLS, chose a version
    below 1.3, sent handshake messages in the clear after the ServerHello, or
    the capture lacks the start of the session.

The rule checked by ``test_capture.py``: every session that exchanged data is
``tls1.3``.
"""

from __future__ import annotations

import base64
import binascii
import socket
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276

TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10

TLS_CHANGE_CIPHER_SPEC, TLS_ALERT, TLS_HANDSHAKE, TLS_APPLICATION_DATA = 20, 21, 22, 23
HS_CLIENT_HELLO, HS_SERVER_HELLO = 1, 2
EXT_SUPPORTED_VERSIONS = 43
TLS13 = 0x0304
# RFC 8446 4.1.3: a HelloRetryRequest is a ServerHello with this random.
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

Endpoint = Tuple[str, int]


@dataclass
class Packet:
    src: str
    sport: int
    dst: str
    dport: int
    seq: int
    flags: int
    payload: bytes


@dataclass
class Capture:
    linktype: int
    packets: List[Packet]
    fragments: int = 0       # IP fragments seen (not reassembled: must be zero)
    skipped: int = 0         # frames that were not TCP over IP


# ------------------------------------------------------------------ pcap
def read_pcap(path) -> Capture:
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError("pcap file too short")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        raise ValueError("not a classic pcap file (pcapng is not supported)")
    linktype = struct.unpack(e + "I", data[20:24])[0] & 0x0FFFFFFF
    cap = Capture(linktype, [])
    off = 24
    while off + 16 <= len(data):
        incl = struct.unpack(e + "I", data[off + 8:off + 12])[0]
        frame = data[off + 16:off + 16 + incl]
        off += 16 + incl
        _parse_frame(cap, frame)
    return cap


def _parse_frame(cap: Capture, f: bytes) -> None:
    lt = cap.linktype
    if lt == LINKTYPE_ETHERNET:
        if len(f) < 14:
            cap.skipped += 1
            return
        ethertype, off = struct.unpack(">H", f[12:14])[0], 14
        while ethertype in (0x8100, 0x88A8) and len(f) >= off + 4:   # VLAN tags
            ethertype, off = struct.unpack(">H", f[off + 2:off + 4])[0], off + 4
    elif lt == LINKTYPE_LINUX_SLL:
        ethertype, off = struct.unpack(">H", f[14:16])[0], 16
    elif lt == LINKTYPE_LINUX_SLL2:
        ethertype, off = struct.unpack(">H", f[0:2])[0], 20
    elif lt == LINKTYPE_RAW:
        ethertype, off = (0x0800 if f[:1] and f[0] >> 4 == 4 else 0x86DD), 0
    else:
        raise ValueError(f"unsupported link type {lt}")
    _parse_ip(cap, ethertype, f[off:])


def _parse_ip(cap: Capture, ethertype: int, b: bytes) -> None:
    if ethertype == 0x0800 and len(b) >= 20:
        ihl = (b[0] & 0x0F) * 4
        total = struct.unpack(">H", b[2:4])[0] or len(b)   # 0 with TSO
        frag = struct.unpack(">H", b[6:8])[0]
        if frag & 0x3FFF:                                  # MF flag or offset
            cap.fragments += 1
            return
        proto, src, dst = b[9], socket.inet_ntop(socket.AF_INET, b[12:16]), socket.inet_ntop(socket.AF_INET, b[16:20])
        seg = b[ihl:total]
    elif ethertype == 0x86DD and len(b) >= 40:
        proto, plen = b[6], struct.unpack(">H", b[4:6])[0]
        src, dst = socket.inet_ntop(socket.AF_INET6, b[8:24]), socket.inet_ntop(socket.AF_INET6, b[24:40])
        seg = b[40:40 + plen]
    else:
        cap.skipped += 1
        return
    if proto != 6 or len(seg) < 20:
        cap.skipped += 1
        return
    sport, dport, seq = struct.unpack(">HHI", seg[:8])
    data_off = (seg[12] >> 4) * 4
    cap.packets.append(Packet(src, sport, dst, dport, seq, seg[13], seg[data_off:]))


# ------------------------------------------------------------------ TCP flows
@dataclass
class Flow:
    client: Endpoint
    server: Endpoint
    client_isn: Optional[int] = None
    server_isn: Optional[int] = None
    c2s: Dict[int, bytes] = field(default_factory=dict)
    s2c: Dict[int, bytes] = field(default_factory=dict)

    def stream(self, direction: str) -> Tuple[bytes, bool]:
        """Reassembled bytes of one direction and whether it has no gap."""
        segs = self.c2s if direction == "c2s" else self.s2c
        isn = self.client_isn if direction == "c2s" else self.server_isn
        if not segs:
            return b"", True
        base = (isn + 1) if isn is not None else min(segs)
        out, cursor, complete = bytearray(), 0, isn is not None
        for rel, data in sorted(((s - base) % 2**32, d) for s, d in segs.items()):
            if rel > cursor:
                complete = False
                break
            out += data[cursor - rel:]
            cursor = max(cursor, rel + len(data))
        return bytes(out), complete

    @property
    def payload_bytes(self) -> int:
        return sum(map(len, self.c2s.values())) + sum(map(len, self.s2c.values()))


def build_flows(packets: Iterable[Packet], server_ports: Iterable[int] = ()) -> List[Flow]:
    """Group packets into TCP connections; the SYN sender is the client."""
    server_ports = set(server_ports)
    by_key: Dict[frozenset, List[Packet]] = defaultdict(list)
    order: List[frozenset] = []
    for p in packets:
        key = frozenset([(p.src, p.sport), (p.dst, p.dport)])
        if key not in by_key:
            order.append(key)
        by_key[key].append(p)
    flows = []
    for key in order:
        pkts = by_key[key]
        syn = next((p for p in pkts if p.flags & TCP_SYN and not p.flags & TCP_ACK), None)
        if syn is not None:
            client = (syn.src, syn.sport)
        else:
            a, b = sorted(key)
            client = b if a[1] in server_ports or (b[1] not in server_ports and a[1] < b[1]) else a
        server = next(iter(key - {client})) if len(key) == 2 else client
        flow = Flow(client, server)
        for p in pkts:
            outbound = (p.src, p.sport) == client
            if p.flags & TCP_SYN:
                if outbound:
                    flow.client_isn = p.seq
                else:
                    flow.server_isn = p.seq
            if p.payload:
                segs = flow.c2s if outbound else flow.s2c
                if len(p.payload) > len(segs.get(p.seq, b"")):
                    segs[p.seq] = p.payload
        flows.append(flow)
    return flows


# ------------------------------------------------------------------ TLS
def tls_records(stream: bytes) -> Tuple[List[Tuple[int, int, bytes]], bytes]:
    """Split a byte stream into (type, legacy_version, body) records.

    Stops at the first bytes that are not a plausible TLS record header and
    returns them as the remainder (a truncated last record is also remainder).
    """
    records, off = [], 0
    while off + 5 <= len(stream):
        ctype, version, length = stream[off], struct.unpack(">H", stream[off + 1:off + 3])[0], \
            struct.unpack(">H", stream[off + 3:off + 5])[0]
        if ctype not in (20, 21, 22, 23) or version >> 8 != 3 or length > 2**14 + 256:
            break
        if off + 5 + length > len(stream):
            break
        records.append((ctype, version, stream[off + 5:off + 5 + length]))
        off += 5 + length
    return records, stream[off:]


def server_hello_version(body: bytes) -> Tuple[Optional[int], bool]:
    """(selected version, is HelloRetryRequest) of a ServerHello handshake message."""
    if len(body) < 4 or body[0] != HS_SERVER_HELLO:
        return None, False
    msg = body[4:4 + int.from_bytes(body[1:4], "big")]
    if len(msg) < 38:
        return None, False
    legacy, random = struct.unpack(">H", msg[:2])[0], msg[2:34]
    off = 34
    off += 1 + msg[off]                      # session id
    off += 2 + 1                             # cipher suite, compression
    if off + 2 > len(msg):
        return legacy, False                 # no extensions: TLS 1.2 or older
    end = off + 2 + struct.unpack(">H", msg[off:off + 2])[0]
    off += 2
    while off + 4 <= min(end, len(msg)):
        etype, elen = struct.unpack(">HH", msg[off:off + 4])
        if etype == EXT_SUPPORTED_VERSIONS and elen == 2:
            return struct.unpack(">H", msg[off + 4:off + 6])[0], random == HRR_RANDOM
        off += 4 + elen
    return legacy, False


@dataclass
class Session:
    flow: Flow
    verdict: str
    reason: str = ""
    app_records: int = 0

    @property
    def server_port(self) -> int:
        return self.flow.server[1]

    @property
    def client_ip(self) -> str:
        return self.flow.client[0]

    def __str__(self) -> str:
        c, s = self.flow.client, self.flow.server
        return f"{c[0]}:{c[1]} -> {s[0]}:{s[1]} {self.verdict} {self.reason}".rstrip()


def classify(flow: Flow) -> Session:
    c2s, c_complete = flow.stream("c2s")
    s2c, s_complete = flow.stream("s2c")
    if not c2s and not s2c:
        return Session(flow, "empty")
    s_recs, s_rest = tls_records(s2c)
    if not s_recs:
        if s2c:
            return Session(flow, "violation", "server sent bytes that are not TLS records")
        return Session(flow, "refused", "server sent nothing")
    if s_recs[0][0] == TLS_ALERT:
        if any(r[0] != TLS_ALERT for r in s_recs) or s_rest:
            return Session(flow, "violation", "server sent data after refusing")
        return Session(flow, "refused", "server sent alerts only")
    if flow.client_isn is None or flow.server_isn is None:
        return Session(flow, "violation", "capture lacks the start of the session")
    if s_recs[0][0] != TLS_HANDSHAKE:
        return Session(flow, "violation", f"server's first record has type {s_recs[0][0]}")

    version, hrr = server_hello_version(s_recs[0][2])
    if version != TLS13:
        return Session(flow, "violation",
                       "no ServerHello" if version is None else f"server selected version 0x{version:04x}")
    for i, (ctype, _, body) in enumerate(s_recs[1:], 1):
        if ctype == TLS_HANDSHAKE and hrr:
            version, hrr = server_hello_version(body)     # the real ServerHello after HRR
            if version != TLS13:
                return Session(flow, "violation", "second ServerHello is not TLS 1.3")
            continue
        if ctype not in (TLS_CHANGE_CIPHER_SPEC, TLS_ALERT, TLS_APPLICATION_DATA):
            return Session(flow, "violation", f"server record {i} has type {ctype} after ServerHello")
    if s_rest and s_complete:
        return Session(flow, "violation", "server sent non-TLS bytes after the handshake")

    c_recs, c_rest = tls_records(c2s)
    if not c_recs or c_recs[0][0] != TLS_HANDSHAKE or not c_recs[0][2][:1] == bytes([HS_CLIENT_HELLO]):
        return Session(flow, "violation", "client did not start with a ClientHello")
    for i, (ctype, _, body) in enumerate(c_recs[1:], 1):
        if ctype == TLS_HANDSHAKE and body[:1] == bytes([HS_CLIENT_HELLO]):
            continue                                       # second ClientHello after HRR
        if ctype not in (TLS_CHANGE_CIPHER_SPEC, TLS_ALERT, TLS_APPLICATION_DATA):
            return Session(flow, "violation", f"client record {i} has type {ctype} after ClientHello")
    if c_rest and c_complete:
        return Session(flow, "violation", "client sent non-TLS bytes")
    apps = sum(r[0] == TLS_APPLICATION_DATA for r in s_recs + c_recs)
    return Session(flow, "tls1.3", app_records=apps)


# ------------------------------------------------------------------ secrets
def encodings(secret: str) -> List[bytes]:
    """Ways a leaked string could appear on the wire: raw, UTF-16, hex, base64."""
    raw = secret.encode("utf-8")
    out = {raw, secret.encode("utf-16-le"), binascii.hexlify(raw), binascii.hexlify(raw).upper()}
    for pad in range(3):                     # base64 of the secret at any byte alignment
        for enc in (base64.b64encode, base64.urlsafe_b64encode):
            b64 = enc(b"\0" * pad + raw + b"\0\0")
            start = 4 * ((pad + 2) // 3)     # drop quanta touching the padding bytes
            stop = 4 * ((pad + len(raw)) // 3)
            if stop - start >= 8:
                out.add(b64[start:stop])
    return sorted(out)


def find_secrets(capture: Capture, flows: List[Flow], secrets: Dict[str, str]) -> List[str]:
    """Names of secrets found in any packet payload or reassembled stream."""
    hay = [p.payload for p in capture.packets if p.payload]
    for f in flows:
        hay += [f.stream("c2s")[0], f.stream("s2c")[0]]
    found = []
    for name, value in secrets.items():
        if value and any(e in h for e in encodings(value) for h in hay):
            found.append(name)
    return found


def streams_containing(flows: List[Flow], needle: bytes) -> List[Flow]:
    return [f for f in flows if needle in f.stream("c2s")[0] or needle in f.stream("s2c")[0]]


@dataclass
class Report:
    capture: Capture
    flows: List[Flow]
    sessions: List[Session]

    def by_verdict(self, verdict: str) -> List[Session]:
        return [s for s in self.sessions if s.verdict == verdict]


def analyze(path, server_ports: Iterable[int] = ()) -> Report:
    cap = read_pcap(path)
    flows = build_flows(cap.packets, server_ports)
    return Report(cap, flows, [classify(f) for f in flows])


def iter_violations(report: Report) -> Iterator[str]:
    for s in report.by_verdict("violation"):
        yield str(s)
