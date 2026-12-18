"""The pcap / TLS checker used by the compose capture test, on synthetic captures."""

import base64
import socket
import struct

import pytest

from tests.compose import capture

CLIENT, SERVER = ("172.29.231.250", 40000), ("172.29.231.3", 7200)


# ------------------------------------------------------------------ builders
def _tcp_frame(src, dst, seq, flags, payload=b""):
    tcp = struct.pack(">HHIIBBHHH", src[1], dst[1], seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0,
                     socket.inet_aton(src[0]), socket.inet_aton(dst[0])) + tcp
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip


def _pcap(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, capture.LINKTYPE_ETHERNET)
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", i, 0, len(f), len(f)) + f
    return out


class Conn:
    """A TCP connection that records frames as both sides send."""

    def __init__(self, client=CLIENT, server=SERVER, handshake=True):
        self.client, self.server, self.frames = client, server, []
        self.seq = {client: 1000, server: 5000}
        if handshake:
            self.frames.append(_tcp_frame(client, server, 1000, capture.TCP_SYN))
            self.frames.append(_tcp_frame(server, client, 5000, capture.TCP_SYN | capture.TCP_ACK))
            self.seq = {client: 1001, server: 5001}

    def send(self, side, data, seq=None):
        src, dst = (self.client, self.server) if side == "c" else (self.server, self.client)
        self.frames.append(_tcp_frame(src, dst, self.seq[src] if seq is None else seq, capture.TCP_ACK, data))
        if seq is None:
            self.seq[src] += len(data)


def _record(ctype, body, version=0x0303):
    return struct.pack(">BHH", ctype, version, len(body)) + body


def _hs(msg_type, msg):
    return bytes([msg_type]) + len(msg).to_bytes(3, "big") + msg


def client_hello():
    return _record(22, _hs(1, b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01\x01\x00"), 0x0301)


def server_hello(version=capture.TLS13, random=b"\x22" * 32):
    ext = b""
    if version == capture.TLS13:
        ext = struct.pack(">HHH", capture.EXT_SUPPORTED_VERSIONS, 2, version)
    msg = b"\x03\x03" + random + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack(">H", len(ext)) + ext
    return _record(22, _hs(2, msg))


def app(data=b"\xaa" * 40):
    return _record(23, data)


def tls13_session(conn, payload=b"\xaa" * 40):
    conn.send("c", client_hello())
    conn.send("s", server_hello() + _record(20, b"\x01") + app())
    conn.send("c", _record(20, b"\x01") + app(payload))
    conn.send("s", app())


def analyze(tmp_path, *conns):
    path = tmp_path / "t.pcap"
    path.write_bytes(_pcap([f for c in conns for f in c.frames]))
    return capture.analyze(path, server_ports=[SERVER[1]])


# ------------------------------------------------------------------ tests
def test_tls13_session(tmp_path):
    c = Conn()
    tls13_session(c)
    (s,) = analyze(tmp_path, c).sessions
    assert s.verdict == "tls1.3" and s.app_records == 3
    assert s.flow.client == CLIENT and s.flow.server == SERVER


def test_tls12_session_is_a_violation(tmp_path):
    c = Conn()
    c.send("c", client_hello())
    c.send("s", server_hello(version=0x0303) + _record(22, _hs(11, b"cert")))
    c.send("c", app())
    (s,) = analyze(tmp_path, c).sessions
    assert s.verdict == "violation" and "0x0303" in s.reason


def test_plaintext_exchange_is_a_violation(tmp_path):
    c = Conn()
    c.send("c", b"GET /secret HTTP/1.1\r\n\r\n")
    c.send("s", b"HTTP/1.1 200 OK\r\n\r\nhello")
    (s,) = analyze(tmp_path, c).sessions
    assert s.verdict == "violation" and "not TLS" in s.reason


def test_cleartext_handshake_after_server_hello_is_a_violation(tmp_path):
    c = Conn()
    c.send("c", client_hello())
    c.send("s", server_hello() + _record(22, _hs(11, b"certificate in the clear")))
    (s,) = analyze(tmp_path, c).sessions
    assert s.verdict == "violation" and "type 22" in s.reason


def test_hello_retry_request_then_tls13(tmp_path):
    c = Conn()
    c.send("c", client_hello())
    c.send("s", server_hello(random=capture.HRR_RANDOM))
    c.send("c", _record(20, b"\x01") + client_hello())
    c.send("s", server_hello() + app())
    c.send("c", app())
    assert analyze(tmp_path, c).sessions[0].verdict == "tls1.3"


def test_refused_probe_and_alert(tmp_path):
    probe = Conn(client=("172.29.231.250", 40001))
    probe.send("c", b"GET /PROBE HTTP/1.1\r\n\r\n")
    old = Conn(client=("172.29.231.250", 40002))
    old.send("c", client_hello())
    old.send("s", _record(21, b"\x02\x46", 0x0303))               # protocol_version alert
    silent = Conn(client=("172.29.231.250", 40003))
    report = analyze(tmp_path, probe, old, silent)
    assert [s.verdict for s in report.sessions] == ["refused", "refused", "empty"]
    assert capture.streams_containing(report.flows, b"PROBE")[0].client[1] == 40001


def test_server_data_after_alert_is_a_violation(tmp_path):
    c = Conn()
    c.send("c", b"hello")
    c.send("s", _record(21, b"\x02\x46") + b"plaintext reply")
    assert analyze(tmp_path, c).sessions[0].verdict == "violation"


def test_missing_start_of_session_is_a_violation(tmp_path):
    c = Conn(handshake=False)
    c.send("s", server_hello() + app())
    c.send("c", app())
    assert analyze(tmp_path, c).sessions[0].verdict == "violation"


def test_reassembly_handles_reordering_duplicates_and_overlap(tmp_path):
    c = Conn()
    hello = client_hello()
    c.send("c", hello[10:], seq=1001 + 10)            # second half first
    c.send("c", hello[:12], seq=1001)                 # overlaps by two bytes
    c.send("c", hello[:12], seq=1001)                 # retransmission
    c.seq[CLIENT] += len(hello)
    c.send("s", server_hello() + app())
    c.send("c", app())
    report = analyze(tmp_path, c)
    assert report.flows[0].stream("c2s")[0].startswith(hello)
    assert report.sessions[0].verdict == "tls1.3"


def test_gap_does_not_hide_raw_bytes(tmp_path):
    c = Conn()
    c.send("c", b"xxCANARY-123456xx", seq=1001 + 500)  # nothing before it was captured
    report = analyze(tmp_path, c)
    assert report.flows[0].stream("c2s") == (b"", False)
    assert capture.find_secrets(report.capture, report.flows, {"canary": "CANARY-123456"}) == ["canary"]


def test_secret_split_across_segments_is_found(tmp_path):
    c = Conn()
    c.send("c", b"....CANARY-")
    c.send("c", b"abcdef....")
    report = analyze(tmp_path, c)
    assert capture.find_secrets(report.capture, report.flows, {"canary": "CANARY-abcdef", "other": "zzzzzzzz"}) \
        == ["canary"]


@pytest.mark.parametrize("pad", [0, 1, 2])
def test_secret_found_in_base64_hex_and_utf16(pad):
    secret = "CANARY-Ng0c-3x8"
    raw = secret.encode()
    blobs = [base64.b64encode(b"x" * pad + raw + b"tail"), raw.hex().encode(), secret.encode("utf-16-le")]
    encs = capture.encodings(secret)
    for blob in blobs:
        assert any(e in blob for e in encs), blob


def test_tls_ciphertext_does_not_match_secret(tmp_path):
    c = Conn()
    tls13_session(c, payload=b"\x9f\x13" * 30)
    report = analyze(tmp_path, c)
    assert capture.find_secrets(report.capture, report.flows, {"canary": "CANARY-abcdef"}) == []


def test_ip_fragments_are_counted(tmp_path):
    frame = bytearray(_tcp_frame(CLIENT, SERVER, 1, capture.TCP_ACK, b"x"))
    frame[14 + 6:14 + 8] = struct.pack(">H", 0x2000)      # More Fragments
    path = tmp_path / "f.pcap"
    path.write_bytes(_pcap([bytes(frame)]))
    assert capture.read_pcap(path).fragments == 1


def test_rejects_pcapng(tmp_path):
    path = tmp_path / "x.pcapng"
    path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\0" * 40)
    with pytest.raises(ValueError):
        capture.read_pcap(path)
