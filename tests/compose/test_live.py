"""Phase 3, step 1: the running compose stack, seen from the tester container.

Order matters (pytest runs a file top to bottom): the plaintext probes and the
web flow put traffic on the wire that test_capture.py later looks for.
"""

import json
import os
import socket
import sqlite3
import ssl

import pytest

from cryptcharm import net

from .conftest import SERVICE_PORTS, STATE, files_under, table_rows

ALL_PORTS = [*SERVICE_PORTS, "data-owner-web", "data-user-web"]


def _context(tester, svc):
    if SERVICE_PORTS.get(svc):
        return net.client_context(str(tester.ca_file), str(tester.cert_file), str(tester.key_file))
    return net.client_context(str(tester.ca_file))


# --------------------------------------------------------------- TLS on every port
@pytest.mark.parametrize("svc", ALL_PORTS)
def test_port_negotiates_tls13_with_service_certificate(tester, endpoints, svc):
    ep = endpoints[svc]
    with socket.create_connection((ep.host, ep.port), timeout=30) as raw, \
            _context(tester, svc).wrap_socket(raw, server_hostname=ep.name) as t:
        assert t.version() == "TLSv1.3"
        sans = [v for k, v in t.getpeercert()["subjectAltName"] if k == "DNS"]
        assert ep.name in sans


@pytest.mark.parametrize("svc", ALL_PORTS)
def test_port_rejects_tls12(tester, endpoints, svc):
    ep = endpoints[svc]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(str(tester.ca_file))
    if SERVICE_PORTS.get(svc):
        ctx.load_cert_chain(str(tester.cert_file), str(tester.key_file))
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        with socket.create_connection((ep.host, ep.port), timeout=30) as raw, \
                ctx.wrap_socket(raw, server_hostname=ep.name):
            pass


@pytest.mark.parametrize("svc", ALL_PORTS)
def test_port_ignores_plaintext_probe(endpoints, svc):
    """Positive control for the capture: this marker must be visible on the wire."""
    ep = endpoints[svc]
    marker = os.environ["PROBE_MARKER"].encode()
    framed = b'{"op":"get_gpp","params":{"probe":"' + marker + b'"}}'
    probes = [len(framed).to_bytes(4, "big") + framed,
              b"GET /" + marker + b" HTTP/1.1\r\nHost: " + ep.name.encode() + b"\r\n\r\n"]
    for probe in probes:
        with socket.create_connection((ep.host, ep.port), timeout=10) as s:
            s.sendall(probe)
            try:
                data = s.recv(4096)
            except (ConnectionResetError, socket.timeout):
                data = b""
        assert b'"ok"' not in data and b"HTTP/" not in data


@pytest.mark.parametrize("svc", [s for s, mtls in SERVICE_PORTS.items() if mtls])
def test_service_port_requires_client_certificate(tester, endpoints, svc):
    ep = endpoints[svc]
    client = net.Client(ep.host, ep.port, net.client_context(str(tester.ca_file)), server_name=ep.name)
    with pytest.raises((ssl.SSLError, ConnectionError, EOFError, OSError)):
        client.call("get_gpp")


# --------------------------------------------------------------- authorization
@pytest.mark.parametrize("target, op, params", [
    ("cert-auth", "register_user", {"username": "eve"}),
    ("attr-auth", "public_authority", {}),
    ("attr-auth", "add_user", {"username": "eve", "record": {}}),
    ("attr-auth", "issue_keys", {"username": "admin"}),
    ("attr-auth", "get_updates", {"username": "admin", "versions": {}}),
    ("attr-auth", "revoke", {"username": "admin", "attribute": "PROV5"}),
    ("cloud", "list_tables", {}),
    ("cloud", "get_table", {"table": "Bank"}),
    ("cloud", "put_table", {"table": "Bank", "columns": [], "policy": "CEO", "rows": []}),
    ("cloud", "apply_ct_update", {"cloud_key": {}}),
    ("log-node", "log", {"event": "forged", "fields": {}}),
])
def test_enrolled_stranger_is_refused(tester, endpoints, target, op, params):
    """A valid certificate is not enough: every handler checks who is calling."""
    with pytest.raises(net.RemoteError, match="not allowed"):
        tester.client(endpoints[target]).call(op, **params)


# --------------------------------------------------------------- web flow
def test_wrong_password_is_refused(web, passwords):
    with pytest.raises(AssertionError):
        web("data-user", "admin", "not-the-password")


def test_owner_encrypts_bank_with_canary(web, passwords):
    owner = web("data-owner", "admin", passwords[("data-owner", "admin")])
    status, _, text = owner.request("/", {"table": "Bank"})
    assert status == 200 and "Đã mã hóa và tải lên 53 dòng của bảng Bank" in text


@pytest.mark.parametrize("username, readable", [("admin", True), ("manager", True), ("user", False)])
def test_data_user_view(web, passwords, canary, username, readable):
    w = web("data-user", username, passwords[("data-user", username)])
    status, _, text = w.request("/table/Bank")
    assert status == 200
    n_ok, n_denied = table_rows(text)
    if readable:
        assert canary in text and n_ok == 50 and n_denied == 0
    else:
        assert canary not in text and n_ok == 0 and n_denied == 50


# --------------------------------------------------------------- state at rest
def test_canary_is_in_the_source_db():
    """Positive control: the bytes the other checks look for do exist."""
    canary = os.environ["CANARY"].encode()
    assert any(canary in p.read_bytes() for p in files_under(STATE / "data-owner"))


@pytest.mark.parametrize("service", ["cloud", "attr-auth", "log-node"])
def test_no_plaintext_at_rest(service):
    canary = os.environ["CANARY"].encode()
    files = files_under(STATE / service)
    assert files
    assert [str(p) for p in files if canary in p.read_bytes()] == []


def test_cloud_stores_one_encrypted_row_per_source_row():
    (db,) = [p for p in files_under(STATE / "cloud") if p.suffix in (".db", ".sqlite", ".sqlite3")]
    con = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True)
    try:
        n = con.execute("SELECT COUNT(*) FROM enc_rows WHERE table_name = 'Bank'").fetchone()[0]
    finally:
        con.close()
    assert n == 53


def test_log_records_verified_peers():
    lines = [json.loads(l) for l in (STATE / "log-node" / "events.jsonl").read_text().splitlines()]
    assert {"cert-auth", "attr-auth", "cloud", "data-owner", "data-user"} <= {l["peer"] for l in lines}
    assert any(l["event"] == "table_stored" and l["peer"] == "cloud" for l in lines)
    assert all(l["peer"] != "tester" for l in lines)
