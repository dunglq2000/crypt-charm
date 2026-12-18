import socket
import ssl
import struct

import pytest

from cryptcharm import net

from ..pki_fixtures import ServicePKI


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    return ServicePKI.create(tmp_path_factory.mktemp("pki"))


@pytest.fixture(scope="module")
def other_pki(tmp_path_factory):
    return ServicePKI.create(tmp_path_factory.mktemp("other"), name="evil CA")


def _handlers():
    def whoami(req):
        return {"peer": req.peer}

    def admin_only(req):
        net.require_peer(req, "attr-auth")
        return "ok"

    def boom(req):
        raise RuntimeError("secret internal detail")

    return {"whoami": whoami, "echo": lambda r: r.params, "admin_only": admin_only, "boom": boom}


@pytest.fixture(scope="module")
def mtls_server(pki):
    cert, key = pki.issue("attr-auth")
    srv = net.Server("127.0.0.1", 0, net.server_context(cert, key, str(pki.ca_file)), _handlers(), "aa").start()
    yield srv
    srv.stop()


def _client(pki, server, name="data-user", server_name="attr-auth"):
    cert, key = pki.issue(name)
    return net.Client("127.0.0.1", server.port, net.client_context(str(pki.ca_file), cert, key), server_name)


# --------------------------------------------------------------- happy path
def test_call_reports_verified_peer(pki, mtls_server):
    assert _client(pki, mtls_server).call("whoami") == {"peer": "data-user"}


def test_unicode_and_nested_params(pki, mtls_server):
    payload = {"name": "Nguyễn Văn A", "nested": [1, {"x": None}]}
    assert _client(pki, mtls_server).call("echo", **payload) == payload


def test_negotiated_version_is_tls13(pki, mtls_server):
    cert, key = pki.issue("data-user")
    ctx = net.client_context(str(pki.ca_file), cert, key)
    with socket.create_connection(("127.0.0.1", mtls_server.port)) as raw:
        with ctx.wrap_socket(raw, server_hostname="attr-auth") as tls:
            assert tls.version() == "TLSv1.3"


def test_contexts_pin_tls13(pki):
    cert, key = pki.issue("attr-auth")
    for ctx in (net.server_context(cert, key, str(pki.ca_file)), net.client_context(str(pki.ca_file))):
        assert ctx.minimum_version == ctx.maximum_version == ssl.TLSVersion.TLSv1_3


# --------------------------------------------------------------- rejections
def _expect_no_session(fn):
    with pytest.raises((ssl.SSLError, ConnectionError, EOFError, OSError)):
        fn()


def test_tls12_client_rejected(pki, mtls_server):
    cert, key = pki.issue("data-user")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(str(pki.ca_file))
    ctx.load_cert_chain(cert, key)
    _expect_no_session(lambda: net.Client("127.0.0.1", mtls_server.port, ctx, "attr-auth").call("whoami"))


def test_client_refuses_tls12_server(pki):
    cert, key = pki.issue("attr-auth")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    srv = net.Server("127.0.0.1", 0, ctx, _handlers(), "legacy").start()
    try:
        _expect_no_session(lambda: _client(pki, srv).call("whoami"))
    finally:
        srv.stop()


def test_plaintext_tcp_gets_nothing(mtls_server):
    """A cleartext request must not be answered (no plaintext session at all)."""
    body = b'{"op":"whoami","params":{}}'
    with socket.create_connection(("127.0.0.1", mtls_server.port), timeout=5) as s:
        s.sendall(struct.pack(">I", len(body)) + body)
        try:
            data = s.recv(4096)
        except ConnectionResetError:  # server aborted the handshake: the expected outcome
            data = b""
    assert b"whoami" not in data and b'"ok"' not in data


def test_client_without_certificate_rejected(pki, mtls_server):
    ctx = net.client_context(str(pki.ca_file))
    _expect_no_session(lambda: net.Client("127.0.0.1", mtls_server.port, ctx, "attr-auth").call("whoami"))


def test_client_cert_from_other_ca_rejected(pki, other_pki, mtls_server):
    cert, key = other_pki.issue("data-user")
    ctx = net.client_context(str(pki.ca_file), cert, key)
    _expect_no_session(lambda: net.Client("127.0.0.1", mtls_server.port, ctx, "attr-auth").call("whoami"))


def test_server_cert_from_other_ca_rejected(pki, other_pki):
    cert, key = other_pki.issue("attr-auth")
    srv = net.Server("127.0.0.1", 0, net.server_context(cert, key, str(other_pki.ca_file)), _handlers()).start()
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            _client(pki, srv).call("whoami")
    finally:
        srv.stop()


def test_hostname_mismatch_rejected(pki, mtls_server):
    """Server holds an attr-auth certificate; a client expecting cert-auth must refuse it."""
    with pytest.raises(ssl.SSLCertVerificationError):
        _client(pki, mtls_server, server_name="cert-auth").call("whoami")


# --------------------------------------------------------------- dispatch
def test_require_peer(pki, mtls_server):
    with pytest.raises(net.RemoteError, match="not allowed"):
        _client(pki, mtls_server, name="data-user").call("admin_only")
    assert _client(pki, mtls_server, name="attr-auth").call("admin_only") == "ok"


def test_internal_errors_not_leaked(pki, mtls_server):
    with pytest.raises(net.RemoteError) as exc:
        _client(pki, mtls_server).call("boom")
    assert "secret" not in str(exc.value)


def test_unknown_op(pki, mtls_server):
    with pytest.raises(net.RemoteError, match="unknown op"):
        _client(pki, mtls_server).call("nope")


def test_oversized_frame_rejected(pki, mtls_server):
    cert, key = pki.issue("data-user")
    ctx = net.client_context(str(pki.ca_file), cert, key)
    with socket.create_connection(("127.0.0.1", mtls_server.port)) as raw:
        with ctx.wrap_socket(raw, server_hostname="attr-auth") as tls:
            tls.sendall(struct.pack(">I", net.MAX_FRAME + 1))
            assert net.recv_frame(tls) == {"ok": False, "error": "frame too large"}


def test_anonymous_server_reports_no_peer(pki):
    """Enrollment-style port: server-auth only, peer is None."""
    cert, key = pki.issue("cert-auth")
    srv = net.Server("127.0.0.1", 0, net.server_context(cert, key, require_client_cert=False), _handlers()).start()
    try:
        c = net.Client("127.0.0.1", srv.port, net.client_context(str(pki.ca_file)), "cert-auth")
        assert c.call("whoami") == {"peer": None}
    finally:
        srv.stop()
