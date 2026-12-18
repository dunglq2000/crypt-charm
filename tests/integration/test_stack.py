"""End-to-end tests: every service running in-process, talking TLS 1.3 mTLS over localhost."""

import json
import shutil
import socket
import ssl
import struct

import pytest

from cryptcharm import net, pki
from cryptcharm.services import common
from cryptcharm.services.devstack import REPO, start_stack

ROWS_PER_TABLE = 12
REGISTRY = {
    "attributes": ["HEAD-DIRECTOR", "CIO", "CEO", "CENTRAL", "PROV5", "PROV1"],
    "users": {
        "admin": ["HEAD-DIRECTOR", "CENTRAL", "PROV5"],
        "carol": ["CIO", "PROV5"],
        "bob": ["CIO", "CENTRAL"],
        "user": ["HEAD-DIRECTOR", "CIO"],   # no location attribute: may read nothing
    },
}


@pytest.fixture(scope="module")
def bank_dir(tmp_path_factory):
    """data/bank with every CSV cut to a few rows."""
    src, dst = REPO / "data" / "bank", tmp_path_factory.mktemp("bank")
    for f in ("schema.sql", "tables.json"):
        shutil.copy(src / f, dst / f)
    for table in json.loads((src / "tables.json").read_text())["order"]:
        csv_name = f"{table}.csv"
        lines = (src / csv_name).read_text(encoding="utf-8-sig").splitlines()[: ROWS_PER_TABLE + 1]
        (dst / csv_name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dst


@pytest.fixture(scope="module")
def stack(tmp_path_factory, bank_dir):
    s = start_stack(tmp_path_factory.mktemp("stack"), registry=REGISTRY, bank_dir=bank_dir)
    yield s
    s.stop()


def _readable(view):
    return [r for r in view["rows"] if r is not None]


# --------------------------------------------------------------- main flow
def test_owner_encrypts_and_authorized_user_decrypts(stack):
    n = stack.data_owner.encrypt_table("Bank")
    columns, source = stack.data_owner.read_table("Bank")
    assert n == len(source) > 0

    view = stack.data_user.view("admin", "Bank")
    assert view["columns"] == columns
    assert view["rows"] == [[str(v) for v in row] for row in source]


def test_user_without_location_reads_nothing(stack):
    stack.data_owner.encrypt_table("Branch")
    view = stack.data_user.view("user", "Branch")
    assert view["rows"] and _readable(view) == []
    assert view["attributes"] == ["CIO", "HEAD-DIRECTOR"]


def test_cloud_holds_no_plaintext(stack):
    stack.data_owner.encrypt_table("Customer")
    _, source = stack.data_owner.read_table("Customer")
    blob = (stack.root / "cloud" / "cloud.sqlite3").read_bytes()
    for row in source:
        for value in (row[1], row[4], row[5]):  # name, social id, email
            assert str(value).encode() not in blob


def test_pagination(stack):
    stack.data_owner.encrypt_table("Account")
    first = stack.data_user.view("admin", "Account", offset=0, limit=5)
    rest = stack.data_user.view("admin", "Account", offset=5, limit=100)
    assert first["total"] == rest["total"] == len(first["rows"]) + len(rest["rows"])


# --------------------------------------------------------------- revocation
def test_revocation_end_to_end(stack):
    n_card = stack.data_owner.encrypt_table("Card")
    for u in ("admin", "carol", "bob"):
        assert len(_readable(stack.data_user.view(u, "Card"))) == n_card

    # bob loses CENTRAL; admin also holds CENTRAL and must keep access.
    res = stack.admin_revoke("bob", "CENTRAL")
    assert res["remaining_users"] == ["admin"] and res["pushed"] == 1

    assert _readable(stack.data_user.view("bob", "Card")) == []           # updated ciphertexts
    assert stack.data_user.view("bob", "Card")["attributes"] == ["CIO"]
    assert len(_readable(stack.data_user.view("admin", "Card"))) == n_card
    assert len(_readable(stack.data_user.view("carol", "Card"))) == n_card  # via PROV5

    # Encrypted after the revocation: uses the new public key, untouched by UKc.
    n_trans = stack.data_owner.encrypt_table("TransactionLog")
    assert len(_readable(stack.data_user.view("admin", "TransactionLog"))) == n_trans
    assert _readable(stack.data_user.view("bob", "TransactionLog")) == []


def test_chained_revocations(stack):
    """admin catches up over two versions of PROV5 in one sync."""
    stack.data_owner.encrypt_table("Bank")
    stack.admin_revoke("carol", "PROV5")
    stack.admin_revoke("admin", "CENTRAL")  # admin keeps PROV5 + HEAD-DIRECTOR
    view = stack.data_user.view("admin", "Bank")
    assert len(_readable(view)) == len(view["rows"]) > 0
    assert _readable(stack.data_user.view("carol", "Bank")) == []


def test_revoke_requires_holder(stack):
    with pytest.raises(net.RemoteError, match="does not hold"):
        stack.admin_revoke("user", "PROV1")


# --------------------------------------------------------------- authorization
def _client(stack, as_service, target):
    ident = common.enroll(stack.settings(as_service))
    return ident.client(stack.endpoints[target])


@pytest.mark.parametrize("caller, target, op, params", [
    ("data-user", "cloud", "put_table", {"table": "Bank", "columns": [], "policy": "CEO", "rows": []}),
    ("data-user", "cloud", "apply_ct_update", {"cloud_key": {}}),
    ("data-owner", "attr-auth", "issue_keys", {"username": "admin"}),
    ("data-user", "attr-auth", "add_user", {"username": "eve", "record": {}}),
    ("data-user", "attr-auth", "revoke", {"username": "admin", "attribute": "PROV5"}),
    ("data-owner", "cert-auth", "register_user", {"username": "eve"}),
    ("log-node", "attr-auth", "public_authority", {}),
])
def test_peer_authorization(stack, caller, target, op, params):
    with pytest.raises(net.RemoteError, match="not allowed"):
        _client(stack, caller, target).call(op, **params)


def test_log_node_refuses_non_service_peers(stack):
    """Found by the compose test: any enrolled identity could write audit events."""
    with pytest.raises(net.Forbidden):
        stack.log_node.h_log(net.Request("log", {"event": "forged", "fields": {}}, "tester"))
    assert "forged" not in (stack.root / "log-node" / "events.jsonl").read_text()


def test_public_authority_has_no_secrets(stack):
    pub = _client(stack, "data-owner", "attr-auth").call("public_authority")
    text = json.dumps(pub)
    secret = stack.attr_auth.authority[0]
    for v in secret.values():
        assert stack.attr_auth.g.serialize(v).decode() not in text
    assert '"VK"' not in text


def test_keys_follow_registry_not_client(stack):
    """There is no parameter through which a client could claim attributes."""
    res = _client(stack, "data-user", "attr-auth").call("issue_keys", username="user", attributes=["CENTRAL"])
    assert res["attributes"] == ["CIO", "HEAD-DIRECTOR"]


def _enroll_raw(stack, identity, token, cn=None):
    key = pki.generate_private_key()
    csr = pki.generate_csr(key, pki.make_name(cn or identity), [cn or identity])
    ep = stack.endpoints["cert-auth-enroll"]
    c = net.Client(ep.host, ep.port, net.client_context(str(stack.ca_file)), server_name=ep.name)
    return c.call("enroll", identity=identity, token=token, csr=pki.to_pem(csr).decode())


def test_enrollment_checks(stack):
    with pytest.raises(net.RemoteError, match="refused"):
        _enroll_raw(stack, "attr-auth", "wrong-token")
    with pytest.raises(net.RemoteError, match="common name"):
        _enroll_raw(stack, "data-user", stack.tokens["data-user"], cn="attr-auth")
    with pytest.raises(net.RemoteError, match="refused"):
        _enroll_raw(stack, "cert-auth", "")
    assert "BEGIN CERTIFICATE" in _enroll_raw(stack, "data-user", stack.tokens["data-user"])["cert"]


def test_log_records_verified_peers(stack):
    lines = [json.loads(l) for l in (stack.root / "log-node" / "events.jsonl").read_text().splitlines()]
    peers = {l["peer"] for l in lines}
    assert {"cert-auth", "attr-auth", "cloud", "data-owner", "data-user"} <= peers
    assert any(l["event"] == "attribute_revoked" and l["peer"] == "attr-auth" for l in lines)


# --------------------------------------------------------------- TLS 1.3 on every port
PORTS = ["cert-auth-enroll", "cert-auth", "attr-auth", "cloud", "log-node"]


@pytest.mark.parametrize("svc", PORTS)
def test_every_port_negotiates_tls13(stack, svc):
    ident = common.enroll(stack.settings("data-user"))
    ep = stack.endpoints[svc]
    ctx = net.client_context(str(ident.ca_file), str(ident.cert_file), str(ident.key_file))
    with socket.create_connection((ep.host, ep.port)) as raw, ctx.wrap_socket(raw, server_hostname=ep.name) as t:
        assert t.version() == "TLSv1.3"


@pytest.mark.parametrize("svc", PORTS)
def test_every_port_rejects_tls12(stack, svc):
    ident = common.enroll(stack.settings("data-user"))
    ep = stack.endpoints[svc]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(str(ident.ca_file))
    ctx.load_cert_chain(str(ident.cert_file), str(ident.key_file))
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        with socket.create_connection((ep.host, ep.port)) as raw, ctx.wrap_socket(raw, server_hostname=ep.name):
            pass


@pytest.mark.parametrize("svc", PORTS)
def test_every_port_ignores_plaintext(stack, svc):
    ep = stack.endpoints[svc]
    body = b'{"op":"get_gpp","params":{}}'
    with socket.create_connection((ep.host, ep.port), timeout=5) as s:
        s.sendall(struct.pack(">I", len(body)) + body)
        try:
            data = s.recv(4096)
        except ConnectionResetError:
            data = b""
    assert b'"ok"' not in data


@pytest.mark.parametrize("svc", ["cert-auth", "attr-auth", "cloud", "log-node"])
def test_service_ports_require_client_cert(stack, svc):
    ep = stack.endpoints[svc]
    c = net.Client(ep.host, ep.port, net.client_context(str(stack.ca_file)), server_name=ep.name)
    with pytest.raises((ssl.SSLError, ConnectionError, EOFError, OSError)):
        c.call("get_gpp")
