"""Web front-ends: login, authorization, rendering, and HTTPS pinned to TLS 1.3."""

import socket
import ssl
import threading
import time

import pytest
from werkzeug.serving import make_server

from cryptcharm.services import data_user as data_user_mod
from cryptcharm.services import data_owner as data_owner_mod
from cryptcharm.services import web
from cryptcharm.services.devstack import free_port

from .test_stack import bank_dir, stack  # noqa: F401  (module-scoped fixtures)

PASSWORDS = {"admin": "pw-admin", "user": "pw-user"}


@pytest.fixture(scope="module")
def data_owner_app(stack):
    return data_owner_mod.create_app(stack.data_owner, "k" * 32, {"admin": PASSWORDS["admin"]})


@pytest.fixture(scope="module")
def data_user_app(stack):
    return data_user_mod.create_app(stack.data_user, "s" * 32, PASSWORDS)


def _login(app, username, password):
    c = app.test_client()
    c.post("https://localhost/login", data={"username": username, "password": password})
    return c


@pytest.mark.parametrize("path", ["/", "/table/Bank"])
def test_data_user_requires_login(data_user_app, path):
    r = data_user_app.test_client().get("https://localhost" + path)
    assert r.status_code == 302 and r.location.endswith("/login")


def test_owner_requires_login(data_owner_app):
    r = data_owner_app.test_client().get("https://localhost/view/Bank")
    assert r.status_code == 302 and r.location.endswith("/login")


def test_wrong_password(data_user_app):
    r = data_user_app.test_client().post("https://localhost/login", data={"username": "admin", "password": "x"})
    assert "Sai tên đăng nhập" in r.get_data(as_text=True)


def test_session_cookie_flags(data_user_app):
    r = data_user_app.test_client().post("https://localhost/login",
                                     data={"username": "admin", "password": PASSWORDS["admin"]})
    cookie = r.headers["Set-Cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_data_owner_encrypt_and_data_user_view(data_owner_app, data_user_app):
    o = _login(data_owner_app, "admin", PASSWORDS["admin"])
    page = o.post("https://localhost/", data={"table": "Branch"}).get_data(as_text=True)
    assert "Đã mã hóa và tải lên" in page

    admin = _login(data_user_app, "admin", PASSWORDS["admin"]).get("https://localhost/table/Branch")
    assert "BR0000001" in admin.get_data(as_text=True)

    user = _login(data_user_app, "user", PASSWORDS["user"]).get("https://localhost/table/Branch")
    text = user.get_data(as_text=True)
    assert "không có quyền" in text and "BR0000001" not in text


def test_owner_rejects_unknown_table(data_owner_app):
    o = _login(data_owner_app, "admin", PASSWORDS["admin"])
    assert "Bảng không hợp lệ" in o.post("https://localhost/", data={"table": "sqlite_master"}).get_data(as_text=True)


def test_https_is_tls13_only(stack, data_user_app):
    port = free_port()
    srv = make_server("127.0.0.1", port, data_user_app, threaded=True,
                      ssl_context=web.https_context(stack.data_user_identity))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.2)
    try:
        ok = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ok.load_verify_locations(str(stack.ca_file))
        with socket.create_connection(("127.0.0.1", port)) as raw, ok.wrap_socket(raw, server_hostname="localhost") as t:
            assert t.version() == "TLSv1.3"

        old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        old.load_verify_locations(str(stack.ca_file))
        with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
            with socket.create_connection(("127.0.0.1", port)) as raw, old.wrap_socket(raw, server_hostname="localhost"):
                pass
    finally:
        srv.shutdown()
