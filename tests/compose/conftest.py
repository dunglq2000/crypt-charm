"""Fixtures for the tests that run inside the ``tester`` container of
docker-compose.test.yml. Without ``CRYPTCHARM_COMPOSE=1`` nothing here is collected.
"""

import http.cookiejar
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

if os.environ.get("CRYPTCHARM_COMPOSE") != "1":
    collect_ignore_glob = ["test_*.py"]
else:
    from cryptcharm import net
    from cryptcharm.services import common
    from cryptcharm.services.common import Endpoint, Settings

# Every listening port of the stack: name -> (endpoint key, needs a client certificate)
SERVICE_PORTS = {
    "cert-auth-enroll": False,
    "cert-auth": True,
    "attr-auth": True,
    "cloud": True,
    "log-node": True,
}
WEB = {"data-owner": 5000, "data-user": 5001}
STATE = Path("/state")


def env(name):
    value = os.environ.get(name)
    if not value:
        pytest.fail(f"{name} is not set (run through scripts/compose_test.sh)")
    return value


@pytest.fixture(scope="session")
def endpoints():
    eps = dict(Settings.from_env("tester").endpoints)
    for name, port in WEB.items():
        eps[f"{name}-web"] = Endpoint(name, name, port)
    return eps


@pytest.fixture(scope="session")
def tester():
    """Enrolled identity ``tester``: valid certificate, no permission anywhere."""
    settings = Settings.from_env("tester")
    return common.enroll(settings, timeout=180)


@pytest.fixture(scope="session")
def ca_file(tester):
    return str(tester.ca_file)


def tls13_client_context(ca_file, cert=None, key=None):
    return net.client_context(ca_file, cert, key)


class Web:
    """HTTPS (TLS 1.3 only, CA-verified) browser with a cookie jar."""

    def __init__(self, ca_file, service):
        self.base = f"https://{service}:{WEB[service]}"
        ctx = tls13_client_context(ca_file)
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )

    def request(self, path, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        try:
            with self.opener.open(self.base + path, data=body, timeout=120) as r:
                return r.status, r.geturl(), r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            return e.code, e.geturl(), e.read().decode("utf-8", "replace")

    def login(self, username, password):
        status, url, text = self.request("/login", {"username": username, "password": password})
        return status == 200 and not url.endswith("/login")


def wait_web(ca_file, service, timeout=240):
    deadline = time.monotonic() + timeout
    while True:
        try:
            if Web(ca_file, service).request("/login")[0] == 200:
                return
        except OSError:
            pass
        if time.monotonic() > deadline:
            pytest.fail(f"{service} web did not come up")
        time.sleep(2)


@pytest.fixture(scope="session")
def web(ca_file):
    for service in WEB:
        wait_web(ca_file, service)

    def login(service, username, password):
        w = Web(ca_file, service)
        assert w.login(username, password), f"login {username} on {service} failed"
        return w
    return login


@pytest.fixture(scope="session")
def passwords():
    return {
        ("data-owner", "admin"): env("DATA_OWNER_PASSWORD"),
        ("data-user", "admin"): env("DATA_USER_PASSWORD_ADMIN"),
        ("data-user", "manager"): env("DATA_USER_PASSWORD_MANAGER"),
        ("data-user", "user"): env("DATA_USER_PASSWORD_USER"),
    }


@pytest.fixture(scope="session")
def canary():
    return env("CANARY")


def table_rows(html):
    """(readable rows, denied rows) of a data-user table page."""
    rows = re.findall(r"<tr( class=\"denied\")?>", html)[1:]   # skip the header row
    denied = sum(1 for r in rows if r)
    return len(rows) - denied, denied


def files_under(root):
    return [p for p in Path(root).rglob("*") if p.is_file()]
