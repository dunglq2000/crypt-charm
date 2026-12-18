"""Phase 3, step 2: after ``attr_auth revoke admin HEAD-DIRECTOR`` (run by
scripts/compose_test.sh through ``docker compose exec`` on the AA container).
"""

import json
import sqlite3

import pytest

from .conftest import STATE, files_under, table_rows

REVOKED = ("admin", "HEAD-DIRECTOR")


def _view(web, passwords, username):
    w = web("data-user", username, passwords[("data-user", username)])
    status, _, text = w.request("/table/Bank")
    assert status == 200
    return text


def _expect(web, passwords, canary):
    admin = _view(web, passwords, "admin")
    assert canary not in admin and table_rows(admin) == (0, 50)
    assert "HEAD-DIRECTOR" not in admin.split("Thuộc tính của bạn")[1].split("</p>")[0]
    manager = _view(web, passwords, "manager")                 # CIO + PROV5: untouched
    assert canary in manager and table_rows(manager) == (50, 0)
    user = _view(web, passwords, "user")
    assert canary not in user and table_rows(user) == (0, 50)


def test_revoked_user_loses_access_others_keep_it(web, passwords, canary):
    _expect(web, passwords, canary)


def test_cloud_rows_carry_the_new_version():
    (db,) = [p for p in files_under(STATE / "cloud") if p.suffix == ".sqlite3"]
    con = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True)
    try:
        versions = [json.loads(v) for (v,) in con.execute(
            "SELECT versions FROM enc_rows WHERE table_name = 'Bank'")]
    finally:
        con.close()
    assert len(versions) == 53
    assert all(v.get("HEAD-DIRECTOR") == 1 for v in versions)


def test_revocation_is_logged_by_the_right_peers():
    lines = [json.loads(l) for l in (STATE / "log-node" / "events.jsonl").read_text().splitlines()]
    assert any(l["event"] == "attribute_revoked" and l["peer"] == "attr-auth"
               and l["fields"].get("username") == REVOKED[0] for l in lines)
    assert any(l["event"] == "ciphertexts_updated" and l["peer"] == "cloud"
               and l["fields"].get("rows") == 53 for l in lines)


def test_reencrypting_after_revocation_keeps_the_same_access(web, passwords, canary):
    owner = web("data-owner", "admin", passwords[("data-owner", "admin")])
    status, _, text = owner.request("/", {"table": "Bank"})
    assert status == 200 and "53 dòng" in text
    _expect(web, passwords, canary)
