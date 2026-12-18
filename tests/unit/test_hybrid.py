import base64
import dataclasses

import pytest

from cryptcharm import aes_gcm
from cryptcharm.abe import PolicyNotSatisfied, public_authority
from cryptcharm.hybrid import decrypt_row, encrypt_row, update_row_key

from .conftest import BANK_POLICY

ROW = ["BK0000001", "Ngân hàng ABC", "127 Nguyễn Huệ, Q.1", None, 42]


@pytest.fixture
def enc(maabe, gpp, authority):
    return encrypt_row(maabe, gpp, public_authority(authority), BANK_POLICY, ROW, context="Bank")


def test_roundtrip(maabe, gpp, make_user, enc):
    user = make_user(["CIO", "CENTRAL"])
    assert decrypt_row(maabe, gpp, user["keys"], user["usk"], enc, "Bank") == \
        ["BK0000001", "Ngân hàng ABC", "127 Nguyễn Huệ, Q.1", "", "42"]


def test_no_plaintext_in_stored_row(enc):
    stored = " ".join(enc.cells) + enc.key
    for value in ("BK0000001", "Ngân hàng", "Nguyễn Huệ"):
        assert value not in stored
        assert value.encode() not in b"".join(base64.b64decode(c) for c in enc.cells)


def test_each_row_has_fresh_key_and_nonces(maabe, gpp, authority):
    a = encrypt_row(maabe, gpp, authority, BANK_POLICY, ROW)
    b = encrypt_row(maabe, gpp, authority, BANK_POLICY, ROW)
    assert a.key != b.key
    assert not set(a.cells) & set(b.cells)


def test_unauthorized_user(maabe, gpp, make_user, enc):
    user = make_user(["CEO", "PROV1"])
    with pytest.raises(PolicyNotSatisfied):
        decrypt_row(maabe, gpp, user["keys"], user["usk"], enc, "Bank")


def test_swapped_cells_detected(maabe, gpp, make_user, enc):
    user = make_user(["CIO", "CENTRAL"])
    cells = list(enc.cells)
    cells[0], cells[1] = cells[1], cells[0]
    with pytest.raises(aes_gcm.DecryptionError):
        decrypt_row(maabe, gpp, user["keys"], user["usk"], dataclasses.replace(enc, cells=cells), "Bank")


def test_row_moved_to_other_table_detected(maabe, gpp, make_user, enc):
    user = make_user(["CIO", "CENTRAL"])
    with pytest.raises(aes_gcm.DecryptionError):
        decrypt_row(maabe, gpp, user["keys"], user["usk"], enc, "Customer")


def test_revocation_via_update_row_key(maabe, gpp, authority, make_user, enc):
    alice = make_user(["HEAD-DIRECTOR", "CENTRAL"])
    bob = make_user(["HEAD-DIRECTOR", "CENTRAL"])
    cloud_key, uks = maabe.revoke(authority, "HEAD-DIRECTOR", {"alice": alice["record"]})
    maabe.skupdate(alice["usk"], "HEAD-DIRECTOR", uks["alice"])
    updated = dataclasses.replace(enc, key=update_row_key(maabe, enc.key, cloud_key))

    assert decrypt_row(maabe, gpp, alice["keys"], alice["usk"], updated, "Bank")[0] == "BK0000001"
    with pytest.raises(aes_gcm.DecryptionError):  # wrong GT element -> wrong AES key
        decrypt_row(maabe, gpp, bob["keys"], bob["usk"], updated, "Bank")


class TestVersionedUpdate:
    """Cloud updates must apply exactly once, and only to rows at the old version."""

    def _revoke(self, maabe, authority, attr, keep, version_from):
        cloud_key, uks = maabe.revoke(authority, attr, keep)
        cloud_key.update({"from": version_from, "to": version_from + 1})
        return cloud_key, uks

    def test_row_records_policy_versions(self, maabe, gpp, authority):
        row = encrypt_row(maabe, gpp, authority, BANK_POLICY, ROW, versions={"CIO": 3, "CEO": 9})
        assert row.versions == {"CENTRAL": 0, "CIO": 3, "HEAD-DIRECTOR": 0, "PROV5": 0}

    def test_applied_once_and_skips_newer_rows(self, maabe, gpp, authority, make_user):
        from cryptcharm.hybrid import apply_cloud_update

        alice = make_user(["CIO", "PROV5"])
        old = encrypt_row(maabe, gpp, authority, BANK_POLICY, ROW, "Bank", versions={"CIO": 0})
        cloud_key, uks = self._revoke(maabe, authority, "CIO", {"alice": alice["record"]}, 0)
        maabe.skupdate(alice["usk"], "CIO", uks["alice"])
        new = encrypt_row(maabe, gpp, authority, BANK_POLICY, ROW, "Bank", versions={"CIO": 1})

        old2 = apply_cloud_update(maabe, old, cloud_key)
        assert old2.versions["CIO"] == 1
        assert apply_cloud_update(maabe, old2, cloud_key) is None   # idempotent
        assert apply_cloud_update(maabe, new, cloud_key) is None    # newer row untouched
        for row in (old2, new):
            assert decrypt_row(maabe, gpp, alice["keys"], alice["usk"], row, "Bank")[0] == "BK0000001"

    def test_unconditional_update_would_corrupt_newer_rows(self, maabe, gpp, authority, make_user):
        """Documents the bug the version check prevents (old update_CT.py behaviour)."""
        alice = make_user(["CIO", "PROV5"])
        cloud_key, uks = self._revoke(maabe, authority, "CIO", {"alice": alice["record"]}, 0)
        maabe.skupdate(alice["usk"], "CIO", uks["alice"])
        new = encrypt_row(maabe, gpp, authority, BANK_POLICY, ROW, "Bank", versions={"CIO": 1})
        broken = dataclasses.replace(new, key=update_row_key(maabe, new.key, cloud_key))
        with pytest.raises(aes_gcm.DecryptionError):
            decrypt_row(maabe, gpp, alice["keys"], alice["usk"], broken, "Bank")

    def test_rows_without_attribute_untouched(self, maabe, gpp, authority):
        from cryptcharm.hybrid import apply_cloud_update

        row = encrypt_row(maabe, gpp, authority, "CEO and PROV1", ROW)
        cloud_key, _ = self._revoke(maabe, authority, "CIO", {}, 0)
        assert apply_cloud_update(maabe, row, cloud_key) is None
