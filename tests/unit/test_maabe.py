import pytest

from cryptcharm.abe import PolicyNotSatisfied, public_authority, random_content_key

from .conftest import BANK_POLICY


def _enc(maabe, gpp, authority, policy=BANK_POLICY):
    k = random_content_key(maabe.group)
    return k, maabe.encrypt(gpp, policy, k, authority)


@pytest.mark.parametrize("attrs", [
    ["HEAD-DIRECTOR", "CENTRAL"],
    ["CIO", "PROV5"],
    ["HEAD-DIRECTOR", "CENTRAL", "PROV5"],
])
def test_authorized_user_decrypts(maabe, gpp, authority, make_user, attrs):
    user = make_user(attrs)
    k, ct = _enc(maabe, gpp, authority)
    assert maabe.decrypt(gpp, ct, user["keys"], user["usk"]) == k


@pytest.mark.parametrize("attrs", [
    ["HEAD-DIRECTOR"],          # missing the location branch
    ["CENTRAL", "PROV5"],       # missing the role branch
    ["CEO", "PROV1"],
    [],
])
def test_unauthorized_user_rejected(maabe, gpp, authority, make_user, attrs):
    user = make_user(attrs)
    _, ct = _enc(maabe, gpp, authority)
    with pytest.raises(PolicyNotSatisfied):
        maabe.decrypt(gpp, ct, user["keys"], user["usk"])


def test_owner_needs_only_public_authority(maabe, gpp, authority, make_user):
    pub = public_authority(authority)
    assert pub[0] == {}
    assert all(set(v) == {"PK1", "PK2"} for v in pub[2].values())
    user = make_user(["CIO", "CENTRAL"])
    k, ct = _enc(maabe, gpp, pub)
    assert maabe.decrypt(gpp, ct, user["keys"], user["usk"]) == k


def test_collusion_does_not_combine_keys(maabe, gpp, authority, make_user):
    """Two users each holding half the policy cannot pool their AKs."""
    alice = make_user(["HEAD-DIRECTOR"])
    bob = make_user(["CENTRAL"])
    k, ct = _enc(maabe, gpp, authority)
    pooled = {"K": alice["usk"]["K"], "KS": alice["usk"]["KS"],
              "AK": {**alice["usk"]["AK"], **bob["usk"]["AK"]}}
    assert maabe.decrypt(gpp, ct, alice["keys"], pooled) != k


def test_repeated_attribute_in_policy(maabe, gpp, authority, make_user):
    """The old encrypt() looked up authAttrs['PROV5_1'] and crashed."""
    policy = "(HEAD-DIRECTOR and PROV5) or (CIO and PROV5)"
    user = make_user(["CIO", "PROV5"])
    k, ct = _enc(maabe, gpp, authority, policy)
    assert maabe.decrypt(gpp, ct, user["keys"], user["usk"]) == k


def test_keygen_extends_existing_key(maabe, gpp, authority):
    keys, record = maabe.register_user(gpp)
    usk = maabe.keygen(gpp, authority, record, ["HEAD-DIRECTOR"])
    maabe.keygen(gpp, authority, record, ["CENTRAL"], usk)
    k, ct = _enc(maabe, gpp, authority)
    assert maabe.decrypt(gpp, ct, keys, usk) == k


def test_keygen_rejects_unknown_attribute(maabe, gpp, authority):
    _, record = maabe.register_user(gpp)
    with pytest.raises(KeyError):
        maabe.keygen(gpp, authority, record, ["NOT-AN-ATTRIBUTE"])


class TestRevocation:
    def test_revoked_user_loses_access_others_keep_it(self, maabe, gpp, authority, make_user):
        alice = make_user(["HEAD-DIRECTOR", "CENTRAL"])
        carol = make_user(["HEAD-DIRECTOR", "PROV5"])
        bob = make_user(["HEAD-DIRECTOR", "CENTRAL"])  # to be revoked
        k, ct = _enc(maabe, gpp, authority)

        cloud_key, user_keys = maabe.revoke(
            authority, "HEAD-DIRECTOR",
            {"alice": alice["record"], "carol": carol["record"]},
        )
        maabe.ctupdate(ct, cloud_key)
        maabe.skupdate(alice["usk"], "HEAD-DIRECTOR", user_keys["alice"])
        maabe.skupdate(carol["usk"], "HEAD-DIRECTOR", user_keys["carol"])

        assert maabe.decrypt(gpp, ct, alice["keys"], alice["usk"]) == k
        assert maabe.decrypt(gpp, ct, carol["keys"], carol["usk"]) == k
        assert maabe.decrypt(gpp, ct, bob["keys"], bob["usk"]) != k

    def test_update_key_is_bound_to_user(self, maabe, gpp, authority, make_user):
        """Bob cannot use Alice's UKs to refresh his own key."""
        alice = make_user(["HEAD-DIRECTOR", "CENTRAL"])
        bob = make_user(["HEAD-DIRECTOR", "CENTRAL"])
        k, ct = _enc(maabe, gpp, authority)
        cloud_key, user_keys = maabe.revoke(authority, "HEAD-DIRECTOR", {"alice": alice["record"]})
        maabe.ctupdate(ct, cloud_key)
        maabe.skupdate(bob["usk"], "HEAD-DIRECTOR", user_keys["alice"])
        assert maabe.decrypt(gpp, ct, bob["keys"], bob["usk"]) != k

    def test_new_encryptions_use_new_version(self, maabe, gpp, authority, make_user):
        alice = make_user(["CIO", "PROV5"])
        bob = make_user(["CIO", "PROV5"])
        cloud_key, user_keys = maabe.revoke(authority, "CIO", {"alice": alice["record"]})
        maabe.skupdate(alice["usk"], "CIO", user_keys["alice"])
        k, ct = _enc(maabe, gpp, authority)  # encrypted after revocation, no ctupdate
        assert maabe.decrypt(gpp, ct, alice["keys"], alice["usk"]) == k
        assert maabe.decrypt(gpp, ct, bob["keys"], bob["usk"]) != k

    def test_ctupdate_touches_every_occurrence(self, maabe, gpp, authority, make_user):
        policy = "(HEAD-DIRECTOR and PROV5) or (CIO and PROV5)"
        alice = make_user(["CIO", "PROV5"])
        k, ct = _enc(maabe, gpp, authority, policy)
        cloud_key, user_keys = maabe.revoke(authority, "PROV5", {"alice": alice["record"]})
        maabe.ctupdate(ct, cloud_key)
        maabe.skupdate(alice["usk"], "PROV5", user_keys["alice"])
        assert maabe.decrypt(gpp, ct, alice["keys"], alice["usk"]) == k

    def test_unrelated_attribute_unaffected(self, maabe, gpp, authority, make_user):
        alice = make_user(["CIO", "CENTRAL"])
        k, ct = _enc(maabe, gpp, authority)
        cloud_key, _ = maabe.revoke(authority, "PROV1", {})
        maabe.ctupdate(ct, cloud_key)
        assert maabe.decrypt(gpp, ct, alice["keys"], alice["usk"]) == k
