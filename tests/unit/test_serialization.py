import json

import pytest

from cryptcharm.abe import dumps, loads, public_authority, random_content_key

from .conftest import BANK_POLICY


def test_roundtrip_every_scheme_object(maabe, gpp, authority, make_user):
    user = make_user(["CIO", "PROV5"])
    k = random_content_key(maabe.group)
    ct = maabe.encrypt(gpp, BANK_POLICY, k, authority)
    cloud_key, _ = maabe.revoke(authority, "PROV1", {})
    for obj in (gpp, authority, public_authority(authority), user["keys"],
                user["record"], user["usk"], ct, cloud_key):
        assert loads(maabe.group, dumps(maabe.group, obj)) == obj


def test_deserialized_objects_still_work(maabe, gpp, authority, make_user):
    g = maabe.group
    user = make_user(["HEAD-DIRECTOR", "CENTRAL"])
    k = random_content_key(g)
    ct = maabe.encrypt(loads(g, dumps(g, gpp)), BANK_POLICY, k, loads(g, dumps(g, public_authority(authority))))
    ct = loads(g, dumps(g, ct))
    pt = maabe.decrypt(loads(g, dumps(g, gpp)), ct, loads(g, dumps(g, user["keys"])), loads(g, dumps(g, user["usk"])))
    assert pt == k


def test_tuples_preserved(maabe, make_user):
    user = make_user(["CIO"])
    assert isinstance(loads(maabe.group, dumps(maabe.group, user["keys"])), tuple)


def test_output_is_plain_json(maabe, gpp):
    data = json.loads(dumps(maabe.group, gpp))
    assert set(data) == {"g", "g_a", "g_b"}
    assert all(set(v) == {"$e"} for v in data.values())


def test_public_authority_leaks_no_secret(maabe, authority):
    """Serialized public authority must not contain SK or any version key."""
    g = maabe.group
    text = dumps(g, public_authority(authority))
    SK, _, attrs = authority
    for secret in list(SK.values()) + [a["VK"] for a in attrs.values()]:
        assert g.serialize(secret).decode() not in text


@pytest.mark.parametrize("bad", [{1: "x"}, {"$e": "reserved"}, object()])
def test_rejects_unserializable(maabe, bad):
    with pytest.raises((TypeError, ValueError)):
        dumps(maabe.group, bad)
