import pytest

from cryptcharm.abe import MAABE

# Attributes used by the bank deployment.
BANK_ATTRIBUTES = [
    "HEAD-DIRECTOR", "DIVISIONAL-MANAGEMENT", "CEO", "CTO", "CIO",
    "BRANCH-MANAGER", "CENTRAL", "PROV1", "PROV2", "PROV3", "PROV4", "PROV5",
]
BANK_POLICY = "((HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5))"


@pytest.fixture(scope="session")
def maabe():
    return MAABE()


@pytest.fixture
def gpp(maabe):
    GPP, _ = maabe.setup()
    return GPP


@pytest.fixture
def authority(maabe, gpp):
    return maabe.setup_authority(gpp, BANK_ATTRIBUTES)


@pytest.fixture
def make_user(maabe, gpp, authority):
    """Factory: make_user(attrs) -> dict(keys, record, usk)."""

    def _make(attributes):
        keys, record = maabe.register_user(gpp)
        usk = maabe.keygen(gpp, authority, record, attributes)
        return {"keys": keys, "record": record, "usk": usk}

    return _make
