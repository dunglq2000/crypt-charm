import os

import pytest

from cryptcharm import aes_gcm


@pytest.fixture
def key():
    return os.urandom(16)


def test_roundtrip(key):
    assert aes_gcm.decrypt(key, aes_gcm.encrypt(key, b"hello", b"ad"), b"ad") == b"hello"


def test_layout(key):
    blob = aes_gcm.encrypt(key, b"x" * 10)
    assert len(blob) == aes_gcm.NONCE_SIZE + 10 + aes_gcm.TAG_SIZE


def test_random_nonce(key):
    assert aes_gcm.encrypt(key, b"same") != aes_gcm.encrypt(key, b"same")


@pytest.mark.parametrize("tamper", [
    lambda b: b[:-1] + bytes([b[-1] ^ 1]),            # tag
    lambda b: b[:12] + bytes([b[12] ^ 1]) + b[13:],   # ciphertext
    lambda b: bytes([b[0] ^ 1]) + b[1:],              # nonce
    lambda b: b[:5],                                   # truncated
])
def test_tampering_detected(key, tamper):
    with pytest.raises(aes_gcm.DecryptionError):
        aes_gcm.decrypt(key, tamper(aes_gcm.encrypt(key, b"secret data")))


def test_wrong_key_or_aad(key):
    blob = aes_gcm.encrypt(key, b"secret", b"a")
    with pytest.raises(aes_gcm.DecryptionError):
        aes_gcm.decrypt(os.urandom(16), blob, b"a")
    with pytest.raises(aes_gcm.DecryptionError):
        aes_gcm.decrypt(key, blob, b"b")
