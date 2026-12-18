from datetime import timedelta

import pytest
from cryptography import x509

from cryptcharm import pki


@pytest.fixture(scope="module")
def ca():
    key = pki.generate_private_key()
    return key, pki.generate_ca_certificate(key, pki.make_name("crypt-charm CA"))


def _issue(ca, name="attr-auth", **kw):
    key = pki.generate_private_key()
    csr = pki.generate_csr(key, pki.make_name(name), dns_names=[name])
    return key, pki.sign_csr(csr, ca[1], ca[0], **kw)


def test_issued_cert_verifies(ca):
    _, cert = _issue(ca)
    assert pki.verify_certificate(cert, ca[1])
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["attr-auth"]


def test_cert_from_other_ca_rejected(ca):
    other_key = pki.generate_private_key()
    other_ca = pki.generate_ca_certificate(other_key, pki.make_name("evil CA"))
    _, cert = _issue((other_key, other_ca))
    assert not pki.verify_certificate(cert, ca[1])


def test_expired_cert_rejected(ca):
    _, cert = _issue(ca, validity=timedelta(days=1))
    assert not pki.verify_certificate(cert, ca[1], at=cert.not_valid_after_utc + timedelta(seconds=1))


def test_csr_cannot_request_ca_rights(ca):
    """The old sign_csr copied every CSR extension, including BasicConstraints."""
    key = pki.generate_private_key()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(pki.make_name("mallory"))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, pki.hashes.SHA256())
    )
    cert = pki.sign_csr(csr, ca[1], ca[0])
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False


def test_private_key_pem_roundtrip():
    key = pki.generate_private_key()
    enc = pki.private_key_pem(key, "pass")
    assert b"ENCRYPTED" in enc
    assert pki.load_private_key(enc, "pass").private_numbers() == key.private_numbers()
    with pytest.raises((ValueError, TypeError)):
        pki.load_private_key(enc, "wrong")
    assert b"ENCRYPTED" not in pki.private_key_pem(key)


def test_pem_roundtrip(ca):
    assert pki.load_certificate(pki.to_pem(ca[1])) == ca[1]
