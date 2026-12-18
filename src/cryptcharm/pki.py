"""X.509 helpers for the project CA: keys, CSRs, signing and verification.

Replaces the five diverging copies of ``pki_helpers.py``. Functions return
``cryptography`` objects; use the ``*_pem`` / ``load_*`` helpers for I/O.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_VALIDITY = timedelta(days=30)


# ---------------------------------------------------------------- keys
def generate_private_key(key_size: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def private_key_pem(key, passphrase: Optional[str] = None) -> bytes:
    enc = (
        serialization.BestAvailableEncryption(passphrase.encode())
        if passphrase
        else serialization.NoEncryption()
    )
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


def load_private_key(pem: bytes, passphrase: Optional[str] = None):
    return serialization.load_pem_private_key(pem, passphrase.encode() if passphrase else None)


# --------------------------------------------------------------- names
def make_name(common_name: str, org: str = "crypt-charm", country: str = "VN",
              state: str = "Ho Chi Minh", locality: str = "Ho Chi Minh") -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
        x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------ CA
def generate_ca_certificate(key, subject: x509.Name, validity: timedelta = timedelta(days=365)) -> x509.Certificate:
    """Self-signed CA certificate."""
    now = _now()
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + validity)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                          content_commitment=False, key_encipherment=False, data_encipherment=False,
                          key_agreement=False, encipher_only=False, decipher_only=False),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )


def generate_csr(key, subject: x509.Name, dns_names: Iterable[str] = ()) -> x509.CertificateSigningRequest:
    builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    names = [x509.DNSName(n) for n in dns_names]
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(key, hashes.SHA256())


class InvalidCSR(Exception):
    pass


def sign_csr(csr: x509.CertificateSigningRequest, ca_cert: x509.Certificate, ca_key,
             validity: timedelta = DEFAULT_VALIDITY) -> x509.Certificate:
    """Issue an end-entity certificate.

    Only the SubjectAlternativeName is copied from the CSR: the old helper
    copied *every* requested extension, so a CSR asking for
    ``BasicConstraints(ca=True)`` produced a sub-CA certificate.
    """
    if not csr.is_signature_valid:
        raise InvalidCSR("CSR signature is invalid")
    now = _now()
    builder = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + validity)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False
        )
    )
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        builder = builder.add_extension(san.value, critical=False)
    except x509.ExtensionNotFound:
        pass
    return builder.sign(ca_key, hashes.SHA256())


def verify_certificate(cert: x509.Certificate, ca_cert: x509.Certificate, at: Optional[datetime] = None) -> bool:
    """True iff ``cert`` was issued by ``ca_cert`` and is currently valid."""
    at = at or _now()
    try:
        cert.verify_directly_issued_by(ca_cert)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return cert.not_valid_before_utc <= at <= cert.not_valid_after_utc


# ------------------------------------------------------------------ I/O
def to_pem(obj) -> bytes:
    return obj.public_bytes(serialization.Encoding.PEM)


def load_certificate(pem: bytes) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem)


def load_csr(pem: bytes) -> x509.CertificateSigningRequest:
    return x509.load_pem_x509_csr(pem)
