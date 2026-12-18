"""cert-auth: system CA and DAC-MACS global setup.

Ports (TLS 1.3):

* enroll (7000), server-auth only: ``enroll`` -- a service presents its
  enrollment token and a CSR and receives a certificate. This is the only
  port that accepts clients without a certificate.
* api (7001), mTLS: ``get_gpp`` (any peer), ``register_user`` (data-user only):
  creates the user's global keys, hands the AA record to attr-auth and returns
  the user's keys.
"""

from __future__ import annotations

import hmac
import logging
from pathlib import Path
from typing import Dict, Optional

from cryptography import x509

from .. import net, pki
from ..abe import MAABE, from_jsonable, to_jsonable
from . import common
from .common import Identity, JsonStore, Settings

log = logging.getLogger(__name__)


class CertificateAuthority:
    def __init__(self, data_dir: Path, enroll_tokens: Dict[str, str], maabe: Optional[MAABE] = None):
        self.store = JsonStore(data_dir)
        self.data_dir = Path(data_dir)
        self.tokens = enroll_tokens
        self.maabe = maabe or MAABE()
        self.attr_auth_client: Optional[net.Client] = None
        self.events = common.EventLog(None, None)
        self._bootstrap()

    # ------------------------------------------------------------ bootstrap
    def _bootstrap(self) -> None:
        key_file, cert_file = self.data_dir / "ca.key", self.data_dir / "ca.crt"
        if key_file.exists():
            self.ca_key = pki.load_private_key(key_file.read_bytes())
            self.ca_cert = pki.load_certificate(cert_file.read_bytes())
        else:
            self.ca_key = pki.generate_private_key(3072)
            self.ca_cert = pki.generate_ca_certificate(self.ca_key, pki.make_name("crypt-charm CA"))
            common.write_private(key_file, pki.private_key_pem(self.ca_key))
            common.write_private(cert_file, pki.to_pem(self.ca_cert), mode=0o644)
            log.info("created CA")

        g = self.maabe.group
        if self.store.load("gpp") is None:
            gpp, gmk = self.maabe.setup()
            self.store.save("gmk", to_jsonable(g, gmk))
            self.store.save("gpp", to_jsonable(g, gpp))
            log.info("created global parameters")
        self.gpp = from_jsonable(g, self.store.load("gpp"))

    @property
    def ca_pem(self) -> bytes:
        return pki.to_pem(self.ca_cert)

    def issue(self, name: str, dns_names) -> tuple:
        """Issue a key pair locally (for the CA's own servers)."""
        key = pki.generate_private_key()
        csr = pki.generate_csr(key, pki.make_name(name), dns_names)
        cert = pki.sign_csr(csr, self.ca_cert, self.ca_key)
        return pki.private_key_pem(key), pki.to_pem(cert)

    def own_identity(self, dns_names) -> Identity:
        tls = self.data_dir / "tls"
        cert_file, key_file = tls / "service.crt", tls / "service.key"
        key_pem, cert_pem = self.issue("cert-auth", dns_names)
        common.write_private(key_file, key_pem)
        common.write_private(cert_file, cert_pem, mode=0o644)
        ca_file = self.data_dir / "ca.crt"
        return Identity("cert-auth", cert_file, key_file, ca_file)

    # ------------------------------------------------------------ handlers
    def enroll(self, req: net.Request):
        identity = req.params.get("identity")
        token = req.params.get("token")
        expected = self.tokens.get(identity) if isinstance(identity, str) else None
        if not expected or not isinstance(token, str) or not hmac.compare_digest(expected, token):
            self.events("enroll_refused", identity=str(identity)[:64])
            raise net.Forbidden("enrollment refused")
        try:
            csr = pki.load_csr(str(req.params.get("csr", "")).encode())
        except ValueError as exc:
            raise net.ProtocolError("invalid CSR") from exc
        cns = csr.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if [a.value for a in cns] != [identity]:
            raise net.Forbidden("CSR common name must equal the enrolled identity")
        try:
            sans = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names = sans.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            names = []
        if identity not in names:
            raise net.Forbidden("CSR must carry the identity as a DNS SAN")
        try:
            cert = pki.sign_csr(csr, self.ca_cert, self.ca_key)
        except pki.InvalidCSR as exc:
            raise net.ProtocolError(str(exc)) from exc
        self.events("enrolled", identity=identity)
        return {"cert": pki.to_pem(cert).decode(), "ca": self.ca_pem.decode()}

    def get_gpp(self, req: net.Request):
        return {"gpp": to_jsonable(self.maabe.group, self.gpp)}

    def register_user(self, req: net.Request):
        net.require_peer(req, "data-user")
        username = common.validate_username(req.params.get("username"))
        if self.attr_auth_client is None:
            raise net.ProtocolError("attribute authority not configured")
        g = self.maabe.group
        user_keys, record = self.maabe.register_user(self.gpp)
        # The AA must hold the record before the user can ask for keys.
        self.attr_auth_client.call("add_user", username=username, record=to_jsonable(g, record))
        self.events("user_registered", username=username)
        return {"user_keys": to_jsonable(g, user_keys)}

    def enroll_handlers(self):
        return {"enroll": self.enroll}

    def api_handlers(self):
        return {"get_gpp": self.get_gpp, "register_user": self.register_user}


def build(settings: Settings, enroll_tokens: Dict[str, str], publish_dir: Optional[Path] = None):
    """Create the CA and its two servers (not started)."""
    ca = CertificateAuthority(settings.data_dir, enroll_tokens)
    ident = ca.own_identity(settings.dns_names)
    if publish_dir is not None:  # out-of-band trust anchor for every other service
        common.write_private(Path(publish_dir) / "ca.crt", ca.ca_pem, mode=0o644)
    ca.attr_auth_client = ident.client(settings.endpoints["attr-auth"])
    ca.events = common.EventLog(ident, settings.endpoints["log-node"])
    enroll_srv = net.Server(settings.bind_host, settings.endpoints["cert-auth-enroll"].port,
                            ident.server_context(require_client_cert=False), ca.enroll_handlers(), "cert-auth/enroll")
    api_srv = net.Server(settings.bind_host, settings.endpoints["cert-auth"].port,
                         ident.server_context(), ca.api_handlers(), "cert-auth/api")
    return ca, [enroll_srv, api_srv]


def main() -> None:
    common.configure_logging()
    settings = Settings.from_env("cert-auth")
    tokens = common.parse_pairs(common.env("ENROLL_TOKENS"))
    _, servers = build(settings, tokens, publish_dir=Path(common.env("PKI_DIR", "/pki")))
    common.serve(servers)


if __name__ == "__main__":
    main()
