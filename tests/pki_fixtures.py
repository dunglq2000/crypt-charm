"""Throwaway PKI for tests: a CA plus service certificates written to a directory."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Tuple

from cryptcharm import pki


@dataclass
class ServicePKI:
    root: Path
    ca_file: Path
    _ca: Tuple[object, object]
    _issued: Dict[str, Tuple[Path, Path]]

    @classmethod
    def create(cls, root: Path, name: str = "test CA") -> "ServicePKI":
        root.mkdir(parents=True, exist_ok=True)
        key = pki.generate_private_key()
        cert = pki.generate_ca_certificate(key, pki.make_name(name))
        ca_file = root / "ca.crt"
        ca_file.write_bytes(pki.to_pem(cert))
        return cls(root=root, ca_file=ca_file, _ca=(key, cert), _issued={})

    def issue(self, name: str, dns_names=None) -> Tuple[str, str]:
        """Return (cert_file, key_file) for service ``name`` (SAN = name + localhost)."""
        if name not in self._issued:
            key = pki.generate_private_key()
            csr = pki.generate_csr(key, pki.make_name(name), dns_names or [name, "localhost"])
            cert = pki.sign_csr(csr, self._ca[1], self._ca[0])
            cert_file, key_file = self.root / f"{name}.crt", self.root / f"{name}.key"
            cert_file.write_bytes(pki.to_pem(cert))
            key_file.write_bytes(pki.private_key_pem(key))
            self._issued[name] = (cert_file, key_file)
        c, k = self._issued[name]
        return str(c), str(k)
