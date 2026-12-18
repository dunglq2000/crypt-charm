"""Plumbing shared by every service: settings, state files, enrollment, logging."""

from __future__ import annotations

import datetime as _dt
import json
import logging
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .. import net, pki

log = logging.getLogger("cryptcharm.services")

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")

# Default service endpoints (host = docker service name).
DEFAULT_PORTS = {
    "cert-auth": 7001,
    "cert-auth-enroll": 7000,
    "attr-auth": 7100,
    "cloud": 7200,
    "log-node": 7400,
}


# ------------------------------------------------------------------ settings
def env(name: str, default: Optional[str] = None) -> str:
    value = os.environ.get(name, default)
    if value is None:
        raise RuntimeError(f"missing required environment variable {name}")
    return value


def parse_pairs(text: str, sep: str = ",") -> Dict[str, str]:
    """``"a=1,b=2"`` -> ``{"a": "1", "b": "2"}``."""
    out = {}
    for item in filter(None, (p.strip() for p in text.split(sep))):
        key, _, value = item.partition("=")
        if not value:
            raise ValueError(f"expected key=value, got {item!r}")
        out[key.strip()] = value.strip()
    return out


@dataclass
class Endpoint:
    """Where a service listens (``host``) and the name its certificate carries."""

    name: str
    host: str
    port: int


@dataclass
class Settings:
    name: str
    data_dir: Path
    ca_file: Path
    bind_host: str = "0.0.0.0"
    enroll_token: str = ""
    dns_names: List[str] = field(default_factory=list)
    endpoints: Dict[str, Endpoint] = field(default_factory=dict)

    @classmethod
    def from_env(cls, name: str) -> "Settings":
        endpoints = {}
        for svc, port in DEFAULT_PORTS.items():
            key = svc.upper().replace("-", "_")
            host_name = svc.replace("-enroll", "")
            endpoints[svc] = Endpoint(
                name=host_name,
                host=os.environ.get(f"{key}_HOST", host_name),
                port=int(os.environ.get(f"{key}_PORT", port)),
            )
        extra = [d for d in os.environ.get("SERVICE_DNS", "").split(",") if d]
        return cls(
            name=name,
            data_dir=Path(env("DATA_DIR", "/data")),
            ca_file=Path(env("CA_FILE", "/pki/ca.crt")),
            bind_host=env("BIND_HOST", "0.0.0.0"),
            enroll_token=os.environ.get("ENROLL_TOKEN", ""),
            dns_names=[name, *extra],
            endpoints=endpoints,
        )


# ------------------------------------------------------------------ state
class JsonStore:
    """JSON documents in a directory; atomic writes, owner-only permissions."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()

    def path(self, name: str) -> Path:
        return self.root / f"{name}.json"

    def load(self, name: str, default: Any = None) -> Any:
        p = self.path(name)
        if not p.exists():
            return default
        return json.loads(p.read_text("utf-8"))

    def save(self, name: str, obj: Any) -> None:
        write_private(self.path(name), json.dumps(obj, ensure_ascii=False, indent=1).encode("utf-8"))


def write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def wait_for(predicate: Callable[[], Any], what: str, timeout: float = 120.0, interval: float = 0.5):
    """Retry ``predicate`` until it returns truthy without raising."""
    deadline = time.monotonic() + timeout
    last: Optional[BaseException] = None
    while time.monotonic() < deadline:
        try:
            result = predicate()
            if result:
                return result
        except Exception as exc:  # noqa: BLE001 - retried, last one is reported
            last = exc
        time.sleep(interval)
    raise TimeoutError(f"timed out waiting for {what}: {last!r}")


# ------------------------------------------------------------------ identity
@dataclass
class Identity:
    """This service's TLS key pair, issued by the system CA."""

    name: str
    cert_file: Path
    key_file: Path
    ca_file: Path

    def server_context(self, require_client_cert: bool = True):
        return net.server_context(str(self.cert_file), str(self.key_file), str(self.ca_file), require_client_cert)

    def client(self, endpoint: Endpoint) -> net.Client:
        ctx = net.client_context(str(self.ca_file), str(self.cert_file), str(self.key_file))
        return net.Client(endpoint.host, endpoint.port, ctx, server_name=endpoint.name)


RENEW_BEFORE = _dt.timedelta(days=7)


def _usable(cert_file: Path, ca_file: Path) -> bool:
    if not (cert_file.exists() and ca_file.exists()):
        return False
    cert = pki.load_certificate(cert_file.read_bytes())
    ca = pki.load_certificate(ca_file.read_bytes())
    now = _dt.datetime.now(_dt.timezone.utc)
    return pki.verify_certificate(cert, ca) and cert.not_valid_after_utc - now > RENEW_BEFORE


def enroll(settings: Settings, timeout: float = 120.0) -> Identity:
    """Obtain (or reuse) a certificate for ``settings.name`` from the CA enrollment port.

    The enrollment port is TLS 1.3 server-auth only: the CA certificate in
    ``settings.ca_file`` (provisioned out of band) authenticates the CA, the
    enrollment token authenticates us.
    """
    tls_dir = settings.data_dir / "tls"
    ident = Identity(settings.name, tls_dir / "service.crt", tls_dir / "service.key", settings.ca_file)
    wait_for(settings.ca_file.exists, f"CA certificate at {settings.ca_file}", timeout)
    if _usable(ident.cert_file, settings.ca_file):
        return ident

    key = pki.generate_private_key()
    csr = pki.generate_csr(key, pki.make_name(settings.name), settings.dns_names)
    ep = settings.endpoints["cert-auth-enroll"]
    client = net.Client(ep.host, ep.port, net.client_context(str(settings.ca_file)), server_name=ep.name)
    result = wait_for(
        lambda: client.call("enroll", identity=settings.name, token=settings.enroll_token,
                            csr=pki.to_pem(csr).decode()),
        "CA enrollment", timeout,
    )
    write_private(ident.key_file, pki.private_key_pem(key))
    write_private(ident.cert_file, result["cert"].encode(), mode=0o644)
    log.info("%s: enrolled with CA", settings.name)
    return ident


# ------------------------------------------------------------------ event log
class EventLog:
    """Best-effort audit events to log-node over mTLS; never raises."""

    def __init__(self, identity: Optional[Identity], endpoint: Optional[Endpoint]):
        self._client = identity.client(endpoint) if identity and endpoint else None

    def __call__(self, event: str, **fields) -> None:
        log.info("event %s %s", event, fields)
        if self._client is None:
            return
        try:
            self._client.call("log", event=event, fields=fields)
        except Exception as exc:  # noqa: BLE001
            log.warning("could not reach log-node: %s", exc)


def validate_username(username: Any) -> str:
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        raise net.ProtocolError("invalid username")
    return username


def configure_logging() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def serve(servers: List[net.Server]) -> None:
    """Run several servers until interrupted."""
    for s in servers:
        s.start()
        log.info("%s listening on %s:%d (TLS 1.3)", s.name, s.host, s.port)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        for s in servers:
            s.stop()


def split_identity_files(data_dir: Path) -> Tuple[Path, Path]:
    return data_dir / "tls" / "service.crt", data_dir / "tls" / "service.key"
