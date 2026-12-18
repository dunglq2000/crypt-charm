"""TLS 1.3-only request/response transport between services.

Wire format: every message is a frame ``uint32 big-endian length || UTF-8 JSON``.
A client opens a connection, sends ``{"op": ..., "params": {...}}`` and reads
``{"ok": true, "result": ...}`` or ``{"ok": false, "error": ...}``.

Rules enforced here (see CLAUDE.md):

* both sides pin ``minimum_version = maximum_version = TLSv1_3``;
* servers on service ports require a client certificate issued by the
  system CA (mTLS); only the CA enrollment port accepts anonymous clients;
* clients always verify the server certificate and its hostname (SAN).

Handlers receive a :class:`Request` whose ``peer`` is the common name of the
verified client certificate (``None`` on the enrollment port), and use
:func:`require_peer` for authorization.
"""

from __future__ import annotations

import json
import logging
import socket
import socketserver
import ssl
import struct
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional

log = logging.getLogger(__name__)

MAX_FRAME = 16 * 1024 * 1024
_LEN = struct.Struct(">I")
DEFAULT_TIMEOUT = 30.0


class ProtocolError(Exception):
    """Malformed frame or request. Message is sent back to the client."""


class Forbidden(ProtocolError):
    """Authenticated peer is not allowed to call this operation."""


class RemoteError(Exception):
    """The server answered ``ok: false``."""


# ------------------------------------------------------------------ TLS contexts
def _pin_tls13(ctx: ssl.SSLContext) -> ssl.SSLContext:
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def server_context(cert_file: str, key_file: str, ca_file: Optional[str] = None,
                   require_client_cert: bool = True) -> ssl.SSLContext:
    ctx = _pin_tls13(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    ctx.load_cert_chain(cert_file, key_file)
    if require_client_cert:
        if not ca_file:
            raise ValueError("mTLS server needs ca_file")
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(ca_file)
    return ctx


def client_context(ca_file: str, cert_file: Optional[str] = None,
                   key_file: Optional[str] = None) -> ssl.SSLContext:
    ctx = _pin_tls13(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))  # CERT_REQUIRED + check_hostname
    ctx.load_verify_locations(ca_file)
    if cert_file:
        ctx.load_cert_chain(cert_file, key_file)
    return ctx


# ------------------------------------------------------------------ framing
def send_frame(sock, obj: Any) -> None:
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_FRAME:
        raise ProtocolError("frame too large")
    sock.sendall(_LEN.pack(len(data)) + data)


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return bytes(buf)


def recv_frame(sock) -> Any:
    (length,) = _LEN.unpack(_recv_exact(sock, _LEN.size))
    if length > MAX_FRAME:
        raise ProtocolError("frame too large")
    try:
        return json.loads(_recv_exact(sock, length).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("invalid JSON") from exc


# ------------------------------------------------------------------ server
@dataclass
class Request:
    op: str
    params: Dict[str, Any]
    peer: Optional[str]


Handler = Callable[[Request], Any]


def require_peer(req: Request, *allowed: str) -> None:
    if req.peer not in allowed:
        raise Forbidden(f"{req.op!r} not allowed for peer {req.peer!r}")


def peer_common_name(tls_sock: ssl.SSLSocket) -> Optional[str]:
    cert = tls_sock.getpeercert()
    if not cert:
        return None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


class _ThreadingServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@dataclass
class Server:
    """Threaded TLS 1.3 server dispatching ``op`` to ``handlers``."""

    host: str
    port: int
    ssl_context: ssl.SSLContext
    handlers: Dict[str, Handler]
    name: str = "server"
    timeout: float = DEFAULT_TIMEOUT
    _server: Optional[_ThreadingServer] = field(default=None, init=False, repr=False)

    def _make(self) -> _ThreadingServer:
        outer = self

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self):
                raw = self.request
                raw.settimeout(outer.timeout)
                try:
                    tls = outer.ssl_context.wrap_socket(raw, server_side=True)
                except (ssl.SSLError, OSError) as exc:
                    log.info("%s: TLS handshake from %s refused: %s", outer.name, self.client_address, exc)
                    return
                try:
                    outer._serve_connection(tls)
                finally:
                    try:
                        tls.close()
                    except OSError:
                        pass

        return _ThreadingServer((self.host, self.port), _Handler)

    def _serve_connection(self, tls: ssl.SSLSocket) -> None:
        peer = peer_common_name(tls)
        while True:
            try:
                msg = recv_frame(tls)
            except (EOFError, ConnectionError, socket.timeout, ssl.SSLError):
                return
            except ProtocolError as exc:
                self._reply(tls, {"ok": False, "error": str(exc)})
                return
            self._reply(tls, self._dispatch(msg, peer))

    def _dispatch(self, msg: Any, peer: Optional[str]) -> Dict[str, Any]:
        if not isinstance(msg, dict) or not isinstance(msg.get("op"), str):
            return {"ok": False, "error": "request must be {op, params}"}
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            return {"ok": False, "error": "params must be an object"}
        handler = self.handlers.get(msg["op"])
        if handler is None:
            return {"ok": False, "error": f"unknown op {msg['op']!r}"}
        req = Request(op=msg["op"], params=params, peer=peer)
        try:
            return {"ok": True, "result": handler(req)}
        except ProtocolError as exc:
            log.warning("%s: %s from %s: %s", self.name, req.op, peer, exc)
            return {"ok": False, "error": str(exc)}
        except Exception:  # never leak internals to the peer
            log.exception("%s: %s from %s failed", self.name, req.op, peer)
            return {"ok": False, "error": "internal error"}

    @staticmethod
    def _reply(tls, obj) -> None:
        try:
            send_frame(tls, obj)
        except (OSError, ssl.SSLError):
            pass

    # lifecycle
    def start(self) -> "Server":
        """Bind and serve in a background thread (port 0 picks a free port)."""
        self._server = self._make()
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, name=f"{self.name}:{self.port}",
                         daemon=True).start()
        return self

    def serve_forever(self) -> None:
        self._server = self._make()
        self.port = self._server.server_address[1]
        self._server.serve_forever()

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()


# ------------------------------------------------------------------ client
@dataclass
class Client:
    """Connects to ``address`` but verifies the certificate for ``server_name``."""

    host: str
    port: int
    ssl_context: ssl.SSLContext
    server_name: Optional[str] = None
    timeout: float = DEFAULT_TIMEOUT

    def call(self, op: str, **params) -> Any:
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as raw:
            with self.ssl_context.wrap_socket(raw, server_hostname=self.server_name or self.host) as tls:
                send_frame(tls, {"op": op, "params": params})
                resp = recv_frame(tls)
        if not isinstance(resp, dict) or "ok" not in resp:
            raise ProtocolError("malformed response")
        if not resp["ok"]:
            raise RemoteError(resp.get("error", "unknown error"))
        return resp.get("result")
