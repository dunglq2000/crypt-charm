"""Run the whole system in one process on localhost -- no Docker needed.

    python -m cryptcharm.services.devstack [--root .devstack]

Every service still talks to the others over TLS 1.3 mTLS sockets exactly as in
Docker; only the hostnames become 127.0.0.1 (certificates keep the service
names, which clients verify). Also used by the integration tests.
"""

from __future__ import annotations

import argparse
import json
import secrets
import shutil
import socket
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .. import net
from . import attr_auth, cert_auth, cloud, common, data_owner, data_user, log_node, web
from .common import Endpoint, Settings

REPO = Path(__file__).resolve().parents[3]
# data-user web accounts; their attributes come from config/attributes.json.
WEB_USERS = ("admin", "manager", "user")
SERVICES = ["cert-auth", "attr-auth", "cloud", "log-node", "data-owner", "data-user"]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class Stack:
    root: Path
    tokens: Dict[str, str]
    endpoints: Dict[str, Endpoint]
    servers: List[net.Server] = field(default_factory=list)
    cert_auth: Optional[cert_auth.CertificateAuthority] = None
    attr_auth: Optional[attr_auth.AttributeAuthority] = None
    cloud: Optional[cloud.CloudStore] = None
    log_node: Optional[log_node.LogNode] = None
    data_owner: Optional[data_owner.DataOwner] = None
    data_owner_identity: Optional[common.Identity] = None
    data_user: Optional[data_user.DataUser] = None
    data_user_identity: Optional[common.Identity] = None

    @property
    def ca_file(self) -> Path:
        return self.root / "pki" / "ca.crt"

    def settings(self, name: str) -> Settings:
        return Settings(name=name, data_dir=self.root / name, ca_file=self.ca_file, bind_host="127.0.0.1",
                        enroll_token=self.tokens.get(name, ""), dns_names=[name, "localhost"],
                        endpoints=self.endpoints)

    def admin_revoke(self, username: str, attribute: str):
        """What ``python -m cryptcharm.services.attr_auth revoke`` does on the AA host."""
        ident = common.enroll(self.settings("attr-auth"))
        return ident.client(self.endpoints["attr-auth"]).call("revoke", username=username, attribute=attribute)

    def stop(self) -> None:
        for s in self.servers:
            s.stop()


def start_stack(root: Path, registry: Optional[dict] = None, policies: Optional[dict] = None,
                bank_dir: Optional[Path] = None, fresh: bool = False) -> Stack:
    root = Path(root)
    if fresh and root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)
    tokens_file = root / "tokens.json"
    if tokens_file.exists():
        tokens = json.loads(tokens_file.read_text())
    else:
        tokens = {n: secrets.token_urlsafe(24) for n in SERVICES if n != "cert-auth"}
        common.write_private(tokens_file, json.dumps(tokens).encode())

    endpoints = {svc: Endpoint(svc.replace("-enroll", ""), "127.0.0.1", free_port())
                 for svc in common.DEFAULT_PORTS}
    stack = Stack(root=root, tokens=tokens, endpoints=endpoints)

    def run(servers):
        for s in servers:
            s.start()
        stack.servers.extend(servers)

    stack.cert_auth, servers = cert_auth.build(stack.settings("cert-auth"), tokens, publish_dir=root / "pki")
    run(servers)
    stack.log_node, servers = log_node.build(stack.settings("log-node"))
    run(servers)
    stack.cloud, servers = cloud.build(stack.settings("cloud"))
    run(servers)
    registry = registry or attr_auth.load_registry(REPO / "config" / "attributes.json")
    stack.attr_auth, servers = attr_auth.build(stack.settings("attr-auth"), registry)
    run(servers)
    stack.data_owner, stack.data_owner_identity = data_owner.build(
        stack.settings("data-owner"), bank_dir or REPO / "data" / "bank",
        policies or data_owner.load_policies(str(REPO / "config" / "policies.json")))
    stack.data_user, stack.data_user_identity = data_user.build(stack.settings("data-user"))
    return stack


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=".devstack", type=Path)
    parser.add_argument("--fresh", action="store_true", help="delete previous state first")
    parser.add_argument("--data-owner-port", type=int, default=5000)
    parser.add_argument("--data-user-port", type=int, default=5001)
    args = parser.parse_args()
    common.configure_logging()

    stack = start_stack(args.root, fresh=args.fresh)
    pw_file = args.root / "web-passwords.json"
    passwords = json.loads(pw_file.read_text()) if pw_file.exists() else {}
    if any(u not in passwords for u in WEB_USERS):
        passwords = {u: passwords.get(u) or secrets.token_urlsafe(9) for u in WEB_USERS}
        common.write_private(pw_file, json.dumps(passwords).encode())

    apps = [
        (data_owner.create_app(stack.data_owner, secrets.token_hex(32), {"admin": passwords["admin"]}),
         stack.data_owner_identity, args.data_owner_port),
        (data_user.create_app(stack.data_user, secrets.token_hex(32), passwords),
         stack.data_user_identity, args.data_user_port),
    ]
    for app, ident, port in apps:
        threading.Thread(target=app.run, daemon=True,
                         kwargs=dict(host="127.0.0.1", port=port, ssl_context=web.https_context(ident),
                                     threaded=True, use_reloader=False)).start()

    print(f"""
crypt-charm devstack ({args.root}) -- mọi kết nối dùng TLS 1.3
  data owner: https://localhost:{args.data_owner_port}   (admin / {passwords['admin']})
  data user : https://localhost:{args.data_user_port}   ({', '.join(f'{u} / {passwords[u]}' for u in WEB_USERS)})
  CA để trình duyệt tin cậy: {stack.ca_file}
Lệnh: revoke <username> <ATTRIBUTE>  |  quit
""", flush=True)
    try:
        while True:
            parts = input("> ").split()
            if not parts:
                continue
            if parts[0] == "quit":
                break
            if parts[0] == "revoke" and len(parts) == 3:
                try:
                    print(json.dumps(stack.admin_revoke(parts[1], parts[2]), indent=2))
                except net.RemoteError as exc:
                    print("lỗi:", exc)
            else:
                print("Lệnh: revoke <username> <ATTRIBUTE>  |  quit")
    except (EOFError, KeyboardInterrupt):
        pass
    stack.stop()


if __name__ == "__main__":
    main()
