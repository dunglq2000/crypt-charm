"""attr-auth: the attribute authority.

mTLS API (7100), TLS 1.3:

=================  ==============  =============================================
op                 allowed peers   effect
=================  ==============  =============================================
public_authority   data-owner,     public part of the authority (no SK, no VK)
                   data-user       plus the attribute -> version map
add_user           cert-auth       store the AA record of a newly registered user
issue_keys         data-user       USK for the attributes the *registry* assigns
                                   to the user (never what the client claims)
get_updates        data-user       UKs a user needs to catch up after revocations
revoke             attr-auth       (admin CLI on this host) revoke an attribute
                                   from a user, push UKc to the cloud
=================  ==============  =============================================

Revocation keeps a per-attribute version counter. Each revocation stores the
UKs of every remaining holder and queues the cloud update key (with
``from``/``to`` versions); the queue is pushed to the cloud in order and
retried until acknowledged.
"""

from __future__ import annotations

import argparse
import json
import logging
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

from .. import net
from ..abe import MAABE, from_jsonable, public_authority, to_jsonable
from . import common
from .common import JsonStore, Settings

log = logging.getLogger(__name__)


def normalize(attr: str) -> str:
    """Charm upper-cases attribute names in policies; the registry must match."""
    return attr.strip().upper()


def load_registry(path: Path) -> dict:
    """``{"attributes": [...], "users": {username: [attr, ...]}}`` from a JSON file."""
    return normalize_registry(json.loads(Path(path).read_text("utf-8")))


def normalize_registry(raw: dict) -> dict:
    """Upper-case and sort attribute names; reject users with unknown attributes."""
    attributes = sorted({normalize(a) for a in raw["attributes"]})
    users = {}
    for username, attrs in raw.get("users", {}).items():
        common.validate_username(username)
        attrs = sorted({normalize(a) for a in attrs})
        unknown = set(attrs) - set(attributes)
        if unknown:
            raise ValueError(f"user {username}: unknown attributes {sorted(unknown)}")
        users[username] = attrs
    return {"attributes": attributes, "users": users}


class AttributeAuthority:
    def __init__(self, data_dir: Path, gpp, registry: dict, maabe: Optional[MAABE] = None):
        self.maabe = maabe or MAABE()
        self.g = self.maabe.group
        self.store = JsonStore(data_dir)
        self.lock = threading.RLock()
        self.gpp = gpp
        registry = normalize_registry(registry)
        self.cloud_client: Optional[net.Client] = None
        self.events = common.EventLog(None, None)

        if self.store.load("authority") is None:
            authority = self.maabe.setup_authority(gpp, registry["attributes"])
            self.store.save("authority", to_jsonable(self.g, authority))
            # The registry is copied into state on first start; revocations edit the copy.
            self.store.save("registry", registry)
            self.store.save("versions", {a: 0 for a in registry["attributes"]})
            self.store.save("updates", {})
            self.store.save("records", {})
            self.store.save("pending_cloud", [])
            log.info("authority created with %d attributes", len(registry["attributes"]))
        self.authority = from_jsonable(self.g, self.store.load("authority"))

    # ------------------------------------------------------------ helpers
    def _state(self, name):
        return self.store.load(name)

    def _attributes_of(self, username: str) -> List[str]:
        return self._state("registry")["users"].get(username, [])

    # ------------------------------------------------------------ handlers
    def public_authority(self, req: net.Request):
        net.require_peer(req, "data-owner", "data-user")
        with self.lock:
            return {
                "authority": to_jsonable(self.g, public_authority(self.authority)),
                "versions": self._state("versions"),
            }

    def add_user(self, req: net.Request):
        net.require_peer(req, "cert-auth")
        username = common.validate_username(req.params.get("username"))
        record = from_jsonable(self.g, req.params.get("record"))
        if not isinstance(record, dict) or set(record) != {"pk", "sk"}:
            raise net.ProtocolError("invalid user record")
        with self.lock:
            records = self._state("records")
            # Re-registration replaces the record (and drops the old per-user t).
            records[username] = to_jsonable(self.g, record)
            self.store.save("records", records)
        self.events("user_record_added", username=username)
        return {"attributes": self._attributes_of(username)}

    def issue_keys(self, req: net.Request):
        net.require_peer(req, "data-user")
        username = common.validate_username(req.params.get("username"))
        with self.lock:
            records = self._state("records")
            if username not in records:
                raise net.ProtocolError("user is not registered with the CA")
            attrs = self._attributes_of(username)
            record = from_jsonable(self.g, records[username])
            usk = self.maabe.keygen(self.gpp, self.authority, record, attrs)
            records[username] = to_jsonable(self.g, record)  # keeps t for later keygen
            self.store.save("records", records)
            versions = self._state("versions")
        self.events("keys_issued", username=username, attributes=attrs)
        return {
            "usk": to_jsonable(self.g, usk),
            "attributes": attrs,
            "versions": {a: versions[a] for a in attrs},
        }

    def get_updates(self, req: net.Request):
        """For each attribute the user holds at ``versions[attr]``: the UKs chain to now.

        Attributes no longer assigned to the user are reported in ``revoked``;
        if a needed UKs is missing (e.g. user re-registered) the attribute is
        reported in ``reissue`` and the client should call ``issue_keys``.
        """
        net.require_peer(req, "data-user")
        username = common.validate_username(req.params.get("username"))
        held = req.params.get("versions")
        if not isinstance(held, dict):
            raise net.ProtocolError("versions must be an object")
        with self.lock:
            current = self._state("versions")
            updates = self._state("updates")
            assigned = set(self._attributes_of(username))
        out: Dict[str, list] = {}
        revoked, reissue = [], []
        for attr, version in held.items():
            if attr not in assigned:
                revoked.append(attr)
                continue
            if not isinstance(version, int) or attr not in current:
                reissue.append(attr)
                continue
            chain = []
            for step in updates.get(attr, []):
                if step["to"] <= version:
                    continue
                if username not in step["uks"]:
                    reissue.append(attr)
                    chain = None
                    break
                chain.append({"to": step["to"], "uks": step["uks"][username]})
            if chain:
                out[attr] = chain
        missing = sorted(assigned - set(held))
        return {"updates": out, "revoked": sorted(revoked), "reissue": sorted(set(reissue) | set(missing)),
                "versions": {a: current[a] for a in assigned}}

    def revoke(self, req: net.Request):
        net.require_peer(req, "attr-auth")
        username = common.validate_username(req.params.get("username"))
        attr = normalize(str(req.params.get("attribute", "")))
        with self.lock:
            registry = self._state("registry")
            if attr not in registry["users"].get(username, []):
                raise net.ProtocolError(f"{username} does not hold {attr}")
            registry["users"][username].remove(attr)
            records = {u: from_jsonable(self.g, r) for u, r in self._state("records").items()}
            remaining = {u: records[u] for u, attrs in registry["users"].items()
                         if attr in attrs and u in records}

            cloud_key, uks = self.maabe.revoke(self.authority, attr, remaining)
            versions = self._state("versions")
            old, new = versions[attr], versions[attr] + 1
            versions[attr] = new
            cloud_key.update({"from": old, "to": new})

            updates = self._state("updates")
            updates.setdefault(attr, []).append(
                {"to": new, "uks": {u: to_jsonable(self.g, k) for u, k in uks.items()}})
            pending = self._state("pending_cloud")
            pending.append(to_jsonable(self.g, cloud_key))

            # Persist everything together: the new public key (PK1/PK2) included,
            # so new encryptions immediately use the new version.
            self.store.save("authority", to_jsonable(self.g, self.authority))
            self.store.save("registry", registry)
            self.store.save("versions", versions)
            self.store.save("updates", updates)
            self.store.save("pending_cloud", pending)
        self.events("attribute_revoked", username=username, attribute=attr, version=new)
        pushed = self.push_cloud_updates()
        return {"attribute": attr, "version": new, "remaining_users": sorted(remaining),
                "cloud_updates_pending": len(self._state("pending_cloud")), "pushed": pushed}

    # ------------------------------------------------------------ cloud push
    def push_cloud_updates(self) -> int:
        """Send queued cloud update keys in order; stop at the first failure."""
        if self.cloud_client is None:
            return 0
        sent = 0
        with self.lock:
            pending = self._state("pending_cloud")
            while pending:
                try:
                    self.cloud_client.call("apply_ct_update", cloud_key=pending[0])
                except Exception as exc:  # noqa: BLE001 - retried later
                    log.warning("cloud update not delivered yet: %s", exc)
                    break
                pending.pop(0)
                self.store.save("pending_cloud", pending)
                sent += 1
        return sent

    def start_retry_loop(self, interval: float = 10.0) -> None:
        def loop():
            while True:
                time.sleep(interval)
                self.push_cloud_updates()
        threading.Thread(target=loop, name="attr-auth-cloud-retry", daemon=True).start()

    def handlers(self):
        return {
            "public_authority": self.public_authority,
            "add_user": self.add_user,
            "issue_keys": self.issue_keys,
            "get_updates": self.get_updates,
            "revoke": self.revoke,
        }


def build(settings: Settings, registry: dict):
    ident = common.enroll(settings)
    cert_auth_client = ident.client(settings.endpoints["cert-auth"])
    gpp_json = common.wait_for(lambda: cert_auth_client.call("get_gpp")["gpp"], "global parameters from CA")
    maabe = MAABE()
    aa = AttributeAuthority(settings.data_dir, from_jsonable(maabe.group, gpp_json), registry, maabe)
    aa.cloud_client = ident.client(settings.endpoints["cloud"])
    aa.events = common.EventLog(ident, settings.endpoints["log-node"])
    srv = net.Server(settings.bind_host, settings.endpoints["attr-auth"].port,
                     ident.server_context(), aa.handlers(), "attr-auth")
    return aa, [srv]


def main() -> None:
    common.configure_logging()
    settings = Settings.from_env("attr-auth")
    registry = load_registry(Path(common.env("REGISTRY_FILE", "/config/attributes.json")))
    aa, servers = build(settings, registry)
    aa.start_retry_loop()
    common.serve(servers)


def revoke_cli(argv=None) -> None:
    """``python -m cryptcharm.services.attr_auth revoke <username> <attribute>`` (run on the AA host)."""
    parser = argparse.ArgumentParser(prog="revoke")
    parser.add_argument("username")
    parser.add_argument("attribute")
    args = parser.parse_args(argv)
    settings = Settings.from_env("attr-auth")
    ident = common.enroll(settings)
    ep = settings.endpoints["attr-auth"]
    local = common.Endpoint(ep.name, "127.0.0.1", ep.port)
    print(json.dumps(ident.client(local).call("revoke", username=args.username, attribute=args.attribute),
                     indent=2))


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "revoke":
        revoke_cli(sys.argv[2:])
    else:
        main()
