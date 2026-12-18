"""cloud: honest-but-curious storage of encrypted tables (SQLite).

mTLS API (7200), TLS 1.3:

===============  =====================  ==========================================
op               allowed peers          effect
===============  =====================  ==========================================
put_table        data-owner             replace a table's encrypted rows
list_tables      data-owner, data-user  names of stored tables
get_table        data-owner, data-user  columns + encrypted rows of one table
apply_ct_update  attr-auth              DAC-MACS ciphertext update after revocation
===============  =====================  ==========================================

The cloud never sees a plaintext cell or a content key. Column names and the
policy are stored in clear (the original design exposed them too).
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
from pathlib import Path
from typing import List, Optional

from .. import net
from ..abe import MAABE, from_jsonable
from ..hybrid import EncryptedRow, apply_cloud_update
from . import common
from .common import Settings

log = logging.getLogger(__name__)

MAX_PAGE = 1000
TABLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS enc_tables (
    name    TEXT PRIMARY KEY,
    columns TEXT NOT NULL,
    policy  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enc_rows (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    table_name TEXT NOT NULL REFERENCES enc_tables(name) ON DELETE CASCADE,
    cells      TEXT NOT NULL,
    key_ct     TEXT NOT NULL,
    versions   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS enc_rows_table ON enc_rows(table_name);
"""


def table_name(value) -> str:
    if not isinstance(value, str) or not TABLE_RE.match(value):
        raise net.ProtocolError("invalid table name")
    return value


def _row_from_wire(obj) -> EncryptedRow:
    if not isinstance(obj, dict):
        raise net.ProtocolError("row must be an object")
    cells, key, versions = obj.get("cells"), obj.get("key"), obj.get("versions", {})
    if not (isinstance(cells, list) and all(isinstance(c, str) for c in cells) and isinstance(key, str)
            and isinstance(versions, dict) and all(isinstance(v, int) for v in versions.values())):
        raise net.ProtocolError("malformed encrypted row")
    return EncryptedRow(cells=cells, key=key, versions=versions)


def row_to_wire(row: EncryptedRow) -> dict:
    return {"cells": row.cells, "key": row.key, "versions": row.versions}


class CloudStore:
    def __init__(self, db_path: Path, maabe: Optional[MAABE] = None):
        self.maabe = maabe or MAABE()
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(db_path), check_same_thread=False)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()
        self.events = common.EventLog(None, None)

    # ------------------------------------------------------------ storage
    def put_table(self, name: str, columns: List[str], policy: str, rows: List[EncryptedRow],
                  replace: bool = True) -> None:
        """``replace=False`` appends a batch to a table created by an earlier call."""
        with self.lock, self.db:
            if replace:
                self.db.execute("DELETE FROM enc_rows WHERE table_name = ?", (name,))
                self.db.execute("DELETE FROM enc_tables WHERE name = ?", (name,))
                self.db.execute("INSERT INTO enc_tables(name, columns, policy) VALUES (?, ?, ?)",
                                (name, json.dumps(columns), policy))
            else:
                meta = self.db.execute("SELECT columns, policy FROM enc_tables WHERE name = ?", (name,)).fetchone()
                if meta is None or json.loads(meta[0]) != columns or meta[1] != policy:
                    raise net.ProtocolError("append batch does not match the stored table")
            self.db.executemany(
                "INSERT INTO enc_rows(table_name, cells, key_ct, versions) VALUES (?, ?, ?, ?)",
                [(name, json.dumps(r.cells), r.key, json.dumps(r.versions)) for r in rows],
            )

    def tables(self) -> List[str]:
        with self.lock:
            return [r[0] for r in self.db.execute("SELECT name FROM enc_tables ORDER BY name")]

    def get_table(self, name: str, offset: int = 0, limit: int = -1):
        with self.lock:
            meta = self.db.execute("SELECT columns, policy FROM enc_tables WHERE name = ?", (name,)).fetchone()
            if meta is None:
                return None
            total = self.db.execute("SELECT COUNT(*) FROM enc_rows WHERE table_name = ?", (name,)).fetchone()[0]
            rows = self.db.execute(
                "SELECT cells, key_ct, versions FROM enc_rows WHERE table_name = ? ORDER BY id LIMIT ? OFFSET ?",
                (name, limit, offset),
            ).fetchall()
        return {
            "columns": json.loads(meta[0]),
            "policy": meta[1],
            "total": total,
            "rows": [EncryptedRow(json.loads(c), k, json.loads(v)) for c, k, v in rows],
        }

    def apply_update(self, cloud_key) -> int:
        """Re-encrypt every row still at ``cloud_key['from']`` for its attribute."""
        updated = 0
        with self.lock, self.db:
            for row_id, cells, key, versions in self.db.execute(
                    "SELECT id, cells, key_ct, versions FROM enc_rows").fetchall():
                new = apply_cloud_update(self.maabe, EncryptedRow(json.loads(cells), key, json.loads(versions)),
                                         cloud_key)
                if new is not None:
                    self.db.execute("UPDATE enc_rows SET key_ct = ?, versions = ? WHERE id = ?",
                                    (new.key, json.dumps(new.versions), row_id))
                    updated += 1
        return updated

    # ------------------------------------------------------------ handlers
    def h_put_table(self, req: net.Request):
        net.require_peer(req, "data-owner")
        name = table_name(req.params.get("table"))
        columns = req.params.get("columns")
        policy = req.params.get("policy")
        if not (isinstance(columns, list) and all(isinstance(c, str) for c in columns) and isinstance(policy, str)):
            raise net.ProtocolError("columns must be strings and policy a string")
        rows = [_row_from_wire(r) for r in req.params.get("rows", [])]
        if any(len(r.cells) != len(columns) for r in rows):
            raise net.ProtocolError("row width does not match columns")
        replace = req.params.get("replace", True)
        if not isinstance(replace, bool):
            raise net.ProtocolError("replace must be a boolean")
        self.put_table(name, columns, policy, rows, replace)
        self.events("table_stored", table=name, rows=len(rows))
        return {"rows": len(rows)}

    def h_list_tables(self, req: net.Request):
        net.require_peer(req, "data-owner", "data-user")
        return {"tables": self.tables()}

    def h_get_table(self, req: net.Request):
        net.require_peer(req, "data-owner", "data-user")
        offset, limit = req.params.get("offset", 0), req.params.get("limit", MAX_PAGE)
        if not (isinstance(offset, int) and isinstance(limit, int) and offset >= 0 and 1 <= limit <= MAX_PAGE):
            raise net.ProtocolError(f"offset must be >= 0 and 1 <= limit <= {MAX_PAGE}")
        data = self.get_table(table_name(req.params.get("table")), offset, limit)
        if data is None:
            raise net.ProtocolError("no such table")
        return {"columns": data["columns"], "policy": data["policy"], "total": data["total"],
                "offset": offset, "rows": [row_to_wire(r) for r in data["rows"]]}

    def h_apply_ct_update(self, req: net.Request):
        net.require_peer(req, "attr-auth")
        cloud_key = from_jsonable(self.maabe.group, req.params.get("cloud_key"))
        if not (isinstance(cloud_key, dict) and {"attribute", "UKc", "from", "to"} <= set(cloud_key)):
            raise net.ProtocolError("malformed cloud update key")
        n = self.apply_update(cloud_key)
        self.events("ciphertexts_updated", attribute=cloud_key["attribute"], to=cloud_key["to"], rows=n)
        return {"updated": n}

    def handlers(self):
        return {"put_table": self.h_put_table, "list_tables": self.h_list_tables,
                "get_table": self.h_get_table, "apply_ct_update": self.h_apply_ct_update}


def build(settings: Settings):
    ident = common.enroll(settings)
    store = CloudStore(settings.data_dir / "cloud.sqlite3")
    store.events = common.EventLog(ident, settings.endpoints["log-node"])
    srv = net.Server(settings.bind_host, settings.endpoints["cloud"].port, ident.server_context(),
                     store.handlers(), "cloud")
    return store, [srv]


def main() -> None:
    common.configure_logging()
    _, servers = build(Settings.from_env("cloud"))
    common.serve(servers)


if __name__ == "__main__":
    main()
