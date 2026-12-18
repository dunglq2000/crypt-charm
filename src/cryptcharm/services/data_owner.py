"""data-owner (bank-server-app): encrypt the bank database and upload it.

* Source database: a local SQLite file, seeded from ``data/bank`` on first
  start. It never leaves this node, so no network session is involved.
* Before every upload the owner fetches the *current* public authority from
  attr-auth, so rows are always encrypted under the latest attribute versions.
* Web UI (HTTPS, TLS 1.3): choose a table to encrypt/upload, or view the
  plaintext source (this node is inside the bank's trust boundary).
"""

from __future__ import annotations

import csv
import json
import logging
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional

from flask import redirect, render_template, request, session, url_for

from .. import net
from ..abe import MAABE, from_jsonable
from ..hybrid import encrypt_row
from . import common, web
from .cloud import row_to_wire
from .common import Settings

log = logging.getLogger(__name__)

BATCH = 500
DEFAULT_POLICY = "((HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5))"


def seed_source_db(db_path: Path, bank_dir: Path) -> None:
    """Create the SQLite source DB from ``schema.sql`` + ``<Table>.csv`` files (``;``-separated, BOM)."""
    bank_dir = Path(bank_dir)
    meta = json.loads((bank_dir / "tables.json").read_text("utf-8"))
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = db_path.with_suffix(".tmp")
    if tmp.exists():
        tmp.unlink()
    db = sqlite3.connect(str(tmp))
    try:
        db.executescript((bank_dir / "schema.sql").read_text("utf-8"))
        db.execute("PRAGMA foreign_keys = OFF")  # bulk load; integrity checked below
        for table in meta["order"]:
            columns = [r[1] for r in db.execute(f'PRAGMA table_info("{table}")')]
            with (bank_dir / f"{table}.csv").open(encoding="utf-8-sig", newline="") as f:
                rows = [r for r in csv.reader(f, delimiter=";") if r]
            if rows and [c.upper() for c in rows[0]] == [c.upper() for c in columns]:
                rows = rows[1:]  # header line (TransactionLog.csv has none)
            marks = ",".join("?" * len(columns))
            db.executemany(f'INSERT INTO "{table}" VALUES ({marks})', rows)
        db.commit()
        violations = db.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            log.warning("source data has %d foreign key violations", len(violations))
    finally:
        db.close()
    tmp.replace(db_path)


class DataOwner:
    def __init__(self, source_db: Path, tables: List[str], policies: Dict[str, str], maabe: MAABE, gpp,
                 attr_auth_client: net.Client, cloud_client: net.Client, events=None):
        self.db_path = Path(source_db)
        self.tables = list(tables)
        self.policies = policies
        self.maabe = maabe
        self.gpp = gpp
        self.attr_auth = attr_auth_client
        self.cloud = cloud_client
        self.events = events or common.EventLog(None, None)

    def policy_for(self, table: str) -> str:
        return self.policies.get(table) or self.policies.get("default") or DEFAULT_POLICY

    def _check(self, table: str) -> str:
        if table not in self.tables:  # whitelist: the name is interpolated into SQL below
            raise ValueError(f"unknown table {table!r}")
        return table

    def read_table(self, table: str, limit: Optional[int] = None):
        table = self._check(table)
        db = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        try:
            cur = db.execute(f'SELECT * FROM "{table}"' + (" LIMIT ?" if limit else ""),
                             (limit,) if limit else ())
            columns = [d[0] for d in cur.description]
            return columns, cur.fetchall()
        finally:
            db.close()

    def encrypt_table(self, table: str) -> int:
        columns, rows = self.read_table(table)
        pub = self.attr_auth.call("public_authority")
        authority = from_jsonable(self.maabe.group, pub["authority"])
        versions = pub["versions"]
        policy = self.policy_for(table)
        enc = [encrypt_row(self.maabe, self.gpp, authority, policy, row, context=table, versions=versions)
               for row in rows]
        for start in range(0, max(len(enc), 1), BATCH):
            self.cloud.call("put_table", table=table, columns=columns, policy=policy,
                            rows=[row_to_wire(r) for r in enc[start:start + BATCH]], replace=start == 0)
        self.events("table_uploaded", table=table, rows=len(enc), policy=policy)
        return len(enc)


def create_app(owner: DataOwner, secret_key: str, passwords: Dict[str, str]):
    app = web.make_app("data_owner", secret_key, passwords)

    @app.route("/", methods=["GET", "POST"])
    @web.login_required
    def home():
        message = None
        if request.method == "POST":
            table = request.form.get("table", "")
            if table not in owner.tables:
                message = "Bảng không hợp lệ"
            else:
                n = owner.encrypt_table(table)
                message = f"Đã mã hóa và tải lên {n} dòng của bảng {table}"
        return render_template("index.html", tables=owner.tables, message=message, user=session["user"])

    @app.route("/view/<table>")
    @web.login_required
    def view_table(table):
        if table not in owner.tables:
            return redirect(url_for("home"))
        columns, rows = owner.read_table(table, limit=200)
        return render_template("view_table.html", table=table, tables=owner.tables, columns=columns, rows=rows)

    return app


def load_policies(path: Optional[str]) -> Dict[str, str]:
    if not path or not Path(path).exists():
        return {"default": DEFAULT_POLICY}
    return json.loads(Path(path).read_text("utf-8"))


def build(settings: Settings, bank_dir: Path, policies: Dict[str, str]):
    ident = common.enroll(settings)
    db_path = settings.data_dir / "bank.sqlite3"
    if not db_path.exists():
        seed_source_db(db_path, bank_dir)
    tables = json.loads((Path(bank_dir) / "tables.json").read_text("utf-8"))["order"]
    cert_auth_client = ident.client(settings.endpoints["cert-auth"])
    maabe = MAABE()
    gpp = from_jsonable(maabe.group, common.wait_for(lambda: cert_auth_client.call("get_gpp")["gpp"], "GPP"))
    owner = DataOwner(db_path, tables, policies, maabe, gpp,
                      ident.client(settings.endpoints["attr-auth"]), ident.client(settings.endpoints["cloud"]),
                      common.EventLog(ident, settings.endpoints["log-node"]))
    return owner, ident


def main() -> None:
    common.configure_logging()
    settings = Settings.from_env("data-owner")
    owner, ident = build(settings, Path(common.env("BANK_DIR", "/app/data/bank")),
                         load_policies(common.env("POLICY_FILE", "/config/policies.json")))
    app = create_app(owner, common.env("WEB_SECRET_KEY"), common.parse_pairs(common.env("WEB_PASSWORDS")))
    app.run(host=settings.bind_host, port=int(common.env("WEB_PORT", "5000")),
            ssl_context=web.https_context(ident), threaded=True)


if __name__ == "__main__":
    main()
