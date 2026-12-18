"""data-user: portal through which bank staff read encrypted tables.

The portal authenticates staff (password), and for each staff member keeps
their DAC-MACS keys in its own data directory:

* first login: ``register_user`` at the CA (global keys), ``issue_keys`` at
  the AA (attribute key for the attributes the AA's registry assigns);
* every later login / page: ``get_updates`` at the AA, applying UKs for
  revocations of other users and dropping attributes revoked from this user.

Rows the user may not read are shown as "không có quyền" instead of failing
the whole page.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Dict, List, Optional

from flask import redirect, render_template, request, session, url_for

from .. import net
from ..abe import MAABE, PolicyNotSatisfied, from_jsonable, to_jsonable
from ..aes_gcm import DecryptionError
from ..hybrid import EncryptedRow, decrypt_row
from . import common, web
from .common import JsonStore, Settings

log = logging.getLogger(__name__)

PAGE = 50


class DataUser:
    def __init__(self, data_dir: Path, maabe: MAABE, gpp, cert_auth_client: net.Client, attr_auth_client: net.Client,
                 cloud_client: net.Client, events=None):
        self.keys = JsonStore(Path(data_dir) / "users")
        self.maabe = maabe
        self.g = maabe.group
        self.gpp = gpp
        self.cert_auth, self.attr_auth, self.cloud = cert_auth_client, attr_auth_client, cloud_client
        self.events = events or common.EventLog(None, None)

    # ------------------------------------------------------------ keys
    def _issue(self, username: str, state: dict) -> dict:
        res = self.attr_auth.call("issue_keys", username=username)
        state.update(usk=res["usk"], attributes=res["attributes"], versions=res["versions"])
        return state

    def ensure_keys(self, username: str) -> dict:
        """Register / fetch / refresh this user's keys; returns the stored state."""
        common.validate_username(username)
        with self.keys.lock:
            state = self.keys.load(username) or {}
            if "user_keys" not in state:
                state["user_keys"] = self.cert_auth.call("register_user", username=username)["user_keys"]
                state = self._issue(username, state)
            else:
                state = self._sync(username, state)
            self.keys.save(username, state)
        return state

    def _sync(self, username: str, state: dict) -> dict:
        res = self.attr_auth.call("get_updates", username=username, versions=state.get("versions", {}))
        if res["reissue"]:
            return self._issue(username, state)
        usk = from_jsonable(self.g, state["usk"])
        for attr, chain in res["updates"].items():
            for step in chain:
                self.maabe.skupdate(usk, attr, from_jsonable(self.g, step["uks"]))
                state["versions"][attr] = step["to"]
        for attr in res["revoked"]:
            usk["AK"].pop(attr, None)
            state["versions"].pop(attr, None)
            state["attributes"] = [a for a in state["attributes"] if a != attr]
        state["usk"] = to_jsonable(self.g, usk)
        return state

    # ------------------------------------------------------------ data
    def tables(self) -> List[str]:
        return self.cloud.call("list_tables")["tables"]

    def view(self, username: str, table: str, offset: int = 0, limit: int = PAGE) -> dict:
        state = self.ensure_keys(username)
        user_keys = from_jsonable(self.g, state["user_keys"])
        usk = from_jsonable(self.g, state["usk"])
        data = self.cloud.call("get_table", table=table, offset=offset, limit=limit)
        rows: List[Optional[List[str]]] = []
        for wire in data["rows"]:
            row = EncryptedRow(wire["cells"], wire["key"], wire["versions"])
            try:
                rows.append(decrypt_row(self.maabe, self.gpp, user_keys, usk, row, context=table))
            except (PolicyNotSatisfied, DecryptionError):
                rows.append(None)
        readable = sum(r is not None for r in rows)
        self.events("table_viewed", username=username, table=table, rows=len(rows), readable=readable)
        return {"columns": data["columns"], "policy": data["policy"], "total": data["total"],
                "offset": offset, "rows": rows, "attributes": state["attributes"]}


def create_app(data_user: DataUser, secret_key: str, passwords: Dict[str, str]):
    app = web.make_app("data_user", secret_key, passwords)

    @app.route("/", methods=["GET", "POST"])
    @web.login_required
    def home():
        if request.method == "POST":
            return redirect(url_for("view_table", table=request.form.get("table", "")))
        state = data_user.ensure_keys(session["user"])
        return render_template("index.html", user=session["user"], attributes=state["attributes"],
                               tables=data_user.tables())

    @app.route("/table/<table>")
    @web.login_required
    def view_table(table):
        try:
            offset = max(int(request.args.get("offset", 0)), 0)
        except ValueError:
            offset = 0
        try:
            data = data_user.view(session["user"], table, offset)
        except net.RemoteError:
            return redirect(url_for("home"))
        return render_template("view_table.html", user=session["user"], table=table, page=PAGE, **data)

    return app


def build(settings: Settings):
    ident = common.enroll(settings)
    cert_auth_client = ident.client(settings.endpoints["cert-auth"])
    maabe = MAABE()
    gpp = from_jsonable(maabe.group, common.wait_for(lambda: cert_auth_client.call("get_gpp")["gpp"], "GPP"))
    data_user = DataUser(settings.data_dir, maabe, gpp, cert_auth_client, ident.client(settings.endpoints["attr-auth"]),
                     ident.client(settings.endpoints["cloud"]), common.EventLog(ident, settings.endpoints["log-node"]))
    return data_user, ident


def main() -> None:
    common.configure_logging()
    settings = Settings.from_env("data-user")
    data_user, ident = build(settings)
    app = create_app(data_user, common.env("WEB_SECRET_KEY"), common.parse_pairs(common.env("WEB_PASSWORDS")))
    app.run(host=settings.bind_host, port=int(common.env("WEB_PORT", "5001")),
            ssl_context=web.https_context(ident), threaded=True)


if __name__ == "__main__":
    main()
