"""log-node: append-only audit log over mTLS (7400), TLS 1.3.

``log`` (any authenticated peer): ``{event, fields}`` is stored as one JSON line
together with the *verified* peer name -- a node cannot log as another node.
"""

from __future__ import annotations

import datetime as _dt
import json
import threading
from pathlib import Path

from .. import net
from . import common
from .common import Settings


class LogNode:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()

    def h_log(self, req: net.Request):
        event = req.params.get("event")
        fields = req.params.get("fields", {})
        if not isinstance(event, str) or not isinstance(fields, dict):
            raise net.ProtocolError("event must be a string and fields an object")
        line = json.dumps({
            "time": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds"),
            "peer": req.peer,
            "event": event[:128],
            "fields": fields,
        }, ensure_ascii=False)
        with self.lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        return None

    def handlers(self):
        return {"log": self.h_log}


def build(settings: Settings):
    ident = common.enroll(settings)
    node = LogNode(settings.data_dir / "events.jsonl")
    srv = net.Server(settings.bind_host, settings.endpoints["log-node"].port, ident.server_context(),
                     node.handlers(), "log-node")
    return node, [srv]


def main() -> None:
    common.configure_logging()
    _, servers = build(Settings.from_env("log-node"))
    common.serve(servers)


if __name__ == "__main__":
    main()
