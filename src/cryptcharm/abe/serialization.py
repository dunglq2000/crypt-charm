"""JSON (de)serialization of nested structures that contain Charm pairing elements.

Every pairing element becomes ``{"$e": "<group.serialize() text>"}`` and every
tuple becomes ``{"$t": [...]}``, so any key, ciphertext or update key of the
scheme round-trips through one pair of functions -- no per-structure helpers.
"""

from __future__ import annotations

import json
from typing import Any

from charm.core.math.pairing import pc_element
from charm.toolbox.pairinggroup import PairingGroup

_ELEM = "$e"
_TUPLE = "$t"


def to_jsonable(group: PairingGroup, obj: Any) -> Any:
    if isinstance(obj, pc_element):
        return {_ELEM: group.serialize(obj).decode("ascii")}
    if isinstance(obj, tuple):
        return {_TUPLE: [to_jsonable(group, v) for v in obj]}
    if isinstance(obj, list):
        return [to_jsonable(group, v) for v in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"dict keys must be str, got {type(k).__name__}")
            if k in (_ELEM, _TUPLE):
                raise ValueError(f"reserved key {k!r}")
            out[k] = to_jsonable(group, v)
        return out
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    raise TypeError(f"cannot serialize {type(obj).__name__}")


def from_jsonable(group: PairingGroup, obj: Any) -> Any:
    if isinstance(obj, dict):
        if set(obj) == {_ELEM}:
            return group.deserialize(obj[_ELEM].encode("ascii"))
        if set(obj) == {_TUPLE}:
            return tuple(from_jsonable(group, v) for v in obj[_TUPLE])
        return {k: from_jsonable(group, v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [from_jsonable(group, v) for v in obj]
    return obj


def dumps(group: PairingGroup, obj: Any) -> str:
    return json.dumps(to_jsonable(group, obj), sort_keys=True, separators=(",", ":"))


def loads(group: PairingGroup, text: str | bytes) -> Any:
    return from_jsonable(group, json.loads(text))
