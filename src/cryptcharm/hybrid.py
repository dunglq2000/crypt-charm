"""Hybrid encryption of table rows: AES-GCM per cell, content key under CP-ABE.

A row ``[v0, v1, ...]`` becomes ``EncryptedRow(cells=[b64, ...], key=<json>)``:

* a fresh GT element ``k`` is drawn per row and encrypted with CP-ABE under
  the row policy -- that ciphertext is ``key`` (the only part the cloud
  rewrites on revocation);
* the AES-128 key is ``SHA-256(domain || serialize(k))[:16]``;
* each cell is AES-GCM encrypted with associated data ``"<context>|<index>"``,
  so the cloud cannot move a cell to another column or table unnoticed.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import List, Sequence

from . import aes_gcm
from .abe import MAABE, dumps, loads, random_content_key

_KDF_DOMAIN = b"cryptcharm/row-key/v1\x00"


@dataclass
class EncryptedRow:
    cells: List[str]  # base64(nonce || ct || tag)
    key: str          # JSON-serialized CP-ABE ciphertext of the content key


def derive_aes_key(maabe: MAABE, content_key) -> bytes:
    return hashlib.sha256(_KDF_DOMAIN + maabe.group.serialize(content_key)).digest()[:16]


def _aad(context: str, index: int) -> bytes:
    return f"{context}|{index}".encode()


def encrypt_row(maabe: MAABE, GPP, authority, policy: str, values: Sequence, context: str = "") -> EncryptedRow:
    """``None`` cells are stored as the empty string; other values via ``str()``."""
    k = random_content_key(maabe.group)
    aes_key = derive_aes_key(maabe, k)
    cells = []
    for i, value in enumerate(values):
        text = "" if value is None else str(value)
        blob = aes_gcm.encrypt(aes_key, text.encode("utf-8"), _aad(context, i))
        cells.append(base64.b64encode(blob).decode("ascii"))
    key_ct = maabe.encrypt(GPP, policy, k, authority)
    return EncryptedRow(cells=cells, key=dumps(maabe.group, key_ct))


def decrypt_row(maabe: MAABE, GPP, user_keys, USK, row: EncryptedRow, context: str = "") -> List[str]:
    """Raises :class:`~cryptcharm.abe.PolicyNotSatisfied` or :class:`~cryptcharm.aes_gcm.DecryptionError`."""
    k = maabe.decrypt(GPP, loads(maabe.group, row.key), user_keys, USK)
    aes_key = derive_aes_key(maabe, k)
    return [
        aes_gcm.decrypt(aes_key, base64.b64decode(cell), _aad(context, i)).decode("utf-8")
        for i, cell in enumerate(row.cells)
    ]


def update_row_key(maabe: MAABE, key: str, cloud_key) -> str:
    """Cloud side of revocation: rewrite one row's key ciphertext."""
    CT = loads(maabe.group, key)
    maabe.ctupdate(CT, cloud_key)
    return dumps(maabe.group, CT)
