"""Hybrid encryption of table rows: AES-GCM per cell, content key under CP-ABE.

A row ``[v0, v1, ...]`` becomes ``EncryptedRow(cells=[b64, ...], key=<json>)``:

* a fresh GT element ``k`` is drawn per row and encrypted with CP-ABE under
  the row policy -- that ciphertext is ``key`` (the only part the cloud
  rewrites on revocation);
* the AES-128 key is ``SHA-256(domain || serialize(k))[:16]``;
* each cell is AES-GCM encrypted with associated data ``"<context>|<index>"``,
  so the cloud cannot move a cell to another column or table unnoticed;
* ``versions`` records, for every attribute in the policy, the version of that
  attribute's public key used to encrypt. A cloud update key for version
  ``n -> n+1`` is applied only to rows at version ``n``: applying it to a row
  encrypted after the revocation (already at ``n+1``) would corrupt it.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field, replace
from typing import Dict, List, Mapping, Optional, Sequence

from . import aes_gcm
from .abe import MAABE, dumps, loads, random_content_key

_KDF_DOMAIN = b"cryptcharm/row-key/v1\x00"


@dataclass
class EncryptedRow:
    cells: List[str]  # base64(nonce || ct || tag)
    key: str          # JSON-serialized CP-ABE ciphertext of the content key
    versions: Dict[str, int] = field(default_factory=dict)  # attribute -> key version


def derive_aes_key(maabe: MAABE, content_key) -> bytes:
    return hashlib.sha256(_KDF_DOMAIN + maabe.group.serialize(content_key)).digest()[:16]


def _aad(context: str, index: int) -> bytes:
    return f"{context}|{index}".encode()


def policy_attributes(maabe: MAABE, policy: str) -> List[str]:
    """Distinct attribute names of a policy (Charm upper-cases them)."""
    names = [maabe.util.strip_index(a) for a in maabe.util.getAttributeList(maabe.util.createPolicy(policy))]
    return sorted(set(names))


def encrypt_row(maabe: MAABE, GPP, authority, policy: str, values: Sequence, context: str = "",
                versions: Optional[Mapping[str, int]] = None) -> EncryptedRow:
    """``None`` cells are stored as the empty string; other values via ``str()``.

    ``versions`` is the authority's attribute -> version map at the time
    ``authority`` was fetched; the row keeps the entries its policy uses.
    """
    k = random_content_key(maabe.group)
    aes_key = derive_aes_key(maabe, k)
    cells = []
    for i, value in enumerate(values):
        text = "" if value is None else str(value)
        blob = aes_gcm.encrypt(aes_key, text.encode("utf-8"), _aad(context, i))
        cells.append(base64.b64encode(blob).decode("ascii"))
    key_ct = maabe.encrypt(GPP, policy, k, authority)
    used = {a: int((versions or {}).get(a, 0)) for a in policy_attributes(maabe, policy)}
    return EncryptedRow(cells=cells, key=dumps(maabe.group, key_ct), versions=used)


def decrypt_row(maabe: MAABE, GPP, user_keys, USK, row: EncryptedRow, context: str = "") -> List[str]:
    """Raises :class:`~cryptcharm.abe.PolicyNotSatisfied` or :class:`~cryptcharm.aes_gcm.DecryptionError`."""
    k = maabe.decrypt(GPP, loads(maabe.group, row.key), user_keys, USK)
    aes_key = derive_aes_key(maabe, k)
    return [
        aes_gcm.decrypt(aes_key, base64.b64decode(cell), _aad(context, i)).decode("utf-8")
        for i, cell in enumerate(row.cells)
    ]


def update_row_key(maabe: MAABE, key: str, cloud_key) -> str:
    """Rewrite one key ciphertext, unconditionally (prefer :func:`apply_cloud_update`)."""
    CT = loads(maabe.group, key)
    maabe.ctupdate(CT, cloud_key)
    return dumps(maabe.group, CT)


def apply_cloud_update(maabe: MAABE, row: EncryptedRow, cloud_key) -> Optional[EncryptedRow]:
    """Cloud side of revocation for one row.

    ``cloud_key`` carries ``attribute``, ``UKc``, ``from`` and ``to``. Returns the
    updated row, or ``None`` when the row does not use the attribute or is not
    at version ``from`` (already updated, or encrypted after the revocation).
    """
    attr = cloud_key["attribute"]
    if row.versions.get(attr) != cloud_key["from"]:
        return None
    return replace(
        row,
        key=update_row_key(maabe, row.key, cloud_key),
        versions={**row.versions, attr: cloud_key["to"]},
    )
