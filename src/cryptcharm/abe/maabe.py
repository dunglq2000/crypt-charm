# SPDX-License-Identifier: LGPL-3.0-or-later
#
# Modified from charm/schemes/abenc/abenc_maabe_yj14.py (artjomb, 07/2014) of the
# Charm framework, https://github.com/JHUISI/charm; changed for crypt-charm in
# 2023-2026 by Lê Quốc Dũng. Unlike the rest of this repository (MIT), this file
# stays under Charm's license: see LICENSES/LGPL-3.0.txt and LICENSES/GPL-3.0.txt.
"""Multi-authority CP-ABE with attribute revocation (DAC-MACS).

Scheme: Kan Yang, Xiaohua Jia, "Expressive, Efficient, and Revocable Data
Access Control for Multi-Authority Cloud Storage", IEEE TPDS 25(7), 2014.
Based on the Charm implementation by artjomb (07/2014).

Data shapes (all values are Charm pairing elements unless noted):

* ``GPP``        global public parameters ``{'g', 'g_a', 'g_b'}``  (CA)
* ``GMK``        global master key ``{'a', 'b'}``                  (CA, secret)
* user keys      ``(ugpk1, ugsk2)``                                (user, secret)
* user record    ``{'pk': ugpk2, 'sk': ugsk1}`` -- handed by the CA to the
                 attribute authority so it can issue keys; the AA adds a
                 private per-user ``'t'`` to it on the first ``keygen``.
* authority      ``(SK, PK, authAttrs)`` where
                 ``SK = {'alpha', 'beta', 'gamma'}`` (secret),
                 ``PK = {'e_alpha', 'g_beta', 'g_beta_inv'}`` and
                 ``authAttrs[attr] = {'VK' (secret), 'PK1', 'PK2'}``.
* USK            user attribute secret key ``{'K', 'KS', 'AK': {attr: ...}}``
* CT             ciphertext of a GT element under a policy string.

Use :func:`public_authority` before handing an authority to a data owner:
it strips ``SK`` and the version keys.
"""

from __future__ import annotations

from typing import Dict, Iterable, Mapping, Tuple

from charm.toolbox.pairinggroup import G1, GT, PairingGroup, pair
from charm.toolbox.secretutil import SecretUtil


DEFAULT_CURVE = "SS512"


class PolicyNotSatisfied(Exception):
    """The user's attributes do not satisfy the ciphertext policy."""


class MAABE:
    def __init__(self, group: PairingGroup | None = None):
        self.group = group if group is not None else PairingGroup(DEFAULT_CURVE)
        self.util = SecretUtil(self.group, verbose=False)

    # ------------------------------------------------------------------ CA
    def H(self, attribute: str):
        """Random oracle mapping an attribute name into G1."""
        return self.group.hash(attribute, G1)

    def setup(self):
        """Global setup (CA). Returns ``(GPP, GMK)``."""
        g = self.group.random(G1)
        a = self.group.random()
        b = self.group.random()
        GPP = {"g": g, "g_a": g ** a, "g_b": g ** b}
        GMK = {"a": a, "b": b}
        return GPP, GMK

    def register_user(self, GPP):
        """Generate a user's global keys (CA).

        Returns ``(user_keys, user_record)``: ``user_keys`` goes to the user,
        ``user_record`` goes to the attribute authority.
        """
        g = GPP["g"]
        ugsk1 = self.group.random()
        ugsk2 = self.group.random()
        user_keys = (g ** ugsk1, ugsk2)
        user_record = {"pk": g ** ugsk2, "sk": ugsk1}
        return user_keys, user_record

    # ------------------------------------------------------------------ AA
    def setup_authority(self, GPP, attributes: Iterable[str]):
        """Create a new attribute authority managing ``attributes``."""
        alpha = self.group.random()
        beta = self.group.random()
        gamma = self.group.random()
        SK = {"alpha": alpha, "beta": beta, "gamma": gamma}
        PK = {
            "e_alpha": pair(GPP["g"], GPP["g"]) ** alpha,
            "g_beta": GPP["g"] ** beta,
            "g_beta_inv": GPP["g"] ** ~beta,
        }
        authority = (SK, PK, {})
        self.add_attributes(authority, attributes)
        return authority

    def add_attributes(self, authority, attributes: Iterable[str]) -> None:
        """Add attributes to an existing authority (in place)."""
        SK, _, authAttrs = authority
        for attr in attributes:
            if attr in authAttrs:
                continue
            vk = self.group.random()
            pk1 = self.H(attr) ** vk
            authAttrs[attr] = {"VK": vk, "PK1": pk1, "PK2": pk1 ** SK["gamma"]}

    def keygen(self, GPP, authority, user_record, attributes: Iterable[str], USK=None):
        """Issue (or extend) a user's attribute secret key.

        ``user_record`` is mutated: a private ``'t'`` is stored on first use so
        later calls for more attributes stay consistent with ``K``/``KS``.
        """
        ASK, _, authAttrs = authority
        if "t" not in user_record:
            user_record["t"] = self.group.random()
        t = user_record["t"]

        if USK is None:
            USK = {}
        if not {"K", "KS", "AK"} <= USK.keys():
            USK["K"] = (GPP["g"] ** ASK["alpha"]) * (GPP["g_a"] ** user_record["sk"]) * (GPP["g_b"] ** t)
            USK["KS"] = GPP["g"] ** t
            USK["AK"] = {}

        for attr in attributes:
            if attr not in authAttrs:
                raise KeyError(f"attribute {attr!r} is not managed by this authority")
            USK["AK"][attr] = (user_record["pk"] ** (t * ASK["beta"])) * (
                (authAttrs[attr]["PK1"] ** ASK["beta"]) ** (user_record["sk"] + ASK["gamma"])
            )
        return USK

    # ------------------------------------------------------------ owner
    def encrypt(self, GPP, policy_str: str, k, authority):
        """Encrypt GT element ``k`` under ``policy_str`` (data owner).

        ``authority`` may be the full authority or :func:`public_authority`.
        """
        _, APK, authAttrs = authority
        policy = self.util.createPolicy(policy_str)
        secret = self.group.random()
        shares = self.util.calculateSharesList(secret, policy)

        C, CS, D, DS = {}, {}, {}, {}
        for node, s_share in shares:
            # Indexed name (e.g. "ONE_1") when the attribute repeats in the policy.
            label = node.getAttributeAndIndex()
            attrPK = authAttrs[node.getAttribute()]
            r = self.group.random()
            C[label] = (GPP["g_a"] ** s_share) * ~(attrPK["PK1"] ** r)
            CS[label] = GPP["g"] ** r
            D[label] = APK["g_beta_inv"] ** r
            DS[label] = attrPK["PK2"] ** r

        return {
            "C1": k * (APK["e_alpha"] ** secret),
            "C2": GPP["g"] ** secret,
            "C3": GPP["g_b"] ** secret,
            "C": C, "CS": CS, "D": D, "DS": DS,
            "policy": policy_str,
        }

    # ------------------------------------------------------------- user
    def decrypt(self, GPP, CT, user_keys, USK):
        """Recover the GT element; raise :class:`PolicyNotSatisfied` if not allowed."""
        policy = self.util.createPolicy(CT["policy"])
        pruned = self.util.prune(policy, list(USK["AK"].keys()))
        if not pruned:
            raise PolicyNotSatisfied(CT["policy"])
        coeffs = self.util.getCoefficients(policy)

        ugpk1, ugsk2 = user_keys
        first = pair(CT["C2"], USK["K"]) * ~pair(CT["C3"], USK["KS"])
        acc = 1
        for node in pruned:
            label = node.getAttributeAndIndex()
            attr = node.getAttribute()
            term = (
                pair(CT["C"][label], ugpk1)
                * pair(CT["D"][label], USK["AK"][attr])
                * pair(CT["CS"][label], ~(USK["KS"] ** ugsk2))
                * ~pair(GPP["g"], CT["DS"][label])
            )
            acc *= term ** coeffs[label]
        return CT["C1"] / (first / acc)

    # ------------------------------------------------------- revocation
    def rotate_attribute(self, authority, attribute: str):
        """Give ``attribute`` a new version key (AA). Returns ``(old_vk, new_vk)``.

        Updates ``PK1``/``PK2`` in place, so new encryptions use the new version.
        """
        _, _, authAttrs = authority
        old_vk = authAttrs[attribute]["VK"]
        new_vk = old_vk
        while new_vk == old_vk:
            new_vk = self.group.random()
        ratio = new_vk / old_vk
        entry = authAttrs[attribute]
        entry["VK"] = new_vk
        entry["PK1"] = entry["PK1"] ** ratio
        entry["PK2"] = entry["PK2"] ** ratio
        return old_vk, new_vk

    def user_update_key(self, authority, attribute: str, user_record, old_vk, new_vk):
        """Update key UKs for one *non-revoked* user (AA)."""
        ASK = authority[0]
        return self.H(attribute) ** (ASK["beta"] * (new_vk - old_vk) * (user_record["sk"] + ASK["gamma"]))

    def cloud_update_key(self, authority, attribute: str, old_vk, new_vk):
        """Ciphertext update key UKc (AA -> cloud)."""
        ASK = authority[0]
        return {
            "attribute": attribute,
            "UKc": (new_vk / old_vk, (old_vk - new_vk) / (old_vk * ASK["gamma"])),
        }

    def revoke(self, authority, attribute: str, remaining_users: Mapping[str, dict]):
        """Revoke ``attribute`` from everyone except ``remaining_users``.

        ``remaining_users`` maps uid -> user record. Returns
        ``(cloud_update_key, {uid: UKs})``.
        """
        old_vk, new_vk = self.rotate_attribute(authority, attribute)
        user_keys = {
            uid: self.user_update_key(authority, attribute, rec, old_vk, new_vk)
            for uid, rec in remaining_users.items()
        }
        return self.cloud_update_key(authority, attribute, old_vk, new_vk), user_keys

    @staticmethod
    def skupdate(USK, attribute: str, UKs) -> None:
        """Apply a user update key (non-revoked user), in place."""
        USK["AK"][attribute] = USK["AK"][attribute] * UKs

    def ctupdate(self, CT, cloud_key) -> None:
        """Re-encrypt a ciphertext for the new attribute version (cloud), in place."""
        attribute = cloud_key["attribute"]
        uk0, uk1 = cloud_key["UKc"]
        for label in list(CT["C"].keys()):
            if self.util.strip_index(label) != attribute:
                continue
            CT["C"][label] = CT["C"][label] * (CT["DS"][label] ** uk1)
            CT["DS"][label] = CT["DS"][label] ** uk0


def public_authority(authority) -> Tuple[dict, dict, Dict[str, dict]]:
    """The part of an authority a data owner may see: no SK, no version keys."""
    _, PK, authAttrs = authority
    return {}, dict(PK), {a: {"PK1": v["PK1"], "PK2": v["PK2"]} for a, v in authAttrs.items()}


def random_content_key(group: PairingGroup):
    return group.random(GT)
