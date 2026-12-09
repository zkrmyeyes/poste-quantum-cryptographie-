"""Cles par role (tache T1) : creation, identifiant `keyid`, seuils.

Un depot (Director ou Image) a 4 roles : root, targets, snapshot, timestamp.
Chaque role a N cles et un SEUIL t (nombre minimal de signatures valides de cles distinctes).

Representation d'une cle dans la Root :
    {"keytype": ..., "scheme": ..., "keyval": {"public": <octets>}}
  ed25519    -> keytype "ed25519",               scheme "ed25519"
  ml-dsa-44  -> keytype "ml-dsa",                scheme "ml-dsa-44/1"         (TAP 21, brouillon)
  hybride    -> keytype "hybrid-ed25519-ml-dsa", scheme "ed25519+ml-dsa-44/1" (extension du projet)

keyid = SHA-256 de la forme canonique JSON (octets en hexadecimal) de l'objet cle.
Il est donc IDENTIQUE quel que soit l'encodage du fichier (JSON ou CBOR).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from .canon import canonical_json, jsonable
from .schemes import SCHEMES

ROLES = ("root", "targets", "snapshot", "timestamp")

KEY_FORMATS = {
    "ed25519": ("ed25519", "ed25519"),
    "ml-dsa-44": ("ml-dsa", "ml-dsa-44/1"),
    "hybrid-ed25519+ml-dsa-44": ("hybrid-ed25519-ml-dsa", "ed25519+ml-dsa-44/1"),
}


@dataclass(frozen=True)
class KeyPair:
    scheme_name: str
    sk: Any
    pk: bytes
    keyid: str
    obj: dict  # objet cle tel qu'il apparait dans la Root (octets bruts)


@dataclass
class RoleKeys:
    threshold: int
    keys: list


@dataclass
class KeySet:
    scheme_name: str
    roles: dict  # role -> RoleKeys


def key_object(scheme_name: str, pk: bytes) -> dict:
    keytype, scheme = KEY_FORMATS[scheme_name]
    return {"keytype": keytype, "scheme": scheme, "keyval": {"public": pk}}


def compute_keyid(obj: dict) -> str:
    return hashlib.sha256(canonical_json(jsonable(obj))).hexdigest()


def generate_keypair(scheme_name: str) -> KeyPair:
    if scheme_name not in SCHEMES:
        raise ValueError(f"schema inconnu : {scheme_name!r}")
    sk, pk = SCHEMES[scheme_name].keygen()
    obj = key_object(scheme_name, pk)
    return KeyPair(scheme_name, sk, pk, compute_keyid(obj), obj)


def make_keyset(scheme_name: str, threshold: int = 1, keys_per_role: int | None = None) -> KeySet:
    """Genere les cles des 4 roles. Par defaut : exactement `threshold` cles par role."""
    n = threshold if keys_per_role is None else keys_per_role
    if threshold < 1:
        raise ValueError("le seuil doit etre >= 1")
    if n < threshold:
        raise ValueError("il faut au moins `threshold` cles par role")
    return KeySet(scheme_name, {r: RoleKeys(threshold, [generate_keypair(scheme_name) for _ in range(n)])
                                for r in ROLES})
