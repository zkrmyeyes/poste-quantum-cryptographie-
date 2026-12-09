"""Construction des 4 fichiers de metadonnees d'un depot (taches T2 a T4).

Ordre de construction (chaque fichier engage le suivant) :
  root -> targets -> snapshot (version des Targets) -> timestamp (version + hachage SHA-256 du fichier Snapshot)

Choix de modelisation (docs/FORMAT.md) :
  - Les objets en memoire contiennent des OCTETS (cles, hachages, signatures). Pour un fichier JSON ils sont
    convertis en hexadecimal (jsonable) ; pour un fichier CBOR ils restent des octets.
  - Ce qui est signe = serialisation canonique de `signed` dans le MEME encodage que le fichier, puis
    schemes.py applique la regle du schema (ML-DSA : chaine de pre-signature TAP 21 ; Ed25519 : octets bruts).
  - Chaque role est signe par exactement `threshold` de ses cles.
  - Le Director ajoute `ecu_id` dans les Targets (exigence Uptane 5.2.3.1.1).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .canon import CBOR, JSON, deserialize, jsonable, serialize
from .keys import ROLES, KeySet, RoleKeys, make_keyset
from .schemes import SCHEMES

SPEC_VERSION = "pqlab-0.1"   # version du format du PROJET (pas celle de TUF)
DEFAULT_NOW = datetime(2026, 12, 8, tzinfo=timezone.utc)   # fixe : resultats reproductibles
LIFETIME_DAYS = {"root": 365, "targets": 90, "snapshot": 7, "timestamp": 1}
EXT = {JSON: "json", CBOR: "cbor"}
REPOS = ("director", "image")


def filename(role: str, encoding: str) -> str:
    return f"{role}.{EXT[encoding]}"


def to_wire(obj, encoding: str):
    """Forme ecrite dans le fichier : octets -> hexadecimal pour JSON, octets bruts pour CBOR."""
    return jsonable(obj) if encoding == JSON else obj


def _expires(now: datetime, role: str) -> str:
    return (now + timedelta(days=LIFETIME_DAYS[role])).strftime("%Y-%m-%dT%H:%M:%SZ")


def _header(role: str, version: int, now: datetime) -> dict:
    return {"_type": role, "spec_version": SPEC_VERSION, "version": version, "expires": _expires(now, role)}


# ---------- contenu `signed` de chaque role ------------------------------------------------------
def root_signed(keyset: KeySet, version: int, now: datetime) -> dict:
    keys, roles = {}, {}
    for role, rk in keyset.roles.items():
        for kp in rk.keys:
            keys[kp.keyid] = kp.obj
        roles[role] = {"keyids": [kp.keyid for kp in rk.keys], "threshold": rk.threshold}
    return {**_header("root", version, now), "keys": keys, "roles": roles}


def targets_signed(repo: str, image_name: str, image_bytes: bytes, hardware_id: str,
                   release_counter: int, ecu_id: str | None, version: int, now: datetime) -> dict:
    custom = {"hardware_id": hardware_id, "release_counter": release_counter}
    if repo == "director":
        if not ecu_id:
            raise ValueError("le Director exige un ecu_id (Uptane 5.2.3.1.1)")
        custom["ecu_id"] = ecu_id
    entry = {"length": len(image_bytes), "hashes": {"sha256": hashlib.sha256(image_bytes).digest()},
             "custom": custom}
    return {**_header("targets", version, now), "targets": {image_name: entry}}


def snapshot_signed(targets_version: int, encoding: str, version: int, now: datetime) -> dict:
    return {**_header("snapshot", version, now),
            "meta": {filename("targets", encoding): {"version": targets_version}}}


def timestamp_signed(snapshot_raw: bytes, snapshot_version: int, encoding: str, version: int,
                     now: datetime) -> dict:
    meta = {"version": snapshot_version, "length": len(snapshot_raw),
            "hashes": {"sha256": hashlib.sha256(snapshot_raw).digest()}}
    return {**_header("timestamp", version, now), "meta": {filename("snapshot", encoding): meta}}


# ---------- signature et ecriture -----------------------------------------------------------------
def sign_signed(signed: dict, role_keys: RoleKeys, scheme_name: str, encoding: str) -> list:
    msg = serialize(to_wire(signed, encoding), encoding)
    scheme = SCHEMES[scheme_name]
    return [{"keyid": kp.keyid, "sig": scheme.sign(kp.sk, msg)} for kp in role_keys.keys[:role_keys.threshold]]


def make_file(signed: dict, signatures: list, encoding: str) -> bytes:
    return serialize(to_wire({"signed": signed, "signatures": signatures}, encoding), encoding)


# ---------- depot complet -------------------------------------------------------------------------
@dataclass
class Repository:
    name: str            # "director" ou "image"
    scheme_name: str
    encoding: str
    threshold: int
    files: dict = field(default_factory=dict)    # role -> octets du fichier tel qu'ecrit
    signed: dict = field(default_factory=dict)   # role -> contenu `signed` (objets en memoire)

    def sizes(self) -> dict:
        return {role: len(raw) for role, raw in self.files.items()}

    def total_bytes(self) -> int:
        return sum(self.sizes().values())

    def _decoded(self):
        return {role: deserialize(raw, self.encoding) for role, raw in self.files.items()}

    def signature_bytes(self) -> int:
        """Octets de signatures reellement presents (hex ramene en octets)."""
        n = 0
        for obj in self._decoded().values():
            for s in obj["signatures"]:
                n += len(s["sig"]) // 2 if self.encoding == JSON else len(s["sig"])
        return n

    def key_bytes(self) -> int:
        """Octets de cles publiques listees dans la Root (hex ramene en octets)."""
        root = self._decoded()["root"]["signed"]
        total = 0
        for k in root["keys"].values():
            pub = k["keyval"]["public"]
            total += len(pub) // 2 if self.encoding == JSON else len(pub)
        return total


def build_repository(name: str, keyset: KeySet, encoding: str, *, image_name: str, image_bytes: bytes,
                     hardware_id: str, release_counter: int, ecu_id: str | None = None,
                     now: datetime = DEFAULT_NOW, version: int = 1,
                     root_raw: bytes | None = None) -> Repository:
    """`version` : numero de version de TOUS les fichiers (1 par defaut ; 2 apres une rotation, etc.).
    `root_raw` : Root deja signee (rotation) a utiliser a la place d'une Root generee ici."""
    if name not in REPOS:
        raise ValueError(f"depot inconnu : {name!r}")
    sch = keyset.scheme_name
    repo = Repository(name, sch, encoding, keyset.roles["root"].threshold)

    def emit(role: str, signed: dict) -> bytes:
        sigs = sign_signed(signed, keyset.roles[role], sch, encoding)
        raw = make_file(signed, sigs, encoding)
        repo.signed[role], repo.files[role] = signed, raw
        return raw

    if root_raw is None:
        emit("root", root_signed(keyset, version, now))
    else:
        repo.signed["root"], repo.files["root"] = deserialize(root_raw, encoding)["signed"], root_raw
    emit("targets", targets_signed(name, image_name, image_bytes, hardware_id, release_counter, ecu_id,
                                   version, now))
    snap_raw = emit("snapshot", snapshot_signed(version, encoding, version, now))
    emit("timestamp", timestamp_signed(snap_raw, version, encoding, version, now))
    assert tuple(repo.files) == ROLES
    return repo


def build_update(scheme_name: str, encoding: str, threshold: int = 1, *, image_bytes: bytes,
                 image_name: str = "ecu_fw_v2.bin", hardware_id: str = "ECU-BRAKE-01",
                 release_counter: int = 7, ecu_id: str = "SN-0001",
                 now: datetime = DEFAULT_NOW) -> dict:
    """Une mise a jour complete : les 2 depots (8 fichiers), chacun avec ses propres cles."""
    out = {}
    for name in REPOS:
        ks = make_keyset(scheme_name, threshold)
        out[name] = build_repository(name, ks, encoding, image_name=image_name, image_bytes=image_bytes,
                                     hardware_id=hardware_id, release_counter=release_counter,
                                     ecu_id=ecu_id if name == "director" else None, now=now)
    return out
