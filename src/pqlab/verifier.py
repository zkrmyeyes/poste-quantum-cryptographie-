"""Client "vehicule" : verification complete (T9, T10) et partielle (T11).

Principe : la confiance part de la Root INSTALLEE A LA FABRICATION (state.trusted_roots). Chaque fichier est
verifie avec les cles que cette Root declare pour son role, dans l'ordre :
    Root -> Timestamp -> Snapshot -> Targets -> image
A chaque etape un echec leve VerificationError(code) : la mise a jour est abandonnee.

Codes d'erreur : malformed, bad-type, signature-threshold, expired, rollback, root-changed,
snapshot-mismatch, targets-version-mismatch, ecu-mismatch, hardware-mismatch, release-rollback,
director-image-mismatch, image-mismatch.

Hors perimetre ici : rotation de la Root (tache T12), commit des nouvelles versions apres installation.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .canon import JSON, deserialize, serialize
from .keys import KEY_FORMATS
from .metadata import filename
from .schemes import SCHEMES

TIME_FMT = "%Y-%m-%dT%H:%M:%SZ"
_SCHEME_BY_FORMAT = {fmt: name for name, fmt in KEY_FORMATS.items()}


class VerificationError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


@dataclass
class EcuState:
    hardware_id: str
    ecu_id: str
    release_counter: int                  # compteur de la version INSTALLEE
    trusted_roots: dict                   # depot -> octets de la Root de confiance
    versions: dict = field(default_factory=dict)   # (depot, role) -> derniere version vue (defaut 0)
    partial_trust: dict | None = None     # cles Targets du Director preinstallees (verification partielle)


def partial_trust_from_root(root_raw: bytes, encoding: str) -> dict:
    root = _decode(root_raw, encoding)["signed"]
    role = root["roles"]["targets"]
    return {"keys": {kid: root["keys"][kid] for kid in role["keyids"]},
            "keyids": list(role["keyids"]), "threshold": role["threshold"]}


def make_state(director_files: dict, image_files: dict, encoding: str, *, hardware_id: str = "ECU-BRAKE-01",
               ecu_id: str = "SN-0001", release_counter: int = 0) -> EcuState:
    """Etat d'un ECU a la fabrication : les Root des deux depots sont preinstallees."""
    return EcuState(hardware_id, ecu_id, release_counter,
                    {"director": director_files["root"], "image": image_files["root"]},
                    partial_trust=partial_trust_from_root(director_files["root"], encoding))


# ---------- briques ------------------------------------------------------------------------------
def _decode(raw: bytes, encoding: str) -> dict:
    try:
        obj = deserialize(raw, encoding)
    except Exception as e:  # JSON/CBOR invalide, tronque, etc.
        raise VerificationError("malformed", str(e)[:80])
    if not (isinstance(obj, dict) and isinstance(obj.get("signed"), dict)
            and isinstance(obj.get("signatures"), list)):
        raise VerificationError("malformed", "structure signed/signatures absente")
    return obj


def _bytes(x, encoding: str):
    try:
        if encoding == JSON:
            return bytes.fromhex(x)
        return bytes(x) if isinstance(x, (bytes, bytearray)) else None
    except (ValueError, TypeError):
        return None


def _count_valid(file_obj: dict, encoding: str, key_table: dict, keyids: list, threshold: int) -> None:
    """Exige `threshold` signatures valides de cles DISTINCTES, parmi les cles autorisees pour le role."""
    try:
        msg = serialize(file_obj["signed"], encoding)   # le verificateur RE-SERIALISE `signed`
    except TypeError as e:
        raise VerificationError("malformed", str(e)[:80])
    valid = set()
    for s in file_obj["signatures"]:
        if not isinstance(s, dict):
            continue
        kid = s.get("keyid")
        if kid not in keyids or kid in valid:            # cle non autorisee ou deja comptee : ignoree
            continue
        key = key_table.get(kid)
        if not isinstance(key, dict):
            continue
        name = _SCHEME_BY_FORMAT.get((key.get("keytype"), key.get("scheme")))
        pk = _bytes(key.get("keyval", {}).get("public"), encoding)
        sig = _bytes(s.get("sig"), encoding)
        if name and pk is not None and sig is not None and SCHEMES[name].verify(pk, msg, sig):
            valid.add(kid)
    if len(valid) < threshold:
        raise VerificationError("signature-threshold", f"{len(valid)}/{threshold} signatures valides")


def _check_header(signed: dict, role: str, now: datetime, stored_version: int) -> None:
    if signed.get("_type") != role:
        raise VerificationError("bad-type", f"attendu {role}, recu {signed.get('_type')!r}")
    try:
        expires = datetime.strptime(signed["expires"], TIME_FMT).replace(tzinfo=timezone.utc)
    except (KeyError, ValueError, TypeError):
        raise VerificationError("malformed", f"{role}: date d'expiration invalide")
    if expires <= now:
        raise VerificationError("expired", f"{role} expire le {signed['expires']}")
    v = signed.get("version")
    if not isinstance(v, int) or v < stored_version:
        raise VerificationError("rollback", f"{role}: version {v} < {stored_version} deja vue")


def _director_entry(targets_signed: dict, state: EcuState):
    for name, entry in targets_signed["targets"].items():
        custom = entry.get("custom", {})
        if custom.get("ecu_id") == state.ecu_id:
            if custom.get("hardware_id") != state.hardware_id:
                raise VerificationError("hardware-mismatch", f"{custom.get('hardware_id')!r}")
            if custom.get("release_counter", -1) < state.release_counter:
                raise VerificationError("release-rollback",
                                        f"{custom.get('release_counter')} < {state.release_counter}")
            return name, entry
    raise VerificationError("ecu-mismatch", f"aucune cible pour l'ECU {state.ecu_id!r}")


def _check_image(entry: dict, image_bytes: bytes, encoding: str) -> None:
    expected = _bytes(entry["hashes"]["sha256"], encoding)
    if len(image_bytes) != entry["length"] or hashlib.sha256(image_bytes).digest() != expected:
        raise VerificationError("image-mismatch", "taille ou SHA-256 de l'image incorrects")


# ---------- un depot -----------------------------------------------------------------------------
def verify_repo(repo: str, files: dict, encoding: str, state: EcuState, now: datetime) -> dict:
    """Verifie Root, Timestamp, Snapshot, Targets d'un depot. Retourne le contenu `signed` des Targets."""
    trusted = _decode(state.trusted_roots[repo], encoding)["signed"]

    def keys_of(role):
        r = trusted["roles"][role]
        return trusted["keys"], r["keyids"], r["threshold"]

    def stored(role):
        return state.versions.get((repo, role), 0)

    # 1. Root : verifiee avec la Root de confiance (la rotation est geree par la tache T12)
    root_file = _decode(files["root"], encoding)
    _count_valid(root_file, encoding, *keys_of("root"))
    _check_header(root_file["signed"], "root", now, stored("root"))
    if root_file["signed"]["version"] != trusted["version"]:
        raise VerificationError("root-changed", "rotation de Root non geree (tache T12)")

    # 2. Timestamp
    ts_file = _decode(files["timestamp"], encoding)
    _count_valid(ts_file, encoding, *keys_of("timestamp"))
    _check_header(ts_file["signed"], "timestamp", now, stored("timestamp"))
    snap_meta = ts_file["signed"]["meta"][filename("snapshot", encoding)]

    # 3. Snapshot : doit correspondre exactement a ce qu'annonce le Timestamp (longueur, SHA-256, version)
    snap_raw = files["snapshot"]
    if (len(snap_raw) != snap_meta["length"]
            or hashlib.sha256(snap_raw).digest() != _bytes(snap_meta["hashes"]["sha256"], encoding)):
        raise VerificationError("snapshot-mismatch", "longueur ou SHA-256 differents du Timestamp")
    snap_file = _decode(snap_raw, encoding)
    _count_valid(snap_file, encoding, *keys_of("snapshot"))
    _check_header(snap_file["signed"], "snapshot", now, stored("snapshot"))
    if snap_file["signed"]["version"] != snap_meta["version"]:
        raise VerificationError("snapshot-mismatch", "version differente de celle du Timestamp")

    # 4. Targets : version annoncee par le Snapshot
    tg_file = _decode(files["targets"], encoding)
    _count_valid(tg_file, encoding, *keys_of("targets"))
    _check_header(tg_file["signed"], "targets", now, stored("targets"))
    tg_meta = snap_file["signed"]["meta"][filename("targets", encoding)]
    if tg_file["signed"]["version"] != tg_meta["version"]:
        raise VerificationError("targets-version-mismatch", "version differente de celle du Snapshot")
    return tg_file["signed"]


# ---------- verification complete (T9/T10) et partielle (T11) -------------------------------------
def verify_full(director_files: dict, image_files: dict, encoding: str, state: EcuState, now: datetime,
                image_bytes: bytes) -> dict:
    """Verification complete : les DEUX depots, puis comparaison des Targets, puis l'image."""
    try:
        d = verify_repo("director", director_files, encoding, state, now)
        i = verify_repo("image", image_files, encoding, state, now)
        name, d_entry = _director_entry(d, state)
        i_entry = i["targets"].get(name)
        d_custom, i_custom = d_entry.get("custom", {}), (i_entry or {}).get("custom", {})
        if (i_entry is None or i_entry.get("length") != d_entry.get("length")
                or i_entry.get("hashes") != d_entry.get("hashes")
                or i_custom.get("hardware_id") != d_custom.get("hardware_id")
                or i_custom.get("release_counter") != d_custom.get("release_counter")):
            raise VerificationError("director-image-mismatch", f"{name}: les deux depots different")
        _check_image(d_entry, image_bytes, encoding)
    except (KeyError, TypeError, AttributeError) as e:
        raise VerificationError("malformed", repr(e)[:80])
    return {"image": name, "release_counter": d_entry["custom"]["release_counter"], "mode": "full"}


def verify_partial(director_files: dict, encoding: str, state: EcuState, now: datetime,
                   image_bytes: bytes) -> dict:
    """Verification partielle : seulement les Targets du Director, avec les cles preinstallees."""
    try:
        trust = state.partial_trust
        tg_file = _decode(director_files["targets"], encoding)
        _count_valid(tg_file, encoding, trust["keys"], trust["keyids"], trust["threshold"])
        _check_header(tg_file["signed"], "targets", now, state.versions.get(("director", "targets"), 0))
        name, entry = _director_entry(tg_file["signed"], state)
        _check_image(entry, image_bytes, encoding)
    except (KeyError, TypeError, AttributeError) as e:
        raise VerificationError("malformed", repr(e)[:80])
    return {"image": name, "release_counter": entry["custom"]["release_counter"], "mode": "partial"}
