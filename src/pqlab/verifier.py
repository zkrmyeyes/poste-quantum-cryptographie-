"""Client "vehicule" : verification complete (T9, T10) et partielle (T11).

Principe : la confiance part de la Root INSTALLEE A LA FABRICATION (state.trusted_roots). Chaque fichier est
verifie avec les cles que cette Root declare pour son role, dans l'ordre :
    Root -> Timestamp -> Snapshot -> Targets -> image
A chaque etape un echec leve VerificationError(code) : la mise a jour est abandonnee.

Codes d'erreur : malformed, bad-type, signature-threshold, expired, rollback, root-changed,
snapshot-mismatch, targets-version-mismatch, ecu-mismatch, hardware-mismatch, release-rollback,
director-image-mismatch, image-mismatch.

Rotation de la Root (T12) : files["root_updates"] = liste ordonnee des Root v(N+1), v(N+2)... Chaque nouvelle Root
doit etre signee par un seuil de cles de la Root PRECEDENTE ET par un seuil de cles d'elle-meme.
adopt_root() memorise la nouvelle Root de confiance. Un ECU a verification PARTIELLE ne traite pas la Root.

Hors perimetre : commit des autres versions (timestamp, snapshot, targets) apres installation.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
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


def _count_valid(file_obj: dict, encoding: str, key_table: dict, keyids: list, threshold: int,
                 cache: dict | None = None) -> None:
    """Exige `threshold` signatures valides de cles DISTINCTES, parmi les cles autorisees pour le role.
    `cache` (keyid -> bool) evite de reverifier la meme signature pour un second groupe de cles
    (rotation de Root : une cle commune a l'ancienne et a la nouvelle Root n'est verifiee qu'une fois)."""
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
        if not (name and pk is not None and sig is not None):
            continue
        if cache is not None and kid in cache:
            ok = cache[kid]
        else:
            ok = SCHEMES[name].verify(pk, msg, sig)
            if cache is not None:
                cache[kid] = ok
        if ok:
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


# ---------- rotation de la Root (T12) ------------------------------------------------------------
def _resolve_root(repo: str, files: dict, encoding: str, state: EcuState):
    """Applique la chaine files['root_updates'] a partir de la Root de confiance. Retourne (signed, octets)."""
    raw = state.trusted_roots[repo]
    cur = _decode(raw, encoding)["signed"]
    for upd_raw in files.get("root_updates", []):
        upd = _decode(upd_raw, encoding)
        new = upd["signed"]
        if new.get("_type") != "root":
            raise VerificationError("bad-type", "la mise a jour de Root n'est pas une Root")
        if new.get("version") != cur["version"] + 1:
            raise VerificationError("root-version", f"attendu {cur['version'] + 1}, recu {new.get('version')}")
        old_role, new_role = cur["roles"]["root"], new["roles"]["root"]
        cache: dict = {}
        _count_valid(upd, encoding, cur["keys"], old_role["keyids"], old_role["threshold"], cache)   # ancienne Root
        _count_valid(upd, encoding, new["keys"], new_role["keyids"], new_role["threshold"], cache)   # nouvelle Root
        cur, raw = new, upd_raw
    return cur, raw


def adopt_root(state: EcuState, repo: str, files: dict, encoding: str, now: datetime) -> EcuState:
    """Apres verification reussie : l'ECU memorise la nouvelle Root (et sa version) comme Root de confiance."""
    try:
        cur, raw = _resolve_root(repo, files, encoding, state)
    except (KeyError, TypeError, AttributeError) as e:
        raise VerificationError("malformed", repr(e)[:80])
    _check_header(cur, "root", now, state.versions.get((repo, "root"), 0))
    return replace(state, trusted_roots={**state.trusted_roots, repo: raw},
                   versions={**state.versions, (repo, "root"): cur["version"]})


# ---------- un depot -----------------------------------------------------------------------------
def verify_repo(repo: str, files: dict, encoding: str, state: EcuState, now: datetime) -> dict:
    """Verifie Root, Timestamp, Snapshot, Targets d'un depot. Retourne le contenu `signed` des Targets."""
    trusted, trusted_raw = _resolve_root(repo, files, encoding, state)   # Root de confiance, apres rotations

    def keys_of(role):
        r = trusted["roles"][role]
        return trusted["keys"], r["keyids"], r["threshold"]

    def stored(role):
        return state.versions.get((repo, role), 0)

    # 1. Root : la Root de confiance (apres rotations) ne doit pas etre expiree. Un fichier Root servi
    #    IDENTIQUE a la Root de confiance est deja verifie (a l'installation ou par la chaine de rotation) ;
    #    un fichier Root DIFFERENT doit etre signe par la Root de confiance et en etre la derniere version.
    _check_header(trusted, "root", now, stored("root"))
    served = files.get("root")
    if served is not None and served != trusted_raw:
        root_file = _decode(served, encoding)
        _count_valid(root_file, encoding, *keys_of("root"))
        _check_header(root_file["signed"], "root", now, stored("root"))
        if root_file["signed"]["version"] != trusted["version"]:
            raise VerificationError("root-changed", "la Root servie n'est pas la derniere Root de la chaine")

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
