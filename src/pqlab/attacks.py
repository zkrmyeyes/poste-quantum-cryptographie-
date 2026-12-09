"""Scenarios d'attaque (tache T13) : chaque scenario modifie une mise a jour VALIDE puis on observe si le
client "vehicule" l'accepte ou la rejette (et avec quel code).

Utilise par tests/test_attacks.py et scripts/attack_matrix.py.

Attaques "classical_forgery_*" : on suppose un attaquant dote d'un ordinateur quantique, donc capable de
FORGER une signature Ed25519 (il connait les cles privees Ed25519), mais PAS une signature ML-DSA.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import timedelta

from .canon import deserialize, serialize
from .keys import KeySet, make_keyset
from .metadata import (DEFAULT_NOW, REPOS, build_repository, filename, make_file, targets_signed,
                       to_wire)
from .schemes import ED_SIG, ML44_SIG, SCHEMES
from .verifier import EcuState, VerificationError, make_state, verify_full, verify_partial

IMAGE = bytes(range(256)) * 64
OTHER_IMAGE = bytes(reversed(range(256))) * 64
EVIL_IMAGE = b"\xde\xad\xbe\xef" * 4096
NAME, HW, ECU, RC = "ecu_fw_v2.bin", "ECU-BRAKE-01", "SN-0001", 7


@dataclass
class Scenario:
    scheme_name: str
    encoding: str
    threshold: int
    keysets: dict
    director: dict          # role -> octets du fichier
    image: dict
    image_bytes: bytes
    state: EcuState
    now: object
    mode: str = "full"      # "full" ou "partial"


def _repo(name, ks, enc, image_bytes):
    return build_repository(name, ks, enc, image_name=NAME, image_bytes=image_bytes, hardware_id=HW,
                            release_counter=RC, ecu_id=ECU if name == "director" else None)


def make_scenario(scheme_name: str, encoding: str, threshold: int = 1) -> Scenario:
    ks = {r: make_keyset(scheme_name, threshold) for r in REPOS}
    repos = {r: _repo(r, ks[r], encoding, IMAGE) for r in REPOS}
    state = make_state(repos["director"].files, repos["image"].files, encoding, hardware_id=HW, ecu_id=ECU)
    return Scenario(scheme_name, encoding, threshold, ks, dict(repos["director"].files),
                    dict(repos["image"].files), IMAGE, state, DEFAULT_NOW)


def run(sc: Scenario):
    """Retourne (True, "") si la mise a jour est acceptee, sinon (False, code d'erreur)."""
    try:
        if sc.mode == "full":
            verify_full(sc.director, sc.image, sc.encoding, sc.state, sc.now, sc.image_bytes)
        else:
            verify_partial(sc.director, sc.encoding, sc.state, sc.now, sc.image_bytes)
        return True, ""
    except VerificationError as e:
        return False, e.code


# ---------- outils de modification --------------------------------------------------------------
def _edit(raw: bytes, enc: str, fn) -> bytes:
    """Relit un fichier, le modifie, le reecrit SANS le re-signer (les signatures deviennent fausses)."""
    obj = deserialize(raw, enc)
    fn(obj)
    return serialize(obj, enc)


def _classical_signature(kp, scheme_name: str, msg: bytes):
    """Meilleure signature qu'un attaquant 'quantique' sait produire : Ed25519 valide, jamais ML-DSA."""
    if scheme_name == "ed25519":
        return SCHEMES["ed25519"].sign(kp.sk, msg)
    if scheme_name == "hybrid-ed25519+ml-dsa-44":
        return SCHEMES["ed25519"].sign(kp.sk[0], msg) + bytes(ML44_SIG)   # partie ML-DSA bidon
    return bytes(ML44_SIG)                                                # ml-dsa-44 : impossible a forger


def _forged_targets(sc: Scenario, repo: str) -> bytes:
    signed = targets_signed(repo, NAME, EVIL_IMAGE, HW, RC, ECU if repo == "director" else None, 1, sc.now)
    msg = serialize(to_wire(signed, sc.encoding), sc.encoding)
    rk = sc.keysets[repo].roles["targets"]
    sigs = [{"keyid": kp.keyid, "sig": _classical_signature(kp, sc.scheme_name, msg)}
            for kp in rk.keys[:rk.threshold]]
    return make_file(signed, sigs, sc.encoding)


# ---------- les scenarios -----------------------------------------------------------------------
def valid_full(sc):
    return sc


def valid_partial(sc):
    return replace(sc, mode="partial")


def tampered_metadata(sc):
    d = dict(sc.director)
    d["targets"] = _edit(d["targets"], sc.encoding,
                         lambda o: o["signed"]["targets"][NAME]["custom"].__setitem__("release_counter", 99))
    return replace(sc, director=d)


def tampered_image(sc):
    return replace(sc, image_bytes=bytes([IMAGE[0] ^ 1]) + IMAGE[1:])


def rollback_metadata(sc):
    state = replace(sc.state, versions={**sc.state.versions, ("director", "timestamp"): 5})
    return replace(sc, state=state)


def rollback_release(sc):
    return replace(sc, state=replace(sc.state, release_counter=RC + 2))


def freeze_expired(sc):
    return replace(sc, now=sc.now + timedelta(days=2))     # le Timestamp (1 jour) est expire


def threshold_not_met(sc):                                  # seuil 2 : on retire une signature
    i = dict(sc.image)
    i["targets"] = _edit(i["targets"], sc.encoding, lambda o: o["signatures"].pop())
    return replace(sc, image=i)


def same_key_twice(sc):                                     # seuil 2 : la meme signature, deux fois
    i = dict(sc.image)
    i["targets"] = _edit(i["targets"], sc.encoding,
                         lambda o: o.__setitem__("signatures", [o["signatures"][0], o["signatures"][0]]))
    return replace(sc, image=i)


def director_image_mismatch(sc):                            # l'Image repository decrit un autre firmware
    other = _repo("image", sc.keysets["image"], sc.encoding, OTHER_IMAGE)
    return replace(sc, image=dict(other.files))


def classical_forgery_full(sc):                             # les DEUX depots forges + image malveillante
    d, i = dict(sc.director), dict(sc.image)
    d["targets"], i["targets"] = _forged_targets(sc, "director"), _forged_targets(sc, "image")
    return replace(sc, director=d, image=i, image_bytes=EVIL_IMAGE)


def classical_forgery_partial(sc):                          # Director forge, ECU a verification partielle
    d = dict(sc.director)
    d["targets"] = _forged_targets(sc, "director")
    return replace(sc, director=d, image_bytes=EVIL_IMAGE, mode="partial")


# nom -> (fonction, seuil requis)
ATTACKS = {
    "valid_full": (valid_full, 1),
    "valid_partial": (valid_partial, 1),
    "tampered_metadata": (tampered_metadata, 1),
    "tampered_image": (tampered_image, 1),
    "rollback_metadata": (rollback_metadata, 1),
    "rollback_release": (rollback_release, 1),
    "freeze_expired": (freeze_expired, 1),
    "threshold_not_met": (threshold_not_met, 2),
    "same_key_twice": (same_key_twice, 2),
    "director_image_mismatch": (director_image_mismatch, 1),
    "classical_forgery_full": (classical_forgery_full, 1),
    "classical_forgery_partial": (classical_forgery_partial, 1),
}

# Resultat attendu : "ACCEPTED" ou le code d'erreur. Les forgeries classiques REUSSISSENT contre Ed25519.
EXPECTED = {
    "valid_full": "ACCEPTED", "valid_partial": "ACCEPTED",
    "tampered_metadata": "signature-threshold", "tampered_image": "image-mismatch",
    "rollback_metadata": "rollback", "rollback_release": "release-rollback", "freeze_expired": "expired",
    "threshold_not_met": "signature-threshold", "same_key_twice": "signature-threshold",
    "director_image_mismatch": "director-image-mismatch",
}


def expected(attack: str, scheme_name: str) -> str:
    if attack.startswith("classical_forgery"):
        return "ACCEPTED" if scheme_name == "ed25519" else "signature-threshold"
    return EXPECTED[attack]


def outcome(attack: str, scheme_name: str, encoding: str) -> str:
    fn, t = ATTACKS[attack]
    ok, code = run(fn(make_scenario(scheme_name, encoding, t)))
    return "ACCEPTED" if ok else code
