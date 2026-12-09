"""Rotation de la Root (tache T12) : remplacer des cles, ou MIGRER vers un autre schema, sans toucher au vehicule.

Une nouvelle Root de version N+1 doit etre signee :
  - par un seuil de cles de la Root PRECEDENTE (preuve que le detenteur legitime l'autorise),
  - ET par un seuil de cles de la nouvelle Root (preuve que les nouvelles cles existent).
Si une cle est commune aux deux Root, sa signature ne compte qu'une fois (donc moins de signatures a transporter).

Usages : remplacer des cles compromises ; migrer Ed25519 -> hybride (cryptoagilite).
Limite importante (scenario rotation_hijack_classical) : la rotation n'est sure que si les ANCIENNES cles Root
ne sont pas forgeables au moment ou elle a lieu. Migrer AVANT l'arrivee d'un attaquant quantique.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime

from .attacks import (ECU, EVIL_IMAGE, HW, IMAGE, NAME, RC, Scenario, _classical_signature)
from .canon import serialize
from .keys import ROLES, KeySet, RoleKeys, generate_keypair, make_keyset
from .metadata import (DEFAULT_NOW, REPOS, build_repository, make_file, root_signed, targets_signed,
                       timestamp_signed, to_wire)
from .schemes import SCHEMES

HYBRID = "hybrid-ed25519+ml-dsa-44"


def new_keyset(old_ks: KeySet, roles=("timestamp",), new_scheme: str | None = None) -> KeySet:
    """Nouvelles cles pour `roles` (meme schema), ou pour TOUS les roles si `new_scheme` (migration)."""
    if new_scheme:
        return make_keyset(new_scheme, old_ks.roles["root"].threshold)
    out = {}
    for r, rk in old_ks.roles.items():
        out[r] = (RoleKeys(rk.threshold, [generate_keypair(old_ks.scheme_name) for _ in rk.keys])
                  if r in roles else rk)
    return KeySet(old_ks.scheme_name, out)


def build_rotated_root(old_ks: KeySet, new_ks: KeySet, version: int, encoding: str,
                       now: datetime = DEFAULT_NOW, *, old_sign=None, use_old: bool = True,
                       use_new: bool = True) -> bytes:
    """Root v(N+1), signee par l'ancienne et la nouvelle Root. `use_old`/`use_new`/`old_sign` servent aux tests
    negatifs (signature manquante, signature de l'ancienne Root forgee)."""
    signed = root_signed(new_ks, version, now)
    msg = serialize(to_wire(signed, encoding), encoding)

    def real(kp, m):
        return SCHEMES[kp.scheme_name].sign(kp.sk, m)

    groups = []
    if use_old:
        groups.append((old_ks.roles["root"], old_sign or real))
    if use_new:
        groups.append((new_ks.roles["root"], real))
    sigs, seen = [], set()
    for rk, fn in groups:
        for kp in rk.keys[:rk.threshold]:
            if kp.keyid not in seen:                 # une cle commune ne signe qu'une fois
                seen.add(kp.keyid)
                sigs.append({"keyid": kp.keyid, "sig": fn(kp, msg)})
    return make_file(signed, sigs, encoding)


def _build(name, ks, enc, image_bytes, version, root_raw):
    return build_repository(name, ks, enc, image_name=NAME, image_bytes=image_bytes, hardware_id=HW,
                            release_counter=RC, ecu_id=ECU if name == "director" else None,
                            version=version, root_raw=root_raw)


def rotate_repo(name: str, old_ks: KeySet, encoding: str, *, roles=("timestamp",), new_scheme=None,
                version: int = 2, image_bytes: bytes = IMAGE, now: datetime = DEFAULT_NOW,
                previous_updates: list | None = None):
    """Retourne (nouveau jeu de cles, fichiers du depot incluant 'root_updates')."""
    new_ks = new_keyset(old_ks, roles, new_scheme)
    root_raw = build_rotated_root(old_ks, new_ks, version, encoding, now)
    repo = _build(name, new_ks, encoding, image_bytes, version, root_raw)
    files = dict(repo.files)
    files["root_updates"] = list(previous_updates or []) + [root_raw]
    return new_ks, files


def rotate_scenario(sc: Scenario, **kw) -> Scenario:
    ks, files = {}, {}
    for repo in REPOS:
        ks[repo], files[repo] = rotate_repo(repo, sc.keysets[repo], sc.encoding, image_bytes=sc.image_bytes, **kw)
    return replace(sc, keysets=ks, director=files["director"], image=files["image"])


# ---------- scenarios (meme principe que attacks.py) --------------------------------------------
def rotation_valid(sc):                      # remplacement des cles Timestamp
    return rotate_scenario(sc)


def rotation_to_hybrid(sc):                  # migration de TOUTES les cles vers l'hybride
    return rotate_scenario(sc, roles=ROLES, new_scheme=HYBRID)


def old_key_after_rotation(sc):              # l'ancienne cle Timestamp (compromise) signe apres la rotation
    rot = rotate_scenario(sc)
    old = sc.keysets["director"].roles["timestamp"]
    signed = timestamp_signed(rot.director["snapshot"], 2, sc.encoding, 2, sc.now)
    msg = serialize(to_wire(signed, sc.encoding), sc.encoding)
    sigs = [{"keyid": kp.keyid, "sig": SCHEMES[kp.scheme_name].sign(kp.sk, msg)} for kp in old.keys[:old.threshold]]
    d = dict(rot.director)
    d["timestamp"] = make_file(signed, sigs, sc.encoding)
    return replace(rot, director=d)


def post_migration_forgery(sc):              # apres migration vers l'hybride, forgerie avec les ANCIENNES cles
    mig = rotation_to_hybrid(sc)
    d, i = dict(mig.director), dict(mig.image)
    for repo, files in (("director", d), ("image", i)):
        old = sc.keysets[repo].roles["targets"]
        signed = targets_signed(repo, NAME, EVIL_IMAGE, HW, RC, ECU if repo == "director" else None, 2, sc.now)
        msg = serialize(to_wire(signed, sc.encoding), sc.encoding)
        sigs = [{"keyid": kp.keyid, "sig": _classical_signature(kp, kp.scheme_name, msg)}
                for kp in old.keys[:old.threshold]]
        files["targets"] = make_file(signed, sigs, sc.encoding)
    return replace(mig, director=d, image=i, image_bytes=EVIL_IMAGE)


def rotation_hijack_classical(sc):           # l'attaquant FORGE la signature de l'ancienne Root et se donne ses cles
    atk = {r: make_keyset(HYBRID, sc.threshold) for r in REPOS}
    files = {}
    for repo in REPOS:
        root_raw = build_rotated_root(
            sc.keysets[repo], atk[repo], 2, sc.encoding, sc.now,
            old_sign=lambda kp, m: _classical_signature(kp, kp.scheme_name, m))
        f = dict(_build(repo, atk[repo], sc.encoding, EVIL_IMAGE, 2, root_raw).files)
        f["root_updates"] = [root_raw]
        files[repo] = f
    return replace(sc, keysets=atk, director=files["director"], image=files["image"], image_bytes=EVIL_IMAGE)


ROTATION_SCENARIOS = {
    "rotation_valid": (rotation_valid, 1),
    "rotation_to_hybrid": (rotation_to_hybrid, 1),
    "old_key_after_rotation": (old_key_after_rotation, 1),
    "post_migration_forgery": (post_migration_forgery, 1),
    "rotation_hijack_classical": (rotation_hijack_classical, 1),
}


def expected_rotation(name: str, scheme_name: str) -> str:
    if name in ("rotation_valid", "rotation_to_hybrid"):
        return "ACCEPTED"
    if name == "rotation_hijack_classical":
        return "ACCEPTED" if scheme_name == "ed25519" else "signature-threshold"
    return "signature-threshold"


def outcome_rotation(name: str, scheme_name: str, encoding: str) -> str:
    from .attacks import make_scenario, run
    fn, t = ROTATION_SCENARIOS[name]
    ok, code = run(fn(make_scenario(scheme_name, encoding, t)))
    return "ACCEPTED" if ok else code
