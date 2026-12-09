"""Outils du banc de mesure (tache T14) : construction d'une "cellule" de mesure et comptage des verifications.

36 cellules = 3 schemas x 2 encodages x 2 seuils x 3 modes :
  complete_rotation : verification complete AVEC rotation de la Root (les 8 fichiers, dont une Root v2)
  complete_steady   : verification complete courante, Root inchangee et non retransmise (6 fichiers)
  partial           : verification partielle (Targets du Director seulement : 1 fichier)
"""
from __future__ import annotations

import time
from contextlib import contextmanager
from dataclasses import dataclass

from .attacks import make_scenario
from .metadata import ROLES
from .rotation import rotate_scenario
from .schemes import SCHEMES
from .verifier import verify_full, verify_partial

MODES = ("complete_rotation", "complete_steady", "partial")


@dataclass
class Cell:
    scheme: str
    encoding: str
    threshold: int
    mode: str
    call: object            # fonction sans argument : lance UNE verification (leve si rejet)
    files_served: int       # fichiers de metadonnees transmis au vehicule
    bytes_served: int       # octets de ces fichiers


def make_cell(scheme_name: str, encoding: str, threshold: int, mode: str) -> Cell:
    sc = make_scenario(scheme_name, encoding, threshold)
    if mode == "complete_rotation":
        sc = rotate_scenario(sc)                       # Timestamp : nouvelles cles ; Root v2 signee
        d, i = sc.director, sc.image
        served = [d[r] for r in ROLES] + [i[r] for r in ROLES]       # la Root v2 n'est comptee qu'une fois
    elif mode == "complete_steady":
        d = {k: v for k, v in sc.director.items() if k != "root"}
        i = {k: v for k, v in sc.image.items() if k != "root"}
        served = [d[r] for r in ROLES if r != "root"] + [i[r] for r in ROLES if r != "root"]
    elif mode == "partial":
        d, i = sc.director, None
        served = [sc.director["targets"]]
    else:
        raise ValueError(f"mode inconnu : {mode!r}")
    if mode == "partial":
        def call():
            return verify_partial(d, encoding, sc.state, sc.now, sc.image_bytes)
    else:
        def call():
            return verify_full(d, i, encoding, sc.state, sc.now, sc.image_bytes)
    call()                                             # une cellule doit etre une mise a jour VALIDE
    return Cell(scheme_name, encoding, threshold, mode, call, len(served), sum(len(x) for x in served))


@contextmanager
def instrument():
    """Compte les verifications de signature (une signature hybride = 1) et leur duree cumulee."""
    stats = {"n": 0, "ns": 0}
    for sc in SCHEMES.values():
        orig = sc.verify

        def wrapped(pk, msg, sig, _o=orig):
            t0 = time.perf_counter_ns()
            r = _o(pk, msg, sig)
            stats["ns"] += time.perf_counter_ns() - t0
            stats["n"] += 1
            return r
        sc.verify = wrapped
    try:
        yield stats
    finally:
        for sc in SCHEMES.values():
            del sc.verify                              # retire l'instrumentation


def count_verifications(call) -> int:
    with instrument() as st:
        call()
    return st["n"]


def percentile(sorted_vals, p):
    k = max(0, min(len(sorted_vals) - 1, round(p / 100 * (len(sorted_vals) - 1))))
    return sorted_vals[k]


def measure(call, runs: int, warmup: int = 50):
    """Retourne (temps totaux tries en ns, mediane du temps cryptographique seul en ns)."""
    for _ in range(warmup):
        call()
    totals = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        call()
        totals.append(time.perf_counter_ns() - t0)
    totals.sort()
    crypto = []
    for _ in range(max(runs // 5, 20)):                # passe instrumentee, separee (evite de fausser le total)
        with instrument() as st:
            call()
        crypto.append(st["ns"])
    crypto.sort()
    return totals, crypto[len(crypto) // 2]
