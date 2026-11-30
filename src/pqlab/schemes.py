"""Couche d'abstraction des schemas de signature (decision D6).

Interface commune : keygen() -> (sk, pk_bytes), sign(sk, msg) -> bytes,
verify(pk_bytes, msg, sig) -> bool (jamais d'exception pour une signature invalide).

Schemas : Ed25519 (reference), ML-DSA-44, hybride composite Ed25519 + ML-DSA-44 (decision D3).
Composition AND : la signature n'est valide que si LES DEUX parties sont valides.
Les tailles des deux parties sont fixes, donc pas de prefixe de longueur.
"""
from __future__ import annotations

from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)

ED_PK, ED_SIG = 32, 64
ML44_PK, ML44_SIG = 1312, 2420


class Scheme(Protocol):
    name: str
    pk_size: int
    sig_size: int

    def keygen(self) -> tuple[Any, bytes]: ...
    def sign(self, sk: Any, msg: bytes) -> bytes: ...
    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool: ...


class Ed25519Scheme:
    name = "ed25519"
    pk_size, sig_size = ED_PK, ED_SIG

    def keygen(self):
        sk = ed25519.Ed25519PrivateKey.generate()
        return sk, sk.public_key().public_bytes(**RAW)

    def sign(self, sk, msg: bytes) -> bytes:
        return sk.sign(msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        if len(pk) != ED_PK or len(sig) != ED_SIG:
            return False
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        except InvalidSignature:
            return False


class MLDSA44Scheme:
    name = "ml-dsa-44"
    pk_size, sig_size = ML44_PK, ML44_SIG

    def keygen(self):
        sk = mldsa.MLDSA44PrivateKey.generate()
        return sk, sk.public_key().public_bytes_raw()

    def sign(self, sk, msg: bytes) -> bytes:
        return sk.sign(msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        # Controle de longueur explicite (cf. faille liboqs-python 0.16.0.2 sur cles trop courtes)
        if len(pk) != ML44_PK or len(sig) != ML44_SIG:
            return False
        try:
            mldsa.MLDSA44PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        except InvalidSignature:
            return False


class HybridScheme:
    """Cle composite : pk = ed_pk || mldsa_pk ; sig = ed_sig || mldsa_sig. Composition AND."""

    name = "hybrid-ed25519+ml-dsa-44"
    pk_size, sig_size = ED_PK + ML44_PK, ED_SIG + ML44_SIG

    def __init__(self):
        self._ed, self._ml = Ed25519Scheme(), MLDSA44Scheme()

    def keygen(self):
        sk_e, pk_e = self._ed.keygen()
        sk_m, pk_m = self._ml.keygen()
        return (sk_e, sk_m), pk_e + pk_m

    def sign(self, sk, msg: bytes) -> bytes:
        return self._ed.sign(sk[0], msg) + self._ml.sign(sk[1], msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        if len(pk) != self.pk_size or len(sig) != self.sig_size:
            return False
        ok_e = self._ed.verify(pk[:ED_PK], msg, sig[:ED_SIG])
        ok_m = self._ml.verify(pk[ED_PK:], msg, sig[ED_SIG:])
        return ok_e and ok_m  # AND : les deux sont evalues, les deux doivent etre valides


SCHEMES: dict[str, Scheme] = {s.name: s for s in (Ed25519Scheme(), MLDSA44Scheme(), HybridScheme())}


def check_backend() -> None:
    """Test d'installation : leve SystemExit si le backend ne gere pas ML-DSA-44."""
    try:
        mldsa.MLDSA44PrivateKey.generate()
    except UnsupportedAlgorithm:
        raise SystemExit("Backend sans ML-DSA-44 : mettre a jour 'cryptography'.")
