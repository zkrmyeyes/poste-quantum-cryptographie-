import hashlib
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqlab.schemes import DIRECT_ML44, SCHEMES, tap21_presign  # noqa: E402

MSG = b'{"_type":"targets","version":5}'


def test_presign_format():
    p = tap21_presign(MSG)
    assert p[:3] == bytes([0x74, 0x75, 0x66])            # "tuf"
    assert p[3] == 0x01                                   # version
    assert p[4:] == hashlib.sha512(MSG).digest()          # SHA-512
    assert len(p) == 3 + 1 + 64 == 68


def test_presign_size_independent_of_message_size():
    assert len(tap21_presign(b"x")) == len(tap21_presign(b"x" * 1_000_000)) == 68


def test_unknown_version_rejected():
    with pytest.raises(ValueError):
        tap21_presign(MSG, version=2)


def test_mldsa_signs_presign_string_not_raw_message():
    """La signature ML-DSA porte sur la chaine de pre-signature, JAMAIS sur le message brut."""
    sc = SCHEMES["ml-dsa-44"]
    sk, pk = sc.keygen()
    sig = sc.sign(sk, MSG)
    pub = mldsa.MLDSA44PublicKey.from_public_bytes(pk)
    pub.verify(sig, tap21_presign(MSG))                   # valide sur la chaine TAP 21
    with pytest.raises(InvalidSignature):
        pub.verify(sig, MSG)                              # invalide sur le message brut


def test_direct_and_tap21_signatures_are_not_interchangeable():
    sk, pk = SCHEMES["ml-dsa-44"].keygen()
    sig_tap = SCHEMES["ml-dsa-44"].sign(sk, MSG)
    assert not DIRECT_ML44.verify(pk, MSG, sig_tap)
    sig_direct = DIRECT_ML44.sign(sk, MSG)
    assert not SCHEMES["ml-dsa-44"].verify(pk, MSG, sig_direct)


def test_ed25519_signs_raw_message_like_tuf():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    sc = SCHEMES["ed25519"]
    sk, pk = sc.keygen()
    sig = sc.sign(sk, MSG)
    ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, MSG)  # leve une exception si faux


def test_hybrid_mixed_inputs():
    """Hybride : Ed25519 sur le message brut, ML-DSA sur la chaine TAP 21."""
    hy = SCHEMES["hybrid-ed25519+ml-dsa-44"]
    sk, pk = hy.keygen()
    sig = hy.sign(sk, MSG)
    assert hy.verify(pk, MSG, sig)
    ml_pub = mldsa.MLDSA44PublicKey.from_public_bytes(pk[32:])
    ml_pub.verify(sig[64:], tap21_presign(MSG))