import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqlab.schemes import ED_SIG, ML44_SIG, SCHEMES  # noqa: E402

MSG = b"metadonnees de test"


@pytest.mark.parametrize("name", list(SCHEMES))
def test_roundtrip_and_sizes(name):
    sc = SCHEMES[name]
    sk, pk = sc.keygen()
    sig = sc.sign(sk, MSG)
    assert len(pk) == sc.pk_size
    assert len(sig) == sc.sig_size
    assert sc.verify(pk, MSG, sig)


@pytest.mark.parametrize("name", list(SCHEMES))
def test_tampered_message_rejected(name):
    sc = SCHEMES[name]
    sk, pk = sc.keygen()
    sig = sc.sign(sk, MSG)
    assert not sc.verify(pk, MSG + b"!", sig)


@pytest.mark.parametrize("name", list(SCHEMES))
def test_wrong_key_rejected(name):
    sc = SCHEMES[name]
    sk, pk = sc.keygen()
    _, other_pk = sc.keygen()
    sig = sc.sign(sk, MSG)
    assert not sc.verify(other_pk, MSG, sig)


@pytest.mark.parametrize("name", list(SCHEMES))
def test_bad_lengths_rejected(name):
    sc = SCHEMES[name]
    sk, pk = sc.keygen()
    sig = sc.sign(sk, MSG)
    assert not sc.verify(pk[:-1], MSG, sig)
    assert not sc.verify(pk, MSG, sig[:-1])
    assert not sc.verify(b"", MSG, b"")


def test_hybrid_rejects_classical_only():
    """Demo cle du projet : une signature Ed25519 valide SEULE ne suffit pas."""
    hy = SCHEMES["hybrid-ed25519+ml-dsa-44"]
    ed = SCHEMES["ed25519"]
    sk, pk = hy.keygen()
    sk_ed, _ = sk
    classical_sig = ed.sign(sk_ed, MSG)
    forged = classical_sig + b"\x00" * ML44_SIG
    assert not hy.verify(pk, MSG, forged)
    assert not hy.verify(pk, MSG, classical_sig)


def test_hybrid_rejects_if_pq_part_invalid_even_if_classical_valid():
    hy = SCHEMES["hybrid-ed25519+ml-dsa-44"]
    sk, pk = hy.keygen()
    sig = bytearray(hy.sign(sk, MSG))
    sig[ED_SIG + 10] ^= 0x01
    assert not hy.verify(pk, MSG, bytes(sig))


def test_hybrid_rejects_if_classical_part_invalid_even_if_pq_valid():
    hy = SCHEMES["hybrid-ed25519+ml-dsa-44"]
    sk, pk = hy.keygen()
    sig = bytearray(hy.sign(sk, MSG))
    sig[3] ^= 0x01
    assert not hy.verify(pk, MSG, bytes(sig))
