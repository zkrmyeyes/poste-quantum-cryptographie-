import sys
from pathlib import Path

import cbor2
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqlab.canon import (CBOR, JSON, canonical_cbor, canonical_json, deserialize,  # noqa: E402
                         jsonable, serialize)
from pqlab.schemes import SCHEMES  # noqa: E402

ENCODINGS = [JSON, CBOR]


def sample_signed(pk=b"\x01" * 32):
    """Objet de type 'Targets' (octets bruts : convertis en hex pour le JSON via jsonable)."""
    return {
        "_type": "targets", "spec_version": "1.0.34", "version": 5,
        "expires": "2027-03-01T00:00:00Z",
        "targets": {"ecu_fw_v2.bin": {"length": 262144, "hashes": {"sha256": b"\xab" * 32},
                                      "custom": {"hardware_id": "ECU-BRAKE-01", "release_counter": 7}}},
        "pk": pk,
    }


def prepare(obj, encoding):
    return jsonable(obj) if encoding == JSON else obj


# --- 1. L'ordre des cles ne change pas les octets -------------------------------------------
def test_json_key_order_irrelevant():
    assert canonical_json({"b": 1, "a": 2}) == canonical_json({"a": 2, "b": 1}) == b'{"a":2,"b":1}'


def test_cbor_key_order_irrelevant():
    assert canonical_cbor({"b": 1, "a": 2}) == canonical_cbor({"a": 2, "b": 1})


def test_json_no_whitespace_and_utf8():
    assert canonical_json({"nom": "é"}) == '{"nom":"é"}'.encode("utf-8")


# --- 2. Aller-retour et idempotence ---------------------------------------------------------
@pytest.mark.parametrize("enc", ENCODINGS)
def test_roundtrip_and_idempotence(enc):
    obj = prepare(sample_signed(), enc)
    raw = serialize(obj, enc)
    back = deserialize(raw, enc)
    assert back == obj
    assert serialize(back, enc) == raw  # re-serialiser ce qu'on a lu redonne les memes octets


# --- 3. Ordre CBOR conforme a RFC 8949 4.2.1 (octets des cles encodees, ordre lexicographique) -
def _check_order(node):
    if isinstance(node, dict):
        keys = list(node.keys())
        assert keys == sorted(keys, key=cbor2.dumps), f"ordre non deterministe : {keys}"
        for v in node.values():
            _check_order(v)
    elif isinstance(node, list):
        for v in node:
            _check_order(v)


def test_cbor_map_order_is_bytewise_lexicographic():
    obj = {"zz": 1, "a": 2, "b" * 30: 3, "ab": {"y": 1, "x": 2, "xx": 3}, "_type": "t"}
    _check_order(cbor2.loads(canonical_cbor(obj)))
    _check_order(cbor2.loads(canonical_cbor(sample_signed())))


# --- 4. Interdits ---------------------------------------------------------------------------
@pytest.mark.parametrize("fn", [canonical_json, canonical_cbor])
def test_float_rejected(fn):
    with pytest.raises(TypeError):
        fn({"v": 1.5})


@pytest.mark.parametrize("fn", [canonical_json, canonical_cbor])
def test_non_string_key_rejected(fn):
    with pytest.raises(TypeError):
        fn({1: "a"})


def test_bytes_rejected_in_json_but_ok_in_cbor():
    with pytest.raises(TypeError):
        canonical_json({"k": b"\x00"})
    assert isinstance(canonical_cbor({"k": b"\x00"}), bytes)


# --- 5. Surcout d'encodage d'une signature ML-DSA-44 (2420 octets) ---------------------------
def test_signature_overhead_json_hex_vs_cbor():
    sig = b"\x00" * 2420
    assert len(canonical_cbor(sig)) == 2420 + 3                 # en-tete CBOR de 3 octets
    assert len(canonical_json(jsonable(sig))) == 2 * 2420 + 2   # hex + 2 guillemets


# --- 6. Le coeur du projet : signer -> ecrire -> relire -> re-serialiser -> verifier ----------
def build_file(signed, sk, scheme, enc):
    msg = serialize(prepare(signed, enc), enc)          # octets canoniques signes
    sig = scheme.sign(sk, msg)
    entry = {"keyid": "k1", "sig": sig}
    f = {"signed": signed, "signatures": [entry]}
    return serialize(prepare(f, enc), enc)              # fichier ecrit


def verify_file(raw, pk, scheme, enc):
    obj = deserialize(raw, enc)
    sig = obj["signatures"][0]["sig"]
    if enc == JSON:
        sig = bytes.fromhex(sig)
    msg = serialize(obj["signed"], enc)                 # RE-serialisation cote verificateur
    return scheme.verify(pk, msg, sig)


@pytest.mark.parametrize("enc", ENCODINGS)
@pytest.mark.parametrize("name", list(SCHEMES))
def test_sign_write_read_verify(name, enc):
    sc = SCHEMES[name]
    sk, pk = sc.keygen()
    raw = build_file(sample_signed(), sk, sc, enc)
    assert verify_file(raw, pk, sc, enc)


@pytest.mark.parametrize("enc", ENCODINGS)
@pytest.mark.parametrize("name", list(SCHEMES))
def test_tampered_field_rejected(name, enc):
    sc = SCHEMES[name]
    sk, pk = sc.keygen()
    raw = build_file(sample_signed(), sk, sc, enc)
    obj = deserialize(raw, enc)
    obj["signed"]["version"] = 6                         # un attaquant modifie la version
    tampered = serialize(obj, enc)
    assert not verify_file(tampered, pk, sc, enc)
