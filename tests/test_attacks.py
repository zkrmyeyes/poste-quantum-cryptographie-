import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqlab.attacks import ATTACKS, expected, make_scenario, outcome, run  # noqa: E402
from pqlab.canon import CBOR, JSON  # noqa: E402
from pqlab.schemes import SCHEMES  # noqa: E402

ENCODINGS = [JSON, CBOR]


@pytest.mark.parametrize("enc", ENCODINGS)
@pytest.mark.parametrize("scheme", list(SCHEMES))
@pytest.mark.parametrize("attack", list(ATTACKS))
def test_attack_matrix(attack, scheme, enc):
    assert outcome(attack, scheme, enc) == expected(attack, scheme)


@pytest.mark.parametrize("enc", ENCODINGS)
def test_truncated_file_is_malformed(enc):
    sc = make_scenario("ed25519", enc)
    sc.director["timestamp"] = sc.director["timestamp"][:40]
    assert run(sc) == (False, "malformed")


@pytest.mark.parametrize("enc", ENCODINGS)
def test_wrong_ecu_gets_no_target(enc):
    from dataclasses import replace
    sc = make_scenario("ed25519", enc)
    sc = replace(sc, state=replace(sc.state, ecu_id="SN-9999"))
    assert run(sc) == (False, "ecu-mismatch")


@pytest.mark.parametrize("enc", ENCODINGS)
def test_wrong_hardware_is_rejected(enc):
    from dataclasses import replace
    sc = make_scenario("ed25519", enc)
    sc = replace(sc, state=replace(sc.state, hardware_id="ECU-OTHER"))
    assert run(sc) == (False, "hardware-mismatch")


def test_unauthorised_key_signature_is_ignored():
    """Une signature valide d'une cle qui n'est PAS autorisee pour le role ne compte pas."""
    from dataclasses import replace
    from pqlab.attacks import _edit
    from pqlab.keys import generate_keypair
    from pqlab.metadata import to_wire
    from pqlab.canon import deserialize, serialize
    sc = make_scenario("ed25519", JSON)
    intruder = generate_keypair("ed25519")
    obj = deserialize(sc.image["targets"], JSON)
    msg = serialize(obj["signed"], JSON)
    obj["signatures"] = [{"keyid": intruder.keyid, "sig": SCHEMES["ed25519"].sign(intruder.sk, msg).hex()}]
    i = dict(sc.image)
    i["targets"] = serialize(obj, JSON)
    assert run(replace(sc, image=i)) == (False, "signature-threshold")
