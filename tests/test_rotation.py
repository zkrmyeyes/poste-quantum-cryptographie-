import sys
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqlab.attacks import make_scenario, run  # noqa: E402
from pqlab.canon import CBOR, JSON, deserialize  # noqa: E402
from pqlab.metadata import DEFAULT_NOW, REPOS  # noqa: E402
from pqlab.rotation import (HYBRID, ROTATION_SCENARIOS, build_rotated_root, expected_rotation,  # noqa: E402
                            new_keyset, outcome_rotation, rotate_repo, rotate_scenario)
from pqlab.schemes import SCHEMES  # noqa: E402
from pqlab.verifier import VerificationError, adopt_root, verify_full, verify_partial  # noqa: E402

ENCODINGS = [JSON, CBOR]


@pytest.mark.parametrize("enc", ENCODINGS)
@pytest.mark.parametrize("scheme", list(SCHEMES))
@pytest.mark.parametrize("name", list(ROTATION_SCENARIOS))
def test_rotation_matrix(name, scheme, enc):
    assert outcome_rotation(name, scheme, enc) == expected_rotation(name, scheme)


@pytest.mark.parametrize("enc", ENCODINGS)
def test_chain_of_two_rotations(enc):
    sc = make_scenario("ed25519", enc)
    ks2, f2 = rotate_repo("director", sc.keysets["director"], enc, version=2)
    ks3, f3 = rotate_repo("director", ks2, enc, version=3, previous_updates=f2["root_updates"])
    assert len(f3["root_updates"]) == 2
    ks2i, f2i = rotate_repo("image", sc.keysets["image"], enc, version=2)
    ks3i, f3i = rotate_repo("image", ks2i, enc, version=3, previous_updates=f2i["root_updates"])
    assert run(replace(sc, director=f3, image=f3i)) == (True, "")


@pytest.mark.parametrize("enc", ENCODINGS)
def test_version_skip_rejected(enc):
    sc = make_scenario("ed25519", enc)
    ks, files = rotate_repo("director", sc.keysets["director"], enc, version=3)   # v1 -> v3 directement
    with pytest.raises(VerificationError) as e:
        verify_full(files, sc.image, enc, sc.state, sc.now, sc.image_bytes)
    assert e.value.code == "root-version"


@pytest.mark.parametrize("use_old,use_new", [(False, True), (True, False)])
@pytest.mark.parametrize("enc", ENCODINGS)
def test_rotation_needs_both_signature_groups(enc, use_old, use_new):
    """La nouvelle Root doit etre endossee par l'ANCIENNE Root ET par elle-meme (cles Root rotees)."""
    sc = make_scenario("ed25519", enc)
    old = sc.keysets["director"]
    new = new_keyset(old, roles=("root", "timestamp"))      # les cles Root changent aussi
    root_raw = build_rotated_root(old, new, 2, enc, use_old=use_old, use_new=use_new)
    from pqlab.rotation import _build
    f = dict(_build("director", new, enc, sc.image_bytes, 2, root_raw).files)
    f["root_updates"] = [root_raw]
    with pytest.raises(VerificationError) as e:
        verify_full(f, sc.image, enc, sc.state, sc.now, sc.image_bytes)
    assert e.value.code == "signature-threshold"


@pytest.mark.parametrize("enc", ENCODINGS)
def test_rollback_to_old_root_after_adoption(enc):
    """Apres adoption de la Root v2, servir de nouveau les fichiers d'origine (Root v1) est un rollback."""
    sc0 = make_scenario("ed25519", enc)
    rot = rotate_scenario(sc0)
    state = rot.state
    for repo, files in (("director", rot.director), ("image", rot.image)):
        state = adopt_root(state, repo, files, enc, rot.now)
    assert state.versions[("director", "root")] == 2
    with pytest.raises(VerificationError) as e:        # fichiers v1 d'origine, cles Root inchangees
        verify_full(sc0.director, sc0.image, enc, state, rot.now, sc0.image_bytes)
    assert e.value.code == "rollback"


@pytest.mark.parametrize("enc", ENCODINGS)
def test_adopted_root_persists_without_root_updates(enc):
    sc = rotate_scenario(make_scenario("ed25519", enc))
    state = sc.state
    for repo, files in (("director", sc.director), ("image", sc.image)):
        state = adopt_root(state, repo, files, enc, sc.now)
    d = {k: v for k, v in sc.director.items() if k != "root_updates"}
    i = {k: v for k, v in sc.image.items() if k != "root_updates"}
    verify_full(d, i, enc, state, sc.now, sc.image_bytes)    # accepte, sans rejouer la chaine


@pytest.mark.parametrize("enc", ENCODINGS)
def test_partial_ecu_cannot_follow_key_rotation(enc):
    """Un ECU a verification partielle ne traite pas la Root : apres rotation des cles Targets du Director,
    ses cles preinstallees sont perimees et il REFUSE une mise a jour legitime."""
    sc = make_scenario("ed25519", enc)
    rot = rotate_scenario(sc, roles=("targets",))
    full = verify_full(rot.director, rot.image, enc, rot.state, rot.now, rot.image_bytes)   # ECU complet : OK
    assert full["mode"] == "full"
    with pytest.raises(VerificationError) as e:                                              # ECU partiel : refus
        verify_partial(rot.director, enc, rot.state, rot.now, rot.image_bytes)
    assert e.value.code == "signature-threshold"


@pytest.mark.parametrize("enc", ENCODINGS)
def test_signature_count_in_rotated_root(enc):
    sc = make_scenario("ed25519", enc)
    old = sc.keysets["director"]
    same_root_keys = new_keyset(old, roles=("timestamp",))            # cles Root inchangees
    new_root_keys = new_keyset(old, roles=("root", "timestamp"))      # cles Root changees
    n_same = len(deserialize(build_rotated_root(old, same_root_keys, 2, enc), enc)["signatures"])
    n_new = len(deserialize(build_rotated_root(old, new_root_keys, 2, enc), enc)["signatures"])
    assert (n_same, n_new) == (1, 2)    # une cle commune ne signe qu'une fois ; sinon 2 x seuil


def test_threshold_2_rotation_with_new_root_keys_carries_4_signatures():
    sc = make_scenario("ml-dsa-44", CBOR, threshold=2)
    old = sc.keysets["director"]
    new = new_keyset(old, roles=("root",))
    assert len(deserialize(build_rotated_root(old, new, 2, CBOR), CBOR)["signatures"]) == 4


def test_migration_ed25519_to_hybrid_changes_key_types():
    sc = rotate_scenario(make_scenario("ed25519", JSON), roles=("root", "targets", "snapshot", "timestamp"),
                         new_scheme=HYBRID)
    root = deserialize(sc.director["root"], JSON)["signed"]
    assert {k["keytype"] for k in root["keys"].values()} == {"hybrid-ed25519-ml-dsa"}
    assert run(sc) == (True, "")
