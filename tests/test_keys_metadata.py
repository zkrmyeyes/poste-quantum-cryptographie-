import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqlab.canon import CBOR, JSON, deserialize, serialize  # noqa: E402
from pqlab.keys import ROLES, compute_keyid, generate_keypair, make_keyset  # noqa: E402
from pqlab.metadata import build_update, filename  # noqa: E402
from pqlab.schemes import SCHEMES  # noqa: E402

IMAGE = bytes(range(256)) * 64          # 16 Kio, factice
SCHEME_NAMES = list(SCHEMES)
ENCODINGS = [JSON, CBOR]


def _bytes(x, enc):
    return bytes.fromhex(x) if enc == JSON else x


# ---------------- keys.py ----------------
@pytest.mark.parametrize("name", SCHEME_NAMES)
def test_keyid_deterministic_and_unique(name):
    a, b = generate_keypair(name), generate_keypair(name)
    assert a.keyid == compute_keyid(a.obj) and len(a.keyid) == 64
    assert a.keyid != b.keyid


def test_keyset_structure_and_threshold():
    ks = make_keyset("ml-dsa-44", threshold=2)
    assert set(ks.roles) == set(ROLES)
    for rk in ks.roles.values():
        assert rk.threshold == 2 and len(rk.keys) == 2
        assert len({k.keyid for k in rk.keys}) == 2


def test_keyset_rejects_bad_parameters():
    with pytest.raises(ValueError):
        make_keyset("ed25519", threshold=0)
    with pytest.raises(ValueError):
        make_keyset("ed25519", threshold=2, keys_per_role=1)
    with pytest.raises(ValueError):
        generate_keypair("rsa")


# ------ verification minimale pour les tests (le vrai verificateur = tache T9) ------
def valid_signature_count(repo, role):
    obj = deserialize(repo.files[role], repo.encoding)
    root = deserialize(repo.files["root"], repo.encoding)["signed"]
    msg = serialize(obj["signed"], repo.encoding)
    sc = SCHEMES[repo.scheme_name]
    ok = set()
    for s in obj["signatures"]:
        if s["keyid"] in root["roles"][role]["keyids"]:
            pk = _bytes(root["keys"][s["keyid"]]["keyval"]["public"], repo.encoding)
            if sc.verify(pk, msg, _bytes(s["sig"], repo.encoding)):
                ok.add(s["keyid"])          # cles DISTINCTES
    return len(ok)


# ---------------- metadata.py ----------------
@pytest.mark.parametrize("enc", ENCODINGS)
@pytest.mark.parametrize("name", SCHEME_NAMES)
def test_update_has_8_files_all_signed_to_threshold(name, enc):
    upd = build_update(name, enc, image_bytes=IMAGE)
    assert set(upd) == {"director", "image"}
    nfiles = 0
    for repo in upd.values():
        assert tuple(repo.files) == ROLES
        for role in ROLES:
            nfiles += 1
            assert valid_signature_count(repo, role) >= repo.threshold
    assert nfiles == 8


@pytest.mark.parametrize("enc", ENCODINGS)
@pytest.mark.parametrize("name", SCHEME_NAMES)
def test_threshold_2_gives_two_signatures_per_file(name, enc):
    upd = build_update(name, enc, threshold=2, image_bytes=IMAGE)
    for repo in upd.values():
        for role in ROLES:
            assert valid_signature_count(repo, role) == 2


@pytest.mark.parametrize("enc", ENCODINGS)
def test_chain_links(enc):
    upd = build_update("ed25519", enc, image_bytes=IMAGE)
    for repo in upd.values():
        ts = deserialize(repo.files["timestamp"], enc)["signed"]
        snap_meta = ts["meta"][filename("snapshot", enc)]
        raw_snap = repo.files["snapshot"]
        assert snap_meta["length"] == len(raw_snap)
        assert _bytes(snap_meta["hashes"]["sha256"], enc) == hashlib.sha256(raw_snap).digest()
        snap = deserialize(raw_snap, enc)["signed"]
        tg = deserialize(repo.files["targets"], enc)["signed"]
        assert snap["meta"][filename("targets", enc)]["version"] == tg["version"] == 1
        entry = tg["targets"]["ecu_fw_v2.bin"]
        assert entry["length"] == len(IMAGE)
        assert _bytes(entry["hashes"]["sha256"], enc) == hashlib.sha256(IMAGE).digest()


@pytest.mark.parametrize("enc", ENCODINGS)
def test_director_has_ecu_id_image_does_not(enc):
    upd = build_update("ed25519", enc, image_bytes=IMAGE)
    d = deserialize(upd["director"].files["targets"], enc)["signed"]["targets"]["ecu_fw_v2.bin"]["custom"]
    i = deserialize(upd["image"].files["targets"], enc)["signed"]["targets"]["ecu_fw_v2.bin"]["custom"]
    assert d["ecu_id"] == "SN-0001" and "ecu_id" not in i
    assert d["hardware_id"] == i["hardware_id"] and d["release_counter"] == i["release_counter"]


@pytest.mark.parametrize("name", SCHEME_NAMES)
def test_signature_and_key_bytes_match_theory(name):
    sc = SCHEMES[name]
    for enc in ENCODINGS:
        for t in (1, 2):
            upd = build_update(name, enc, threshold=t, image_bytes=IMAGE)
            assert sum(r.signature_bytes() for r in upd.values()) == 8 * t * sc.sig_size
            assert sum(r.key_bytes() for r in upd.values()) == 2 * 4 * t * sc.pk_size


def test_director_and_image_have_independent_keys():
    upd = build_update("ed25519", JSON, image_bytes=IMAGE)
    kd = set(deserialize(upd["director"].files["root"], JSON)["signed"]["keys"])
    ki = set(deserialize(upd["image"].files["root"], JSON)["signed"]["keys"])
    assert kd.isdisjoint(ki)


def test_json_files_are_valid_json():
    upd = build_update("ml-dsa-44", JSON, image_bytes=IMAGE)
    for repo in upd.values():
        for raw in repo.files.values():
            json.loads(raw.decode("utf-8"))


@pytest.mark.parametrize("name", SCHEME_NAMES)
def test_cbor_smaller_than_json(name):
    j = sum(r.total_bytes() for r in build_update(name, JSON, image_bytes=IMAGE).values())
    c = sum(r.total_bytes() for r in build_update(name, CBOR, image_bytes=IMAGE).values())
    assert c < j


def test_tampered_signed_part_breaks_signature():
    upd = build_update("hybrid-ed25519+ml-dsa-44", CBOR, image_bytes=IMAGE)
    repo = upd["director"]
    obj = deserialize(repo.files["targets"], CBOR)
    obj["signed"]["version"] = 2
    repo.files["targets"] = serialize(obj, CBOR)
    assert valid_signature_count(repo, "targets") == 0
