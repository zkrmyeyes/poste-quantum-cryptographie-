import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqlab.bench import MODES, count_verifications, make_cell, measure_interleaved  # noqa: E402
from pqlab.canon import CBOR, JSON  # noqa: E402
from pqlab.schemes import SCHEMES  # noqa: E402

EXPECTED_SIGS = {"complete_rotation": 8, "complete_steady": 6, "partial": 1}
EXPECTED_FILES = {"complete_rotation": 8, "complete_steady": 6, "partial": 1}


@pytest.mark.parametrize("enc", [JSON, CBOR])
@pytest.mark.parametrize("t", [1, 2])
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("scheme", list(SCHEMES))
def test_cell_counts(scheme, mode, t, enc):
    cell = make_cell(scheme, enc, t, mode)             # make_cell exige une mise a jour VALIDE
    assert cell.files_served == EXPECTED_FILES[mode]
    assert count_verifications(cell.call) == EXPECTED_SIGS[mode] * t


def test_instrumentation_is_removed_afterwards():
    cell = make_cell("ed25519", CBOR, 1, "partial")
    count_verifications(cell.call)
    assert "verify" not in SCHEMES["ed25519"].__dict__   # plus d'attribut d'instance : methode d'origine


def test_bytes_served_ordering():
    b = {m: make_cell("ml-dsa-44", CBOR, 1, m).bytes_served for m in MODES}
    assert b["partial"] < b["complete_steady"] < b["complete_rotation"]


def test_measure_interleaved_samples_and_cleanup():
    import gc
    cells = [make_cell("ed25519", CBOR, 1, "partial"), make_cell("ml-dsa-44", CBOR, 1, "partial")]
    totals, crypto = measure_interleaved(cells, runs=20, block=10, seed=1, spin_seconds=0.05)
    assert [len(x) for x in totals] == [20, 20]            # runs mesures par cellule
    assert all(len(c) >= 4 for c in crypto)
    assert all(v > 0 for x in totals for v in x)
    assert gc.isenabled()                                  # le ramasse-miettes est reactive
    assert "verify" not in SCHEMES["ed25519"].__dict__     # instrumentation retiree
