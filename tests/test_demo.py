import subprocess
import sys
from pathlib import Path

DEMO = Path(__file__).resolve().parents[1] / "scripts" / "demo.py"


def run_demo(*extra):
    return subprocess.run([sys.executable, str(DEMO), "--no-pause", "--no-color", "--no-timing", *extra],
                          capture_output=True, text=True, encoding="utf-8", timeout=120)


def test_demo_runs_to_the_end():
    r = run_demo()
    assert r.returncode == 0, r.stderr
    for n in range(1, 9):
        assert f"SCENE {n} :" in r.stdout
    assert "FIN DE LA DEMONSTRATION" in r.stdout
    assert "inattendu" not in r.stdout           # tous les resultats conformes aux attentes


def test_demo_shows_the_key_result():
    r = run_demo("--scene", "5")
    assert r.returncode == 0, r.stderr
    assert "ACCEPTE : le firmware malveillant est installe" in r.stdout    # chaine Ed25519
    assert "REFUSE (signature-threshold" in r.stdout                        # chaine hybride


def test_demo_works_in_cbor():
    r = run_demo("--encoding", "cbor", "--scene", "4")
    assert r.returncode == 0, r.stderr
    assert "!! PASSE !!" in r.stdout
