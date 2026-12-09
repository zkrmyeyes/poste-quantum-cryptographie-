"""T13 : matrice des attaques. Pour chaque scenario et chaque schema, le client "vehicule" accepte-t-il
la mise a jour ? (ACCEPTE = mise a jour installee ; sinon le code de rejet).

Usage : python scripts/attack_matrix.py [--encoding json|cbor]
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqlab.attacks import ATTACKS, expected, outcome  # noqa: E402
from pqlab.rotation import ROTATION_SCENARIOS, expected_rotation, outcome_rotation  # noqa: E402
from pqlab.schemes import SCHEMES, check_backend  # noqa: E402

SHORT = {"ed25519": "ed25519", "ml-dsa-44": "ml-dsa-44", "hybrid-ed25519+ml-dsa-44": "hybride"}
LEGIT = {"valid_full", "valid_partial"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--encoding", choices=["json", "cbor"], default="cbor")
    args = ap.parse_args()
    check_backend()

    schemes = list(SCHEMES)
    print(f"Encodage {args.encoding}. Seuil 1 (seuil 2 pour threshold_not_met et same_key_twice).\n")
    print(f"{'scenario':<26}" + "".join(f"{SHORT[s]:<36}" for s in schemes))
    print("-" * (26 + 36 * len(schemes)))
    problems = 0
    for attack in ATTACKS:
        row = f"{attack:<26}"
        for s in schemes:
            got = outcome(attack, s, args.encoding)
            cell = "ACCEPTE" if got == "ACCEPTED" else f"rejete ({got})"
            if attack not in LEGIT and got == "ACCEPTED":
                cell = "ACCEPTE <== ATTAQUE REUSSIE"
            if got != expected(attack, s):
                cell += " [INATTENDU]"
                problems += 1
            row += f"{cell:<36}"
        print(row)
    print("\nRotation de la Root (T12) :")
    print("-" * (26 + 36 * len(schemes)))
    for name in ROTATION_SCENARIOS:
        row = f"{name:<26}"
        for s in schemes:
            got = outcome_rotation(name, s, args.encoding)
            cell = "ACCEPTE" if got == "ACCEPTED" else f"rejete ({got})"
            if name == "rotation_hijack_classical" and got == "ACCEPTED":
                cell = "ACCEPTE <== ATTAQUE REUSSIE"
            if got != expected_rotation(name, s):
                cell += " [INATTENDU]"
                problems += 1
            row += f"{cell:<36}"
        print(row)
    print()
    print("Lecture : 'valid_*' doivent etre ACCEPTE ; tous les autres doivent etre rejetes.")
    print("Exception voulue : une forgerie de signature CLASSIQUE reussit contre Ed25519 (attaquant quantique)")
    print("et echoue contre ML-DSA-44 et contre l'hybride (la partie post-quantique est fausse).")
    print("\nResultats conformes aux attentes." if problems == 0 else f"\n{problems} resultat(s) INATTENDU(S).")


if __name__ == "__main__":
    main()
