"""Taches T5/T6 : genere les 8 fichiers de metadonnees (2 depots x 4 roles) pour chaque schema et chaque
encodage, les ecrit dans results/repos/, et affiche le tableau "theorie contre realite" des tailles.

Usage :
  python scripts/generate_repos.py                    # seuil 1
  python scripts/generate_repos.py --threshold 2
  python scripts/generate_repos.py --image-kib 256    # taille du firmware factice (defaut : 256 Kio)
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from pqlab.canon import CBOR, JSON  # noqa: E402
from pqlab.metadata import build_update, filename  # noqa: E402
from pqlab.schemes import SCHEMES, check_backend  # noqa: E402

SHORT = {"ed25519": "ed25519", "ml-dsa-44": "ml-dsa-44", "hybrid-ed25519+ml-dsa-44": "hybride"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--threshold", type=int, default=1)
    ap.add_argument("--image-kib", type=int, default=256)
    args = ap.parse_args()
    check_backend()

    image = (bytes(range(256)) * 4096)[: args.image_kib * 1024]   # firmware factice, deterministe
    out_root = ROOT / "results" / "repos"
    t = args.threshold
    print(f"Seuil t={t} | firmware factice {len(image)} o | fichiers ecrits dans {out_root}\n")
    print(f"{'schema':<10}{'enc':<6}{'total(o)':>9}{'sig(o)':>9}{'cles(o)':>9}{'hex(o)':>9}{'struct(o)':>10}"
          f"  sig=theorie  cles=theorie")
    print("-" * 82)

    n_files = 0
    for name, sc in SCHEMES.items():
        for enc in (JSON, CBOR):
            upd = build_update(name, enc, t, image_bytes=image)
            total = sum(r.total_bytes() for r in upd.values())
            sig_real = sum(r.signature_bytes() for r in upd.values())
            key_real = sum(r.key_bytes() for r in upd.values())
            sig_theory = 8 * t * sc.sig_size
            key_theory = 2 * 4 * t * sc.pk_size
            hexa = (sig_real + key_real) if enc == JSON else 0   # surcout du texte hexadecimal (1 octet -> 2 caracteres)
            struct = total - sig_real - key_real - hexa          # champs, noms, hachages, identifiants, en-tetes
            print(f"{SHORT[name]:<10}{enc:<6}{total:>9}{sig_real:>9}{key_real:>9}{hexa:>9}{struct:>10}"
                  f"  {'oui' if sig_real == sig_theory else 'NON':^11}  {'oui' if key_real == key_theory else 'NON':^11}")
            for repo_name, repo in upd.items():
                d = out_root / SHORT[name] / f"t{t}" / enc / repo_name
                d.mkdir(parents=True, exist_ok=True)
                for role, raw in repo.files.items():
                    (d / filename(role, enc)).write_bytes(raw)
                    n_files += 1
    print(f"\n{n_files} fichiers ecrits.")
    print("total  = octets des 8 fichiers (sans le firmware)")
    print("sig/cles = octets bruts de signatures / de cles publiques (l'hexadecimal JSON est ramene en octets)")
    print("hex    = surcout de l'ecriture hexadecimale (JSON seulement) : autant d'octets que sig + cles")
    print("struct = tout le reste : champs, noms de champs, identifiants de cles, hachages, en-tetes CBOR")
    print("sig=theorie / cles=theorie : compare au calcul 8 x t x taille (guide, chapitre 9)")


if __name__ == "__main__":
    main()
