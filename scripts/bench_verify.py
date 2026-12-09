"""T14 : banc de mesure du temps de verification et des octets transmis, sur 36 cellules.
36 cellules = 3 schemas x 2 encodages x 2 seuils (1 et 2) x 3 modes de verification.

METHODE (v2, robuste a la derive de la machine) :
  - mesure ENTRELACEE : toutes les cellules sont mesurees en alternance (ordre aleatoire), par petits blocs ;
  - echauffement du processeur avant chaque serie, ramasse-miettes desactive pendant la mesure ;
  - statistique de reference = MEDIANE (le minimum, plus sensible aux instants favorables, est aussi donne) ;
  - plusieurs series ; stabilite = ecart entre series, pour la mediane ET pour le minimum.
  Resultats a analyser ensuite avec : python scripts/analyze_bench.py

Exemples :
  python scripts/bench_verify.py --runs 200 --repeat 2 --label essai      # essai rapide
  python scripts/bench_verify.py --runs 1000 --repeat 5 --label final     # campagne finale
"""
import argparse
import csv
import os
import platform
import statistics
import subprocess
import sys
import sysconfig
import time
from datetime import datetime
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from pqlab.bench import MODES, boost_priority, count_verifications, make_cell, measure_interleaved, percentile  # noqa: E402
from pqlab.canon import CBOR, JSON  # noqa: E402
from pqlab.schemes import SCHEMES, check_backend  # noqa: E402

CSV_PATH = ROOT / "results" / "bench_verify_v2.csv"
FIELDS = ["run_id", "series", "timestamp", "label", "python", "cryptography", "platform",
          "scheme", "encoding", "threshold", "mode", "files_served", "bytes_served", "n_verif", "runs",
          "total_min_us", "total_p10_us", "total_median_us", "total_p95_us", "total_p99_us",
          "crypto_min_us", "crypto_median_us"]
SHORT = {"ed25519": "ed25519", "ml-dsa-44": "ml-dsa-44", "hybrid-ed25519+ml-dsa-44": "hybride"}
MODE_LABEL = {"complete_rotation": "rotation(8)", "complete_steady": "courante(6)", "partial": "partielle(1)"}


def environment_report():
    gil_off = sysconfig.get_config_var("Py_GIL_DISABLED")
    print(f"Python {platform.python_version()} ({'build SANS GIL (free-threaded)' if gil_off else 'build standard'})"
          f" | cryptography {version('cryptography')} | {platform.platform()} | {os.cpu_count()} coeurs logiques")
    if sys.platform == "win32":
        try:
            out = subprocess.run(["powercfg", "/getactivescheme"], capture_output=True, text=True, timeout=5).stdout
            print("Plan d'alimentation :", out.strip().split(":", 1)[-1].strip())
        except Exception:
            pass
    print("Priorite elevee :", "activee" if boost_priority() else "non appliquee")


def calibration():
    """Test de stabilite de la machine AVANT la campagne : 5 blocs identiques d'Ed25519, ecart entre blocs."""
    sc = SCHEMES["ed25519"]
    sk, pk = sc.keygen()
    msg = b"x" * 1024
    sig = sc.sign(sk, msg)
    meds = []
    for _ in range(5):
        t = []
        for _ in range(1500):
            t0 = time.perf_counter_ns()
            sc.verify(pk, msg, sig)
            t.append(time.perf_counter_ns() - t0)
        t.sort()
        meds.append(t[len(t) // 2] / 1000)
    spread = (max(meds) - min(meds)) / statistics.median(meds) * 100
    print(f"Calibration : verification Ed25519 = {statistics.median(meds):.0f} us (5 blocs, ecart {spread:.0f}%)")
    if spread > 15:
        print("  ATTENTION : la machine est instable (> 15%). Branchez le secteur, mode 'Performances optimales',")
        print("  fermez navigateur / messagerie / synchronisation, ne touchez plus l'ordinateur, puis relancez.")
    return spread


def spread_pct(values):
    return (max(values) - min(values)) / statistics.median(values) * 100


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=int, default=1000, help="mesures par cellule et par serie")
    ap.add_argument("--repeat", type=int, default=3, help="nombre de series")
    ap.add_argument("--block", type=int, default=20, help="mesures consecutives d'une cellule avant de passer a la suivante")
    ap.add_argument("--label", default="")
    args = ap.parse_args()
    check_backend()

    env = {"python": platform.python_version(), "cryptography": version("cryptography"),
           "platform": platform.platform()}
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S")
    environment_report()
    calibration()
    cells_key = [(s, e, t, m) for s in SCHEMES for e in (JSON, CBOR) for t in (1, 2) for m in MODES]
    print(f"\nrun_id={run_id} | {len(cells_key)} cellules x {args.repeat} serie(s) x {args.runs} mesures "
          f"(blocs de {args.block}, entrelaces)\n")

    cells = [make_cell(*k) for k in cells_key]
    rows, by_cell = [], {k: [] for k in cells_key}
    for series in range(1, args.repeat + 1):
        t_start = time.time()
        totals, crypto = measure_interleaved(cells, args.runs, block=args.block, seed=series)
        for k, cell, tot, cry in zip(cells_key, cells, totals, crypto):
            tot.sort()
            cry.sort()
            row = {"run_id": run_id, "series": series, "timestamp": datetime.now().isoformat(timespec="seconds"),
                   "label": args.label, **env, "scheme": k[0], "encoding": k[1], "threshold": k[2], "mode": k[3],
                   "files_served": cell.files_served, "bytes_served": cell.bytes_served,
                   "n_verif": count_verifications(cell.call), "runs": len(tot),
                   "total_min_us": round(tot[0] / 1000, 1), "total_p10_us": round(percentile(tot, 10) / 1000, 1),
                   "total_median_us": round(statistics.median(tot) / 1000, 1),
                   "total_p95_us": round(percentile(tot, 95) / 1000, 1),
                   "total_p99_us": round(percentile(tot, 99) / 1000, 1),
                   "crypto_min_us": round(cry[0] / 1000, 1), "crypto_median_us": round(statistics.median(cry) / 1000, 1)}
            rows.append(row)
            by_cell[k].append(row)
        print(f"serie {series}/{args.repeat} terminee en {time.time() - t_start:.0f} s")

    CSV_PATH.parent.mkdir(exist_ok=True)
    if CSV_PATH.exists() and CSV_PATH.stat().st_size:
        with CSV_PATH.open(newline="", encoding="utf-8") as f:
            if next(csv.reader(f), None) != FIELDS:                   # ancien format : on le met de cote
                CSV_PATH.rename(CSV_PATH.with_suffix(f".old-{run_id}.csv"))
    new_file = not CSV_PATH.exists() or CSV_PATH.stat().st_size == 0
    with CSV_PATH.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            w.writeheader()
        w.writerows(rows)

    def med(k, field):
        return statistics.median(r[field] for r in by_cell[k])

    for t in (1, 2):
        print(f"\n=== SEUIL {t} : TEMPS en us (mediane des series ; min = meilleur temps, med = MEDIANE = reference, cry = signatures seules, mediane) ===")
        print(f"{'schema':<10}{'enc':<6}" + "".join(f"{MODE_LABEL[m]:^26}" for m in MODES))
        print(f"{'':<16}" + "".join(f"{'min     med     cry':^26}" for _ in MODES))
        print("-" * (16 + 26 * len(MODES)))
        for s in SCHEMES:
            for e in (JSON, CBOR):
                line = f"{SHORT[s]:<10}{e:<6}"
                for m in MODES:
                    k = (s, e, t, m)
                    line += f"{med(k, 'total_min_us'):>8.0f}{med(k, 'total_median_us'):>8.0f}{med(k, 'crypto_median_us'):>8.0f}".center(26)
                print(line)
        print(f"\n--- SEUIL {t} : OCTETS transmis (signatures verifiees : rotation={8 * t}, courante={6 * t}, partielle={t}) ---")
        print(f"{'schema':<10}{'enc':<6}" + "".join(f"{MODE_LABEL[m]:>14}" for m in MODES))
        for s in SCHEMES:
            for e in (JSON, CBOR):
                print(f"{SHORT[s]:<10}{e:<6}" + "".join(f"{by_cell[(s, e, t, m)][0]['bytes_served']:>14}" for m in MODES))

    if args.repeat > 1:
        for field, name in (("total_median_us", "MEDIANE = reference"), ("total_min_us", "MINIMUM")):
            sp = [spread_pct([r[field] for r in rs]) for rs in by_cell.values()]
            print(f"\nStabilite entre series ({name}) : ecart max {max(sp):.1f}% | median {statistics.median(sp):.1f}% "
                  f"| cellules > 10% : {sum(x > 10 for x in sp)}/{len(sp)}")
        print("\nRegle : la MEDIANE est la mesure de reference ; exploitable si presque aucune cellule ne depasse 10%.")
        print("Bruit residuel : ne concluez sur une difference que si elle depasse nettement l'ecart entre series.")
    print(f"\n{len(rows)} lignes ajoutees a {CSV_PATH}")


if __name__ == "__main__":
    main()