"""T14 : banc de mesure du temps de verification et des octets transmis, sur 36 cellules.
36 cellules = 3 schemas x 2 encodages x 2 seuils (1 et 2) x 3 modes de verification.

Chaque cellule : une mise a jour VALIDE verifiee `--runs` fois (apres echauffement), par `--repeat` series.
Resultats AJOUTES a results/bench_verify.csv (rien n'est ecrase). Resume : mediane des medianes.

Exemples :
  python scripts/bench_verify.py --runs 200 --repeat 1 --label essai      # essai rapide
  python scripts/bench_verify.py --runs 1000 --repeat 3 --label final     # campagne finale
"""
import argparse
import csv
import platform
import statistics
import sys
from datetime import datetime
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from pqlab.bench import MODES, count_verifications, make_cell, measure, percentile  # noqa: E402
from pqlab.canon import CBOR, JSON  # noqa: E402
from pqlab.schemes import SCHEMES, check_backend  # noqa: E402

CSV_PATH = ROOT / "results" / "bench_verify.csv"
FIELDS = ["run_id", "series", "timestamp", "label", "python", "cryptography", "platform",
          "scheme", "encoding", "threshold", "mode", "files_served", "bytes_served", "n_verif", "runs",
          "total_median_us", "total_p95_us", "total_p99_us", "crypto_median_us"]
SHORT = {"ed25519": "ed25519", "ml-dsa-44": "ml-dsa-44", "hybrid-ed25519+ml-dsa-44": "hybride"}
MODE_LABEL = {"complete_rotation": "rotation(8)", "complete_steady": "courante(6)", "partial": "partielle(1)"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=int, default=1000)
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--label", default="")
    args = ap.parse_args()
    check_backend()

    env = {"python": platform.python_version(), "cryptography": version("cryptography"),
           "platform": platform.platform()}
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S")
    cells = [(s, e, t, m) for s in SCHEMES for e in (JSON, CBOR) for t in (1, 2) for m in MODES]
    print(f"Python {env['python']} | cryptography {env['cryptography']} | {env['platform']}")
    print(f"run_id={run_id} | {len(cells)} cellules x {args.repeat} serie(s) x {args.runs} verifications\n")

    built = {c: make_cell(*c) for c in cells}
    rows, med = [], {}
    for series in range(1, args.repeat + 1):
        for n, c in enumerate(cells, 1):
            cell = built[c]
            totals, crypto_ns = measure(cell.call, args.runs)
            row = {"run_id": run_id, "series": series, "timestamp": datetime.now().isoformat(timespec="seconds"),
                   "label": args.label, **env, "scheme": c[0], "encoding": c[1], "threshold": c[2], "mode": c[3],
                   "files_served": cell.files_served, "bytes_served": cell.bytes_served,
                   "n_verif": count_verifications(cell.call), "runs": args.runs,
                   "total_median_us": round(statistics.median(totals) / 1000, 1),
                   "total_p95_us": round(percentile(totals, 95) / 1000, 1),
                   "total_p99_us": round(percentile(totals, 99) / 1000, 1),
                   "crypto_median_us": round(crypto_ns / 1000, 1)}
            rows.append(row)
            med.setdefault(c, []).append(row)
            print(f"\rserie {series}/{args.repeat} : cellule {n}/{len(cells)}", end="", flush=True)
    print()

    CSV_PATH.parent.mkdir(exist_ok=True)
    new_file = not CSV_PATH.exists() or CSV_PATH.stat().st_size == 0
    with CSV_PATH.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            w.writeheader()
        w.writerows(rows)

    for t in (1, 2):
        print(f"\n=== SEUIL {t} === (temps : mediane des medianes, en us ; 'crypto' = part des verifications de signature)")
        print(f"{'schema':<10}{'enc':<6}" + "".join(f"{MODE_LABEL[m]:^34}" for m in MODES))
        print(f"{'':<16}" + "".join(f"{'total  crypto  sig  octets':^34}" for _ in MODES))
        print("-" * (16 + 34 * len(MODES)))
        for s in SCHEMES:
            for e in (JSON, CBOR):
                line = f"{SHORT[s]:<10}{e:<6}"
                for m in MODES:
                    rs = med[(s, e, t, m)]
                    tot = statistics.median(r["total_median_us"] for r in rs)
                    cry = statistics.median(r["crypto_median_us"] for r in rs)
                    line += f"{tot:>8.0f}{cry:>8.0f}{rs[0]['n_verif']:>5}{rs[0]['bytes_served']:>9}".center(34)
                print(line)
    if args.repeat > 1:
        spreads = []
        for c, rs in med.items():
            v = [r["total_median_us"] for r in rs]
            spreads.append((max(v) - min(v)) / statistics.median(v) * 100)
        print(f"\nStabilite entre series : ecart max {max(spreads):.1f}% (median {statistics.median(spreads):.1f}%)"
              f" ; cellules > 10% : {sum(x > 10 for x in spreads)}/{len(spreads)}")
    print(f"\n{len(rows)} lignes ajoutees a {CSV_PATH}")
    print("total = temps de verification_complete()/partielle() : lecture, decodage, re-serialisation, signatures, controles.")


if __name__ == "__main__":
    main()
