"""Etape 1 : tailles et temps de verification pour chaque schema, avec historique.

Ce script mesure la verification de signatures (Ed25519, ML-DSA-44, hybride), repete la mesure
en plusieurs series, AJOUTE chaque serie a results/step1_runs.csv (rien n'est ecrase) et affiche
la mediane des medianes avec l'ecart entre series.

Exemples :
  python scripts/step1_primitives.py                          # 3 series de 1000 verifications
  python scripts/step1_primitives.py --repeat 5 --label "secteur, apps fermees"
  python scripts/step1_primitives.py --msg-size 4096
"""
import argparse
import csv
import platform
import statistics
import sys
import time
from datetime import datetime
from importlib.metadata import version
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqlab.schemes import SCHEMES, check_backend  # noqa: E402

CSV_PATH = Path(__file__).resolve().parents[1] / "results" / "step1_runs.csv"
FIELDS = [
    "run_id", "series", "timestamp", "label", "python", "cryptography", "platform",
    "scheme", "pk_bytes", "sig_bytes", "msg_bytes", "runs",
    "verify_median_us", "verify_p95_us", "verify_p99_us",
]
SHORT = {"ed25519": "ed25519", "ml-dsa-44": "ml-dsa-44", "hybrid-ed25519+ml-dsa-44": "hybride"}
STABLE_THRESHOLD_PCT = 10.0


def percentile(sorted_vals, p):
    k = max(0, min(len(sorted_vals) - 1, round(p / 100 * (len(sorted_vals) - 1))))
    return sorted_vals[k]


def bench_verify(scheme, pk, msg, sig, runs, warmup=100):
    for _ in range(warmup):
        scheme.verify(pk, msg, sig)
    times = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        ok = scheme.verify(pk, msg, sig)
        times.append(time.perf_counter_ns() - t0)
        assert ok
    times.sort()
    return times


def run_series(runs, msg_size):
    msg = b"x" * msg_size
    out = {}
    for name, sc in SCHEMES.items():
        sk, pk = sc.keygen()
        sig = sc.sign(sk, msg)
        assert len(pk) == sc.pk_size and len(sig) == sc.sig_size, (name, len(pk), len(sig))
        t = bench_verify(sc, pk, msg, sig, runs)
        out[name] = {
            "pk_bytes": len(pk), "sig_bytes": len(sig),
            "verify_median_us": round(statistics.median(t) / 1000, 1),
            "verify_p95_us": round(percentile(t, 95) / 1000, 1),
            "verify_p99_us": round(percentile(t, 99) / 1000, 1),
        }
    return out


def append_csv(rows):
    CSV_PATH.parent.mkdir(exist_ok=True)
    new_file = not CSV_PATH.exists() or CSV_PATH.stat().st_size == 0
    with CSV_PATH.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=int, default=1000, help="verifications mesurees par serie et par schema")
    ap.add_argument("--repeat", type=int, default=3, help="nombre de series")
    ap.add_argument("--label", default="", help="note libre (conditions de mesure)")
    ap.add_argument("--msg-size", type=int, default=1024, help="taille du message signe, en octets")
    args = ap.parse_args()

    check_backend()
    env = {
        "python": platform.python_version(),
        "cryptography": version("cryptography"),
        "platform": platform.platform(),
    }
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S")
    print(f"Python {env['python']} | cryptography {env['cryptography']} | {env['platform']}")
    print(f"run_id={run_id} | {args.repeat} series x {args.runs} verifications | message {args.msg_size} o\n")

    all_rows, per_scheme = [], {name: [] for name in SCHEMES}
    for s in range(1, args.repeat + 1):
        res = run_series(args.runs, args.msg_size)
        ts = datetime.now().isoformat(timespec="seconds")
        for name, r in res.items():
            per_scheme[name].append(r)
            all_rows.append({"run_id": run_id, "series": s, "timestamp": ts, "label": args.label,
                             "scheme": name, "msg_bytes": args.msg_size, "runs": args.runs, **env, **r})
        line = "  ".join(f"{SHORT[n]}={res[n]['verify_median_us']:>6.1f}" for n in SCHEMES)
        print(f"serie {s}/{args.repeat} (mediane, us) : {line}")

    append_csv(all_rows)

    print("\nRESUME (mediane des medianes, en microsecondes)")
    print(f"{'schema':<10}{'cle(o)':>8}{'sig(o)':>8}{'mediane':>10}{'min':>8}{'max':>8}{'ecart':>8}  stable")
    print("-" * 70)
    medians = {}
    for name, series in per_scheme.items():
        meds = [r["verify_median_us"] for r in series]
        mm = statistics.median(meds)
        medians[name] = mm
        spread = (max(meds) - min(meds)) / mm * 100 if mm else 0.0
        ok = "oui" if spread < STABLE_THRESHOLD_PCT else "NON"
        print(f"{SHORT[name]:<10}{series[0]['pk_bytes']:>8}{series[0]['sig_bytes']:>8}"
              f"{mm:>10.1f}{min(meds):>8.1f}{max(meds):>8.1f}{spread:>7.1f}%  {ok}")

    ed, ml, hy = medians["ed25519"], medians["ml-dsa-44"], medians["hybrid-ed25519+ml-dsa-44"]
    print(f"\nrapports : ml-dsa-44/ed25519 = {ml / ed:.2f} | hybride/ed25519 = {hy / ed:.2f} "
          f"| hybride/(ed+ml) = {hy / (ed + ml):.2f}")
    print(f"8 verifications (mediane x 8, ms) : ed25519 = {ed * 8 / 1000:.2f} | "
          f"ml-dsa-44 = {ml * 8 / 1000:.2f} | hybride = {hy * 8 / 1000:.2f}")
    if args.repeat < 3:
        print("\nAttention : moins de 3 series, la stabilite n'est pas evaluable de facon fiable.")
    print(f"\n{len(all_rows)} lignes ajoutees a {CSV_PATH}")


if __name__ == "__main__":
    main()