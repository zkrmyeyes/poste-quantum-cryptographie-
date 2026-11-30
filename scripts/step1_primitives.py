"""Etape 1 : tailles et temps de verification pour chaque schema.

Usage : python scripts/step1_primitives.py [--runs 1000]
Sortie : tableau a l'ecran + results/step1_primitives.csv
"""
import argparse
import csv
import platform
import statistics
import sys
import time
from importlib.metadata import version
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqlab.schemes import SCHEMES, check_backend  # noqa: E402


def percentile(sorted_vals, p):
    k = max(0, min(len(sorted_vals) - 1, round(p / 100 * (len(sorted_vals) - 1))))
    return sorted_vals[k]


def bench_verify(scheme, pk, msg, sig, runs, warmup=50):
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=1000)
    args = ap.parse_args()

    check_backend()
    print(f"Python {platform.python_version()} | cryptography {version('cryptography')} | {platform.platform()}")
    msg = b"x" * 1024  # message factice de 1 Ko (remplace par de vraies metadonnees a l'etape 2)

    rows = []
    for name, sc in SCHEMES.items():
        sk, pk = sc.keygen()
        sig = sc.sign(sk, msg)
        assert len(pk) == sc.pk_size and len(sig) == sc.sig_size, (name, len(pk), len(sig))
        t = bench_verify(sc, pk, msg, sig, args.runs)
        rows.append({
            "scheme": name, "pk_bytes": len(pk), "sig_bytes": len(sig),
            "verify_median_us": round(statistics.median(t) / 1000, 1),
            "verify_p95_us": round(percentile(t, 95) / 1000, 1),
            "verify_p99_us": round(percentile(t, 99) / 1000, 1),
            "runs": args.runs,
        })

    header = list(rows[0].keys())
    print("\n" + " | ".join(f"{h:>18}" for h in header))
    for r in rows:
        print(" | ".join(f"{str(r[h]):>18}" for h in header))

    out = Path(__file__).resolve().parents[1] / "results" / "step1_primitives.csv"
    with out.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=header)
        w.writeheader()
        w.writerows(rows)
    print(f"\nEcrit : {out}")


if __name__ == "__main__":
    main()
