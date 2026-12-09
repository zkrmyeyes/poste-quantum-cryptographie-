"""Analyse des mesures de results/bench_verify_v2.csv (reference = MEDIANE des series).

Repond aux questions du projet :
  - le temps suit-il l'arithmetique des signatures (n x une verification) ?
  - quelle part du temps hors signatures (decodage, re-serialisation, controles) ?
  - surcout de ML-DSA-44 et de l'hybride par rapport a Ed25519 : en TEMPS et en OCTETS ?
  - effet de l'encodage (JSON / CBOR), du seuil (1 / 2), du mode (rotation / courante / partielle) ?

Usage : python scripts/analyze_bench.py [--run-id AAAAMMJJ-HHMMSS] [--label final]
Par defaut : le dernier lancement du fichier. Ecrit aussi results/summary_bench.csv.
"""
import argparse
import csv
import statistics
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CSV_IN = ROOT / "results" / "bench_verify_v2.csv"
CSV_OUT = ROOT / "results" / "summary_bench.csv"
SCHEMES = ["ed25519", "ml-dsa-44", "hybrid-ed25519+ml-dsa-44"]
SHORT = {"ed25519": "ed25519", "ml-dsa-44": "ml-dsa-44", "hybrid-ed25519+ml-dsa-44": "hybride"}
ENCS, MODES, THS = ["json", "cbor"], ["complete_rotation", "complete_steady", "partial"], [1, 2]
MODE_LABEL = {"complete_rotation": "rotation", "complete_steady": "courante", "partial": "partielle"}
NOISE_PCT = 10.0


def load(run_id, label):
    with CSV_IN.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if label:
        rows = [r for r in rows if r["label"] == label]
    if not rows:
        sys.exit("Aucune ligne pour ce filtre.")
    run_id = run_id or max(r["run_id"] for r in rows)
    rows = [r for r in rows if r["run_id"] == run_id]
    if not rows:
        sys.exit(f"run_id {run_id} introuvable.")
    return run_id, rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id")
    ap.add_argument("--label")
    args = ap.parse_args()
    run_id, rows = load(args.run_id, args.label)

    groups = defaultdict(list)
    for r in rows:
        groups[(r["scheme"], r["encoding"], int(r["threshold"]), r["mode"])].append(r)
    n_series = len(next(iter(groups.values())))
    c = {}
    for k, rs in groups.items():
        tot = [float(r["total_median_us"]) for r in rs]
        cry = [float(r["crypto_median_us"]) for r in rs]
        tm = statistics.median(tot)
        c[k] = {"n": int(rs[0]["n_verif"]), "bytes": int(rs[0]["bytes_served"]), "total": tm,
                "crypto": statistics.median(cry), "spread": (max(tot) - min(tot)) / tm * 100}

    print(f"Analyse du lancement {run_id} : {n_series} serie(s), {rows[0]['runs']} mesures par cellule et par serie")
    print(f"{rows[0]['python'] and 'Python ' + rows[0]['python']} | cryptography {rows[0]['cryptography']}\n")

    # ---- 1. fiabilite ----
    sp = [v["spread"] for v in c.values()]
    bad = [k for k, v in c.items() if v["spread"] > NOISE_PCT]
    print("1. FIABILITE (ecart entre series, sur la mediane du temps total)")
    print(f"   ecart max {max(sp):.1f}% | median {statistics.median(sp):.1f}% | cellules > {NOISE_PCT:.0f}% : {len(bad)}/{len(c)}")
    print(f"   Bruit residuel : ne retenez une difference de temps que si elle depasse nettement ~{max(10, max(sp)):.0f}%.")
    anomalies = [k for k, v in c.items() if v["crypto"] > v["total"] * 1.05]
    if anomalies:
        print(f"   Attention : {len(anomalies)} cellule(s) ou 'crypto' > 'total' (+5%) : bruit de la passe instrumentee.")

    # ---- 2. arithmetique des signatures ----
    print("\n2. ARITHMETIQUE DES SIGNATURES : le temps cryptographique vaut-il n x (une verification) ?")
    print("   reference = temps crypto de la cellule 'partielle, seuil 1' (1 signature) du meme schema et encodage")
    print(f"   {'schema':<10}{'enc':<6}{'seuil':<6}{'mode':<10}{'n sig':>6}{'predit(us)':>12}{'mesure(us)':>12}{'mesure/predit':>15}"
          f"{'total(us)':>11}{'hors-sig':>10}")
    for s in SCHEMES:
        for e in ENCS:
            ref = c[(s, e, 1, "partial")]["crypto"]
            for t in THS:
                for m in MODES:
                    v = c[(s, e, t, m)]
                    pred = v["n"] * ref
                    print(f"   {SHORT[s]:<10}{e:<6}{t:<6}{MODE_LABEL[m]:<10}{v['n']:>6}{pred:>12.0f}{v['crypto']:>12.0f}"
                          f"{v['crypto'] / pred:>15.2f}{v['total']:>11.0f}{(v['total'] - v['crypto']) / v['total'] * 100:>9.0f}%")

    # ---- 3. surcout vs Ed25519 ----
    print("\n3. SURCOUT PAR RAPPORT A ED25519 (meme encodage, meme seuil, meme mode) : temps total / octets")
    print(f"   {'schema':<10}{'enc':<6}{'seuil':<6}" + "".join(f"{MODE_LABEL[m]:^22}" for m in MODES))
    for s in SCHEMES[1:]:
        for e in ENCS:
            for t in THS:
                line = f"   {SHORT[s]:<10}{e:<6}{t:<6}"
                for m in MODES:
                    a, b = c[(s, e, t, m)], c[("ed25519", e, t, m)]
                    line += f"{'x%.2f temps, x%.1f o' % (a['total'] / b['total'], a['bytes'] / b['bytes']):^22}"
                print(line)
    print("   hybride / ML-DSA-44 (seuil 1) : temps x%.2f a x%.2f | octets +%.1f%% a +%.1f%%" % (
        min(c[(SCHEMES[2], e, 1, m)]["total"] / c[(SCHEMES[1], e, 1, m)]["total"] for e in ENCS for m in MODES),
        max(c[(SCHEMES[2], e, 1, m)]["total"] / c[(SCHEMES[1], e, 1, m)]["total"] for e in ENCS for m in MODES),
        min((c[(SCHEMES[2], e, 1, m)]["bytes"] / c[(SCHEMES[1], e, 1, m)]["bytes"] - 1) * 100 for e in ENCS for m in MODES),
        max((c[(SCHEMES[2], e, 1, m)]["bytes"] / c[(SCHEMES[1], e, 1, m)]["bytes"] - 1) * 100 for e in ENCS for m in MODES)))

    # ---- 4. encodage et seuil ----
    print("\n4. EFFET DE L'ENCODAGE : JSON / CBOR (seuil 1)  -> temps total, octets")
    for s in SCHEMES:
        line = f"   {SHORT[s]:<10}"
        for m in MODES:
            j, b = c[(s, "json", 1, m)], c[(s, "cbor", 1, m)]
            line += f"  {MODE_LABEL[m]}: x{j['total'] / b['total']:.2f} t, x{j['bytes'] / b['bytes']:.2f} o"
        print(line)
    print("\n5. EFFET DU SEUIL : seuil 2 / seuil 1  -> temps total, octets")
    for s in SCHEMES:
        for e in ENCS:
            line = f"   {SHORT[s]:<10}{e:<6}"
            for m in MODES:
                a, b = c[(s, e, 2, m)], c[(s, e, 1, m)]
                line += f"  {MODE_LABEL[m]}: x{a['total'] / b['total']:.2f} t, x{a['bytes'] / b['bytes']:.2f} o"
            print(line)

    # ---- 6. mode ----
    print("\n6. EFFET DU MODE (seuil 1) : combien de fois plus que la verification PARTIELLE ?  temps, octets")
    for s in SCHEMES:
        for e in ENCS:
            p = c[(s, e, 1, "partial")]
            print(f"   {SHORT[s]:<10}{e:<6}" + "".join(
                f"  {MODE_LABEL[m]}: x{c[(s, e, 1, m)]['total'] / p['total']:.1f} t, x{c[(s, e, 1, m)]['bytes'] / p['bytes']:.1f} o"
                for m in ("complete_steady", "complete_rotation")))

    # ---- CSV ----
    with CSV_OUT.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["scheme", "encoding", "threshold", "mode", "n_sig", "bytes", "total_median_us", "crypto_median_us",
                    "overhead_share_pct", "spread_pct", "total_ratio_vs_ed25519", "bytes_ratio_vs_ed25519"])
        for (s, e, t, m), v in sorted(c.items()):
            ed = c[("ed25519", e, t, m)]
            w.writerow([s, e, t, m, v["n"], v["bytes"], v["total"], v["crypto"],
                        round((v["total"] - v["crypto"]) / v["total"] * 100, 1), round(v["spread"], 1),
                        round(v["total"] / ed["total"], 3), round(v["bytes"] / ed["bytes"], 3)])
    print(f"\nTableau complet ecrit dans {CSV_OUT}")


if __name__ == "__main__":
    main()
