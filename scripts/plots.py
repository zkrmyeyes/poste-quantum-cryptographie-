"""T16 : graphiques du rapport, a partir de results/summary_bench.csv (produit par analyze_bench.py).

Usage : python scripts/plots.py [--csv results/summary_bench.csv] [--out results/figures] [--dpi 200]
Necessite matplotlib :  pip install matplotlib
Figures :
  fig1_octets.png        octets de metadonnees transmis (3 modes, 3 schemas, JSON/CBOR)
  fig2_temps.png         temps de verification : part des signatures / part du reste
  fig3_octets_vs_temps.png   le resultat central : surcout en octets vs surcout en temps, par rapport a Ed25519
  fig4_linearite.png     temps cryptographique en fonction du nombre de signatures (predit vs mesure)
"""
import argparse
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCHEMES = ["ed25519", "ml-dsa-44", "hybrid-ed25519+ml-dsa-44"]
NAME = {"ed25519": "Ed25519", "ml-dsa-44": "ML-DSA-44", "hybrid-ed25519+ml-dsa-44": "Hybride"}
COLOR = {"ed25519": "#6b7a8f", "ml-dsa-44": "#e07b00", "hybrid-ed25519+ml-dsa-44": "#2a9d8f"}
MODES = ["complete_rotation", "complete_steady", "partial"]
MODE_TITLE = {"complete_rotation": "Complète avec rotation (8 fichiers)",
              "complete_steady": "Complète courante (6 fichiers)", "partial": "Partielle (1 fichier)"}
NOTE = "Mesures sur portable (Windows), médiane de 3 séries de 1 000 ; bruit résiduel ≈ ±10 %"


def fr(x, nd=1):
    return f"{x:.{nd}f}".replace(".", ",")


def load(path):
    out = {}
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            out[(r["scheme"], r["encoding"], int(r["threshold"]), r["mode"])] = {
                "n": int(r["n_sig"]), "bytes": int(r["bytes"]), "total": float(r["total_median_us"]),
                "crypto": float(r["crypto_median_us"])}
    return out


def fig1(c, outdir, dpi, t=1):
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.8), sharey=False)
    w = 0.38
    for ax, m in zip(axes, MODES):
        for j, (enc, hatch, off) in enumerate((("json", "//", -w / 2), ("cbor", "", w / 2))):
            vals = [c[(s, enc, t, m)]["bytes"] / 1000 for s in SCHEMES]
            xs = [i + off for i in range(3)]
            bars = ax.bar(xs, vals, w, color=[COLOR[s] for s in SCHEMES], hatch=hatch, edgecolor="white",
                          label="JSON (hexadécimal)" if enc == "json" else "CBOR (binaire)")
            for b, v in zip(bars, vals):
                ax.text(b.get_x() + b.get_width() / 2, v, fr(v), ha="center", va="bottom", fontsize=8)
        ax.set_xticks(range(3), [NAME[s] for s in SCHEMES])
        ax.set_title(MODE_TITLE[m], fontsize=10)
        ax.set_ylabel("Ko de métadonnées transmis")
        ax.grid(axis="y", alpha=0.3)
        ax.set_axisbelow(True)
    h = [plt.Rectangle((0, 0), 1, 1, facecolor="#999", hatch="//", edgecolor="white"),
         plt.Rectangle((0, 0), 1, 1, facecolor="#999", edgecolor="white")]
    axes[0].legend(h, ["JSON (hexadécimal)", "CBOR (binaire)"], loc="upper left", fontsize=8)
    fig.suptitle(f"Octets de métadonnées transmis au véhicule (seuil {t})", fontsize=13, fontweight="bold")
    fig.text(0.5, 0.005, "Octets exacts, indépendants de la machine. Hors firmware.", ha="center", fontsize=8, color="#555")
    fig.tight_layout(rect=(0, 0.03, 1, 0.95))
    fig.savefig(outdir / "fig1_octets.png", dpi=dpi)
    plt.close(fig)


def fig2(c, outdir, dpi, t=1):
    fig, axes = plt.subplots(2, 3, figsize=(14, 7.2))
    for r, enc in enumerate(("cbor", "json")):
        for ax, m in zip(axes[r], MODES):
            tot = [c[(s, enc, t, m)]["total"] for s in SCHEMES]
            cry = [min(c[(s, enc, t, m)]["crypto"], c[(s, enc, t, m)]["total"]) for s in SCHEMES]
            rest = [a - b for a, b in zip(tot, cry)]
            ax.bar(range(3), cry, color=[COLOR[s] for s in SCHEMES], label="Vérification des signatures")
            ax.bar(range(3), rest, bottom=cry, color=[COLOR[s] for s in SCHEMES], alpha=0.35, hatch="..",
                   edgecolor="white", label="Reste (décodage, re-sérialisation, contrôles)")
            for i, (a, b) in enumerate(zip(tot, cry)):
                ax.text(i, a, f"{a:.0f} µs", ha="center", va="bottom", fontsize=8)
                ax.text(i, b / 2, f"{b / a * 100:.0f} %", ha="center", va="center", fontsize=8, color="white", fontweight="bold")
            ax.set_xticks(range(3), [NAME[s] for s in SCHEMES])
            ax.set_ylim(0, max(tot) * 1.15)
            ax.set_ylabel("µs (médiane)")
            ax.set_title(f"{MODE_TITLE[m]} — {enc.upper()}", fontsize=9)
            ax.grid(axis="y", alpha=0.3)
            ax.set_axisbelow(True)
    h = [plt.Rectangle((0, 0), 1, 1, facecolor="#555"), plt.Rectangle((0, 0), 1, 1, facecolor="#555", alpha=0.35, hatch="..", edgecolor="white")]
    axes[0][0].legend(h, ["Signatures (part en %)", "Reste"], fontsize=8, loc="upper left")
    fig.suptitle(f"Temps de vérification d'une mise à jour (seuil {t})", fontsize=13, fontweight="bold")
    fig.text(0.5, 0.005, NOTE, ha="center", fontsize=8, color="#555")
    fig.tight_layout(rect=(0, 0.02, 1, 0.96))
    fig.savefig(outdir / "fig2_temps.png", dpi=dpi)
    plt.close(fig)


def fig3(c, outdir, dpi, t=1):
    cats = [(s, e) for s in SCHEMES[1:] for e in ("cbor", "json")]
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.8), sharey=True)
    for ax, m in zip(axes, MODES):
        tr = [c[(s, e, t, m)]["total"] / c[("ed25519", e, t, m)]["total"] for s, e in cats]
        br = [c[(s, e, t, m)]["bytes"] / c[("ed25519", e, t, m)]["bytes"] for s, e in cats]
        xs = range(len(cats))
        b1 = ax.bar([x - 0.2 for x in xs], tr, 0.4, color="#264653", label="Temps de vérification")
        b2 = ax.bar([x + 0.2 for x in xs], br, 0.4, color="#e76f51", label="Octets transmis")
        for b, v in list(zip(b1, tr)) + list(zip(b2, br)):
            ax.text(b.get_x() + b.get_width() / 2, v * 1.04, "×" + fr(v), ha="center", va="bottom", fontsize=8)
        ax.axhline(1, color="#333", lw=1, ls="--")
        ax.set_yscale("log")
        ax.set_ylim(0.9, 30)
        ax.set_yticks([1, 2, 5, 10, 20], ["1", "2", "5", "10", "20"])
        ax.set_xticks(list(xs), [f"{NAME[s]}\n{e.upper()}" for s, e in cats], fontsize=8)
        ax.set_title(MODE_TITLE[m], fontsize=10)
        ax.grid(axis="y", alpha=0.3)
        ax.set_axisbelow(True)
    axes[0].set_ylabel("Rapport à Ed25519 (échelle log)")
    axes[0].legend(fontsize=8, loc="upper left")
    fig.suptitle(f"Le surcoût de la cryptographie post-quantique : surtout en octets, peu en temps (seuil {t})",
                 fontsize=12.5, fontweight="bold")
    fig.text(0.5, 0.005, NOTE + ". Ligne pointillée = Ed25519 (×1).", ha="center", fontsize=8, color="#555")
    fig.tight_layout(rect=(0, 0.03, 1, 0.94))
    fig.savefig(outdir / "fig3_octets_vs_temps.png", dpi=dpi)
    plt.close(fig)


def fig4(c, outdir, dpi):
    fig, ax = plt.subplots(figsize=(8.5, 5.6))
    for s in SCHEMES:
        pts = sorted({(v["n"], v["crypto"]) for (sc, e, t, m), v in c.items() if sc == s and e == "cbor"})
        ref = c[(s, "cbor", 1, "partial")]["crypto"]
        xs = [p[0] for p in pts]
        ax.plot([0, 17], [0, 17 * ref], ls="--", color=COLOR[s], alpha=0.6, lw=1)
        ax.plot(xs, [p[1] for p in pts], "o", color=COLOR[s], ms=7, label=f"{NAME[s]} (mesuré)")
    ax.set_xlabel("Nombre de signatures vérifiées")
    ax.set_ylabel("Temps cryptographique médian (µs)")
    ax.set_xlim(0, 17)
    ax.set_ylim(bottom=0)
    ax.set_xticks([1, 2, 6, 8, 12, 16])
    ax.grid(alpha=0.3)
    ax.legend(title="Pointillés : n × temps d'une signature", fontsize=9, title_fontsize=8, loc="upper left")
    ax.set_title("Le temps cryptographique suit l'arithmétique des signatures", fontsize=12, fontweight="bold")
    fig.text(0.5, 0.005, NOTE, ha="center", fontsize=8, color="#555")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(outdir / "fig4_linearite.png", dpi=dpi)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", default=str(ROOT / "results" / "summary_bench.csv"))
    ap.add_argument("--out", default=str(ROOT / "results" / "figures"))
    ap.add_argument("--dpi", type=int, default=200)
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    c = load(args.csv)
    fig1(c, out, args.dpi)
    fig2(c, out, args.dpi)
    fig3(c, out, args.dpi)
    fig4(c, out, args.dpi)
    print(f"4 figures ecrites dans {out}")


if __name__ == "__main__":
    main()
