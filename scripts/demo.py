"""Demonstration guidee du projet (a lire a voix haute) : signatures post-quantiques pour les mises a jour OTA.

Chaque SCENE affiche un texte court, puis un resultat calcule EN DIRECT par le code du projet.
Appuyer sur Entree pour passer a la scene suivante.

Usage :
  python scripts/demo.py                      # toutes les scenes, avec pauses
  python scripts/demo.py --no-pause           # d'une traite (video de secours, tests)
  python scripts/demo.py --scene 5            # une seule scene (1 a 8)
  python scripts/demo.py --encoding cbor      # format binaire au lieu du JSON lisible
  python scripts/demo.py --no-timing          # saute la mesure rapide de la scene 8
  python scripts/demo.py --open-figure        # ouvre le graphique central (Windows)
"""
import argparse
import json
import os
import re
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from pqlab.attacks import ATTACKS, expected, outcome  # noqa: E402
from pqlab.bench import count_verifications, make_cell  # noqa: E402
from pqlab.canon import CBOR, JSON, deserialize  # noqa: E402
from pqlab.metadata import build_update  # noqa: E402
from pqlab.rotation import ROTATION_SCENARIOS, expected_rotation, outcome_rotation  # noqa: E402
from pqlab.schemes import ML44_SIG, SCHEMES, check_backend  # noqa: E402

ED, ML, HY = "ed25519", "ml-dsa-44", "hybrid-ed25519+ml-dsa-44"
NAME = {ED: "Ed25519", ML: "ML-DSA-44", HY: "Hybride"}
FIRMWARE = bytes(range(256)) * 1024          # firmware factice de 256 Kio
W = 100


class Style:
    on = False

    @classmethod
    def c(cls, code, s):
        return f"\033[{code}m{s}\033[0m" if cls.on else s


def green(s): return Style.c("32;1", s)
def red(s): return Style.c("31;1", s)
def cyan(s): return Style.c("36;1", s)
def dim(s): return Style.c("2", s)
def bold(s): return Style.c("1", s)


def banner(n, title):
    print("\n" + cyan("=" * W))
    print(cyan(f" SCENE {n} : {title}"))
    print(cyan("=" * W))


def say(text):
    for line in text.strip("\n").split("\n"):
        print("  " + line)
    print()


_ANSI = re.compile(r"\033\[[0-9;]*m")


def _pad(s, w):
    return s + " " * max(1, w - len(_ANSI.sub("", s)))


def table(header, rows, widths):
    print("  " + bold("".join(_pad(h, w) for h, w in zip(header, widths))))
    print("  " + "-" * (sum(widths) - 2))
    for r in rows:
        print("  " + "".join(_pad(str(c), w) for c, w in zip(r, widths)))
    print()


def fr(x, nd=1):
    return f"{x:.{nd}f}".replace(".", ",")


def octets(n):
    return f"{n:,} o".replace(",", " ")


def pause(args):
    if args.pause and sys.stdin.isatty():
        try:
            input(dim("\n  [Entree pour continuer]"))
        except EOFError:
            pass


# ---------------------------------------------------------------------------------------------------
def scene1(args):
    banner(1, "LES TROIS SIGNATURES")
    say("""
Une signature numerique, c'est le cachet de cire d'une lettre : seul le constructeur peut le fabriquer
(cle privee), et la voiture peut le verifier (cle publique).
Un ordinateur quantique saurait forger les signatures actuelles (Ed25519). On teste donc :
  - Ed25519    : la signature actuelle, notre reference ;
  - ML-DSA-44  : une signature post-quantique standardisee (norme NIST FIPS 204) ;
  - Hybride    : les deux ensemble ; acceptee seulement si LES DEUX sont valides.""")
    msg = b"mise a jour du freinage, version 2"
    rows, ed_sig = [], None
    for name in (ED, ML, HY):
        sc = SCHEMES[name]
        sk, pk = sc.keygen()
        sig = sc.sign(sk, msg)
        ok = sc.verify(pk, msg, sig)
        bad = sc.verify(pk, msg + b"!", sig)
        ed_sig = ed_sig or len(sig)
        rows.append([NAME[name], f"{len(pk)} o", f"{len(sig)} o", f"x{len(sig) / ed_sig:.0f}",
                     green("valide") if ok else red("INVALIDE"),
                     green("refusee") if not bad else red("ACCEPTEE")])
    table(["Schema", "Cle publique", "Signature", "Taille", "Message intact", "Message modifie"], rows,
          [12, 14, 12, 9, 17, 16])
    say("La signature post-quantique est 38 fois plus grosse. Une mise a jour de voiture en demande 8.")


def pretty(o):
    if isinstance(o, str) and len(o) > 40:
        return f"{o[:14]}...({len(o)} car.)"
    if isinstance(o, (bytes, bytearray)):
        return f"{bytes(o).hex()[:14]}...({len(o)} octets)"
    if isinstance(o, dict):
        return {k: pretty(v) for k, v in o.items()}
    if isinstance(o, list):
        return [pretty(v) for v in o]
    return o


def scene2(args):
    banner(2, "UNE MISE A JOUR = 8 FICHIERS SIGNES")
    say("""
Le standard Uptane ne fait confiance a aucun serveur seul. Il y a DEUX depots qui doivent etre d'accord :
  - Image    : "ce logiciel existe, voici son empreinte" ;
  - Director : "ce vehicule doit installer ce logiciel".
Chaque depot a 4 roles : Root (cles autorisees), Targets (fiche du logiciel), Snapshot (versions),
Timestamp (fraicheur). Soit 2 x 4 = 8 fichiers, donc 8 signatures a verifier.""")
    upd = build_update(ED, args.enc, 1, image_bytes=FIRMWARE)
    print(bold("  Un vrai fichier (Targets du Director, Ed25519), les longues valeurs sont abregees :\n"))
    obj = deserialize(upd["director"].files["targets"], args.enc)
    for line in json.dumps(pretty(obj), indent=2, ensure_ascii=False).split("\n"):
        print("    " + line)
    print()
    rows = []
    for enc in (JSON, CBOR):
        sizes = {n: sum(r.total_bytes() for r in build_update(n, enc, 1, image_bytes=FIRMWARE).values())
                 for n in (ED, ML, HY)}
        rows.append([enc.upper()] + [octets(sizes[n]) for n in (ED, ML, HY)]
                    + [f"x{fr(sizes[ML] / sizes[ED])}"])
    print(bold("  Taille des 8 fichiers (hors firmware) :\n"))
    table(["Format", "Ed25519", "ML-DSA-44", "Hybride", "ML-DSA-44 / Ed25519"], rows, [10, 14, 14, 14, 22])
    say("Le total est 7 a 11 fois plus gros, bien moins que les 38 fois des signatures seules : le reste ne grossit pas.")


def scene3(args):
    banner(3, "LA VOITURE VERIFIE UNE MISE A JOUR VALIDE")
    say("""
La voiture part d'une cle de confiance installee a l'usine, puis verifie dans l'ordre :
Root, Timestamp, Snapshot, Targets, puis le logiciel lui-meme (taille et empreinte).
Elle ne se fie a un fichier qu'APRES avoir verifie sa signature.""")
    labels = {"complete_rotation": "Complete avec rotation", "complete_steady": "Complete courante",
              "partial": "Partielle"}
    rows = []
    for mode in ("complete_rotation", "complete_steady", "partial"):
        row = [labels[mode]]
        for n in (ED, ML, HY):
            cell = make_cell(n, args.enc, 1, mode)         # leve une exception si la mise a jour est refusee
            row.append(f"{green('ACCEPTEE')} ({count_verifications(cell.call)} sig, {octets(cell.bytes_served)})")
        rows.append(row)
    table(["Mode", "Ed25519", "ML-DSA-44", "Hybride"], rows, [24, 30, 31, 31])
    say("""
Complete : 2 depots verifies (6 signatures en regime courant, 8 avec un changement de cles).
Partielle : pour les petits calculateurs, un seul fichier, une seule signature, mais moins sur.""")


DESC = {
    "valid_full": "Mise a jour legitime (verification complete)",
    "valid_partial": "Mise a jour legitime (verification partielle)",
    "tampered_metadata": "Un fichier est modifie apres signature",
    "tampered_image": "Un octet du logiciel est modifie",
    "rollback_metadata": "Anciennes metadonnees rejouees (retour en arriere)",
    "rollback_release": "Logiciel plus ancien que celui installe",
    "freeze_expired": "Fichiers expires (attaque par gel)",
    "threshold_not_met": "Une signature manque (seuil de 2)",
    "same_key_twice": "La meme signature comptee deux fois (seuil de 2)",
    "director_image_mismatch": "Les deux depots decrivent des logiciels differents",
    "classical_forgery_full": "ATTAQUANT QUANTIQUE : fausses signatures classiques",
    "classical_forgery_partial": "Idem, contre un calculateur a verification partielle",
}


def cell_text(attack, got):
    legit = attack.startswith("valid")
    if got == "ACCEPTED":
        return green("acceptee") if legit else red("!! PASSE !!")
    return red("REFUSEE?") if legit else green("refusee")


def scene4(args):
    banner(4, "ON ATTAQUE NOTRE PROPRE SYSTEME")
    say("""
On prend une mise a jour valide et on la truque de 10 facons differentes.
Verte = bien refusee. Rouge "!! PASSE !!" = l'attaque a reussi.
Pour les deux dernieres, on suppose un attaquant QUANTIQUE : il sait forger une signature Ed25519,
mais pas une signature ML-DSA.""")
    rows, problems = [], 0
    for attack in ATTACKS:
        row = [DESC[attack]]
        for n in (ED, ML, HY):
            got = outcome(attack, n, args.enc)
            if got != expected(attack, n):
                problems += 1
            row.append(cell_text(attack, got))
        rows.append(row)
    table(["Scenario", "Ed25519", "ML-DSA-44", "Hybride"], rows, [58, 22, 22, 22])
    if problems:
        print(red(f"  {problems} resultat(s) inattendu(s) !"))
    say("""
Les protections d'Uptane (versions, expiration, seuils, deux depots) fonctionnent pour les trois.
La difference n'apparait que face a l'attaquant quantique : seul Ed25519 se fait tromper.""")


def scene5(args):
    banner(5, "LE MOMENT FORT : POURQUOI L'HYBRIDE TIENT")
    say("""
Un attaquant quantique forge une signature Ed25519 parfaitement valide.
Il ne sait pas produire la partie ML-DSA : il la remplace par des zeros.""")
    hy, ed, ml = SCHEMES[HY], SCHEMES[ED], SCHEMES[ML]
    sk, pk = hy.keygen()
    msg = b"firmware malveillant"
    forged = ed.sign(sk[0], msg) + bytes(ML44_SIG)
    ok_ed = ed.verify(pk[:32], msg, forged[:64])
    ok_ml = ml.verify(pk[32:], msg, forged[64:])
    ok_all = hy.verify(pk, msg, forged)
    show = lambda ok: green("VALIDE") if ok else red("FAUSSE")
    print(f"    partie Ed25519 (64 octets)      : {show(ok_ed)}")
    print(f"    partie ML-DSA-44 (2 420 octets) : {show(ok_ml)}")
    print(f"    signature hybride complete      : {show(ok_all)}  -> {'acceptee' if ok_all else 'REFUSEE'}")
    print()
    print(bold("  Sur la chaine complete (les deux depots sont forges, le firmware est malveillant) :\n"))
    for n in (ED, HY):
        got = outcome("classical_forgery_full", n, args.enc)
        verdict = (red("ACCEPTE : le firmware malveillant est installe") if got == "ACCEPTED"
                   else green(f"REFUSE ({got} : pas assez de signatures valides)"))
        print(f"    chaine {NAME[n]:<10}: {verdict}")
    print()
    say("""
Hybride = composition AND : si l'un des deux algorithmes est casse, l'autre protege encore.""")


def scene6(args):
    banner(6, "CHANGER LES CLES SANS RAPPELER LES VOITURES")
    say("""
Un constructeur doit pouvoir remplacer ses cles (rotation de la Root), ou changer d'algorithme.
La nouvelle liste de cles doit etre signee par les ANCIENNES cles ET par les NOUVELLES.
Histoire a suivre, a partir d'un parc en Ed25519 :""")
    steps = [
        ("1. Parc en Ed25519, l'attaquant quantique forge une mise a jour", "classical_forgery_full", False),
        ("2. Le constructeur migre la Root vers l'hybride (mise a jour legitime)", "rotation_to_hybrid", True),
        ("3. L'attaquant retente avec ses anciennes cles", "post_migration_forgery", False),
        ("4. Variante : l'attaquant agit AVANT la migration et change lui-meme la Root", "rotation_hijack_classical", False),
    ]
    for label, name, legit in steps:
        got = outcome(name, ED, args.enc) if name in ATTACKS else outcome_rotation(name, ED, args.enc)
        if legit:
            res = green("ACCEPTEE (la voiture suit la rotation)") if got == "ACCEPTED" else red(got)
        else:
            res = red("ACCEPTEE : l'attaque reussit") if got == "ACCEPTED" else green(f"REFUSEE ({got})")
        print(f"    {label}\n        -> {res}\n")
    say("""
Lecon : la migration protege, mais seulement si elle a lieu AVANT l'arrivee de l'attaquant quantique.
La cle Root est le maillon critique : elle doit etre la premiere a passer au post-quantique.""")
    # coherence avec les tests
    for name in ROTATION_SCENARIOS:
        assert outcome_rotation(name, ED, args.enc) == expected_rotation(name, ED)


def scene7(args):
    banner(7, "COMBIEN CA COUTE ?")
    say("Octets de metadonnees envoyes a la voiture, et temps de verification (mesure rapide, indicative).")
    modes = [("complete_rotation", "Complete avec rotation"), ("complete_steady", "Complete courante"),
             ("partial", "Partielle")]
    rows = []
    for mode, label in modes:
        b = {n: make_cell(n, args.enc, 1, mode).bytes_served for n in (ED, ML, HY)}
        rows.append([label] + [octets(b[n]) for n in (ED, ML, HY)]
                    + [f"x{fr(b[ML] / b[ED])}", f"x{fr(b[HY] / b[ED])}"])
    print(bold(f"  OCTETS ({args.enc.upper()}) :\n"))
    table(["Mode", "Ed25519", "ML-DSA-44", "Hybride", "ML/Ed", "Hyb/Ed"], rows, [24, 14, 14, 14, 10, 10])
    if not args.timing:
        say("(mesure de temps sautee : --no-timing)")
    else:
        rows = []
        for mode, label in modes[1:]:
            t = {}
            for n in (ED, ML, HY):
                call = make_cell(n, args.enc, 1, mode).call
                for _ in range(30):
                    call()
                xs = []
                for _ in range(300):
                    t0 = time.perf_counter_ns()
                    call()
                    xs.append(time.perf_counter_ns() - t0)
                t[n] = statistics.median(xs) / 1000
            rows.append([label] + [f"{t[n]:.0f} us" for n in (ED, ML, HY)] + [f"x{fr(t[ML] / t[ED], 2)}", f"x{fr(t[HY] / t[ED], 2)}"])
        print(bold("  TEMPS DE VERIFICATION (mediane de 300 essais, sur cette machine) :\n"))
        table(["Mode", "Ed25519", "ML-DSA-44", "Hybride", "ML/Ed", "Hyb/Ed"], rows, [24, 14, 14, 14, 10, 10])
    fig = ROOT / "results" / "figures" / "fig3_octets_vs_temps.png"
    say(f"""
La mesure rapide ci-dessus est INDICATIVE (300 essais, une seule passe) : seule la campagne complete fait foi.
Notre campagne complete (36 cas x 1 000 mesures x 3 series) donne : temps x1,3 a x1,65 pour ML-DSA-44,
mais octets x7 a x11. Le surcout est surtout une affaire de BANDE PASSANTE, peu de calcul.
Graphique : {fig if fig.exists() else 'results/figures/fig3_octets_vs_temps.png (lancer scripts/plots.py)'}""")
    if args.open_figure and fig.exists() and sys.platform == "win32":
        os.startfile(str(fig))                              # noqa: S606 (Windows uniquement)


def scene8(args):
    banner(8, "CE QU'IL FAUT RETENIR")
    say("""
1. Une mise a jour Uptane = 8 signatures ; en post-quantique, chacune est ~38 fois plus grosse.
2. Le surcout est surtout en OCTETS (x7 a x11 au total), peu en temps de verification (x1,3 a x1,65).
3. Face a un attaquant quantique, Ed25519 se fait tromper ; ML-DSA-44 et l'hybride resistent.
4. L'hybride ne coute que 2 a 3 % d'octets de plus que ML-DSA-44 seul.
5. Il faut migrer la cle Root EN PREMIER, avant l'arrivee de l'attaquant.""")
    say("""
Limites a dire honnetement : temps mesures sur un portable (pas un calculateur de voiture), format de
metadonnees minimal, attaquant simule, brouillon TAP 21 suivi avec des ecarts documentes.""")


SCENES = [scene1, scene2, scene3, scene4, scene5, scene6, scene7, scene8]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-pause", dest="pause", action="store_false", help="pas d'attente entre les scenes")
    ap.add_argument("--scene", type=int, choices=range(1, len(SCENES) + 1), help="jouer une seule scene")
    ap.add_argument("--encoding", dest="enc", choices=[JSON, CBOR], default=JSON)
    ap.add_argument("--no-timing", dest="timing", action="store_false", help="saute la mesure rapide de la scene 7")
    ap.add_argument("--open-figure", action="store_true", help="ouvre le graphique central (Windows)")
    ap.add_argument("--color", dest="color", action="store_true", default=None)
    ap.add_argument("--no-color", dest="color", action="store_false")
    args = ap.parse_args()

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    Style.on = args.color if args.color is not None else (sys.stdout.isatty() and not os.environ.get("NO_COLOR"))
    if Style.on and sys.platform == "win32":
        os.system("")                                       # active les codes ANSI dans la console Windows
    check_backend()

    print(cyan("\n" + "#" * W))
    print(cyan("#  SIGNATURES POST-QUANTIQUES POUR LES MISES A JOUR OTA AUTOMOBILES (Uptane / TUF)"))
    print(cyan("#  Demonstration : ce que coute la migration, et ce qu'elle protege"))
    print(cyan("#" * W))
    todo = [SCENES[args.scene - 1]] if args.scene else SCENES
    for i, fn in enumerate(todo):
        fn(args)
        if i < len(todo) - 1:
            pause(args)
    print(cyan("\n" + "#" * W + "\n#  FIN DE LA DEMONSTRATION\n" + "#" * W))


if __name__ == "__main__":
    main()
