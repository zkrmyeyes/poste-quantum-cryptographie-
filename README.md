# pqc-uptane-lab : metadonnees Uptane/TUF signees en post-quantique

Projet P1 : mesurer le cout reel (octets et temps de verification) d'une chaine de confiance Uptane/TUF
signee avec Ed25519, ML-DSA-44 et l'hybride Ed25519 + ML-DSA-44.

## Installation (a faire des deux cotes)
```bash
python -m venv .venv && source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -r requirements.txt
pip freeze > requirements.lock                           # figer les versions
python -m pytest -q tests                                # attendu : 15 passed
python scripts/step1_primitives.py --runs 1000           # tailles + temps de verification
```
Si `UnsupportedAlgorithm` apparait : mettez a jour `cryptography` (le backend doit gerer ML-DSA-44).

## Structure
```
src/pqlab/schemes.py        couche d'abstraction (Ed25519, ML-DSA-44, hybride composite)
scripts/step1_primitives.py tailles + temps de verification (CSV dans results/)
tests/test_schemes.py       15 tests, dont la demo "classique seul refuse"
docs/FORMAT.md              format des metadonnees (brouillon v0)
DECISIONS.md                les 6 decisions (D1-D6)
results/                    sorties CSV / graphiques
```

## Semaine 1 : qui fait quoi
**Etudiant A (crypto et mesures)**
1. Installer, lancer tests et benchmark, committer `requirements.lock` et le CSV de SA machine.
2. Verification croisee avec `liboqs-python >= 0.16.0.2` (tailles 1312 / 2420), sans l'ajouter au coeur.
3. Etendre le benchmark : messages de tailles realistes (1, 4, 16 Ko), exporter en CSV.

**Etudiant B (Uptane/TUF et format)**
1. Lire : section 5.3.2 du standard Uptane 2.1.0 (fichiers du Director) et section "Signature generation" du TAP 21. Cocher les points dans DECISIONS.md.
2. Completer `docs/FORMAT.md` (champs exacts de chaque role).
3. Ecrire la serialisation canonique JSON et CBOR + tests (memes octets aller-retour).

**Ensemble** : revue de code croisee le vendredi, fiche DECISIONS.md a jour.

## Regles de travail
- Une branche par fonctionnalite, revue par l'autre avant fusion.
- Point de 15 minutes chaque jour. Journal de bord date.
- Format fige a la fin de la semaine 2 (modification = decision ecrite).
- Les temps mesures sur portable ne sont PAS des temps de vehicule : base de comparaison entre schemas seulement.
