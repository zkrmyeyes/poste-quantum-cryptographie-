# pqc-uptane-lab : métadonnées Uptane/TUF signées en post-quantique

Projet de fin de semestre (P1), filière cybersécurité et systèmes de télécommunication embarqués (ENSA).

**Question étudiée :** combien coûte réellement le passage aux signatures post-quantiques sur la chaîne de
confiance d'une mise à jour OTA automobile (Uptane/TUF), en **octets transmis** et en **temps de vérification** ?

Le projet génère de **vrais dépôts Director et Image** (2 dépôts x 4 rôles = 8 fichiers signés), les encode en
**JSON** et en **CBOR**, les signe avec trois schémas, puis les fait vérifier par un client « véhicule » :

| Schéma | Clé publique | Signature | Rôle dans le projet |
|---|---|---|---|
| Ed25519 | 32 o | 64 o | référence classique (cassable par un ordinateur quantique) |
| ML-DSA-44 (FIPS 204) | 1 312 o | 2 420 o | post-quantique, pré-hachage TAP 21 (`"tuf" ‖ 0x01 ‖ SHA-512(msg)`) |
| Hybride Ed25519 + ML-DSA-44 | 1 344 o | 2 484 o | composition AND : valide seulement si **les deux** sont valides |

## Résultats principaux

Mesures sur un portable Windows, médiane de 3 séries de 1 000 vérifications, 36 configurations
(3 schémas x 2 encodages x 2 seuils x 3 modes). Bruit résiduel inférieur à 10 %.
Fourchettes sur les seuils 1 et 2 et les trois modes (`results/summary_bench.csv`) :

| Surcoût par rapport à Ed25519 | Temps de vérification | Octets transmis |
|---|---|---|
| ML-DSA-44, CBOR | x1,30 à x1,44 | x7,1 à x11,0 |
| ML-DSA-44, JSON | x1,39 à x1,79 | x9,7 à x15,0 |
| Hybride, CBOR | x1,87 à x2,24 | x7,3 à x11,3 |
| Hybride, JSON | x2,02 à x2,62 | x9,9 à x15,4 |

1. **Le surcoût post-quantique est surtout un surcoût en octets, peu en temps.**
2. Le temps cryptographique suit l'arithmétique « n x une vérification » à 1 à 7 % près ; 13 à 43 % du temps total
   n'est pas de la cryptographie (décodage, re-sérialisation, contrôles).
3. L'hybride ne coûte que 2 à 3 % d'octets de plus que ML-DSA-44 seul, mais environ x1,45 en temps.
4. Face à un attaquant quantique simulé (qui sait forger Ed25519), **seule la chaîne Ed25519 accepte une fausse
   mise à jour** ; ML-DSA-44 et l'hybride la refusent.
5. La rotation de la Root permet de migrer d'Ed25519 vers l'hybride, **à condition de migrer avant** l'arrivée de
   l'attaquant.

![Surcoût en octets et en temps](results/figures/fig3_octets_vs_temps.png)

## Installation

Prérequis : Python 3.12 ou plus récent (testé avec Python 3.15.2), Git. Aucune bibliothèque C à compiler :
`cryptography` (version 47 ou plus) fournit Ed25519 et ML-DSA-44.

```bash
git clone https://github.com/zkrmyeyes/pqc-uptane-lab.git
cd pqc-uptane-lab
python -m venv .venv
source .venv/Scripts/activate        # Git Bash sous Windows
# .venv\Scripts\Activate.ps1         # PowerShell
# source .venv/bin/activate          # Linux / macOS
pip install -r requirements.lock     # versions exactes utilisées pour les mesures
python -m pytest -q tests            # attendu : 245 passed
```

Si `UnsupportedAlgorithm` apparaît, la version de `cryptography` est trop ancienne : `pip install -U cryptography`.

## Reproduire le projet, étape par étape

| Étape | Commande | Ce qu'on obtient | Durée |
|---|---|---|---|
| 1. Tests | `python -m pytest -q tests` | 245 tests verts | 10 s |
| 2. Primitives | `python scripts/step1_primitives.py` | tailles et temps des 3 signatures (`results/step1_runs.csv`) | 30 s |
| 3. Dépôts | `python scripts/generate_repos.py` | 48 fichiers dans `results/repos/` et tableau théorie contre réalité | 5 s |
| 4. Attaques | `python scripts/attack_matrix.py` | matrice des 12 scénarios + 5 scénarios de rotation | 10 s |
| 5. Mesures | `python scripts/bench_verify.py --runs 1000 --repeat 3 --label final` | `results/bench_verify_v2.csv` | 10 à 20 min |
| 6. Analyse | `python scripts/analyze_bench.py --label final` | `results/summary_bench.csv` et réponses chiffrées | 2 s |
| 7. Figures | `python scripts/plots.py` | 4 graphiques dans `results/figures/` | 5 s |
| 8. Démo | `python scripts/demo.py` | démonstration guidée en 8 scènes | 6 à 8 min |

Pour un essai rapide des mesures : `python scripts/bench_verify.py --runs 200 --repeat 2 --label essai`.
Attention : l'étape 5 ajoute ses lignes au CSV existant ; l'étape 6 analyse par défaut le dernier lancement.

Options utiles de la démo : `--no-pause` (d'une traite, pour une vidéo), `--scene 5` (une seule scène),
`--encoding cbor`, `--no-timing`, `--open-figure`, `--color` / `--no-color`.

## Organisation du code

```
src/pqlab/
  schemes.py    les 3 schémas de signature (Ed25519, ML-DSA-44 avec pré-hachage TAP 21, hybride AND)
  canon.py      sérialisation canonique JSON et CBOR déterministe (RFC 8949)
  keys.py       clés par rôle, keyid (SHA-256), seuils
  metadata.py   construction des 4 rôles d'un dépôt et d'une mise à jour complète (8 fichiers)
  verifier.py   client « véhicule » : vérification complète et partielle, rotation de la Root
  attacks.py    12 scénarios d'attaque (altération, rollback, gel, seuil, forgerie classique...)
  rotation.py   rotation de la Root, migration vers l'hybride, 5 scénarios
  bench.py      cellules de mesure (36 configurations)
scripts/        un script par étape (voir le tableau ci-dessus)
tests/          245 tests pytest
results/        mesures CSV, résumé, figures (results/repos/ est régénéré, non versionné)
docs/FORMAT.md  format des métadonnées
DECISIONS.md    journal des décisions D1 à D6
```

## Ordre de vérification du client « véhicule »

```
Root de confiance (installée à l'usine)
  -> rotations éventuelles de la Root (signées par l'ancienne ET la nouvelle Root)
  -> Timestamp (fraîcheur) -> Snapshot (hash et version annoncés par le Timestamp)
  -> Targets (version annoncée par le Snapshot)
  -> même chose pour le second dépôt, puis Director et Image doivent décrire le même firmware
  -> taille et SHA-256 du firmware
```

La vérification **partielle** (petits calculateurs) ne contrôle que le fichier Targets du Director.

## Limites

- Les temps viennent d'un **portable**, pas d'un calculateur de véhicule : ils servent à comparer les schémas
  entre eux, pas à prédire un temps embarqué. Les octets, eux, sont exacts par construction.
- Format de métadonnées **minimal** : un firmware par dépôt, pas de délégation, pas de serveur réseau.
- L'attaquant quantique est **simulé** : il connaît les clés privées Ed25519 et ne sait pas forger ML-DSA.
- Le TAP 21 est un **brouillon** (PR 195 de `theupdateframework/taps`, dernier commit `070e030a`, version détaillée dans
  `DECISIONS.md` avec la nature de chaque écart). Écarts connus : extension CBOR, clés en
  hexadécimal au lieu de PEM, clé hybride non normalisée, seul ML-DSA-44 est implémenté (le brouillon demande
  aussi 65 et 87).

## Références

- Uptane Standard 2.1.0 : https://uptane.org/docs/latest/standard/uptane-standard
- The Update Framework (TUF) : https://theupdateframework.github.io/specification/latest/
- TAP 21 (brouillon) : https://github.com/theupdateframework/taps/pull/195
- FIPS 204, ML-DSA : https://csrc.nist.gov/pubs/fips/204/final
- RFC 8949, CBOR : https://www.rfc-editor.org/rfc/rfc8949
