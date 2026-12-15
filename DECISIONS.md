# Journal des decisions (projet P1)

Date de la decision initiale : 2026-11-29. Toute modification ulterieure doit etre ecrite ici (date, raison, qui).

| # | Decision | Choix retenu | Justification | Reversible ? |
|---|---|---|---|---|
| D1 | Version Uptane / fichiers du Director | 8 fichiers fixes (Root, Targets, Snapshot, Timestamp x 2 depots), standard Uptane 2.1.0, section 5.3.2 : le Director genere Targets, Snapshot et Timestamp a la demande. Option "director allege" non realisee. | Confirme par la section 5.3.2 | Oui |
| D2 | Pre-hachage | TAP 21 v1 (version de reference ci-dessous) : signature ML-DSA pure, contexte vide, de 0x74 0x75 0x66 \|\| 0x01 \|\| SHA-512(MSG) ; Ed25519 signe MSG directement ; variante directe conservee pour comparaison (`DIRECT_ML44`) | Texte du TAP 21 (tap21.md) : SHA-512, separateur "tuf", version 0x01 | Oui |
| D3 | Hybride | Cle composite : pk = Ed25519(32) \|\| ML-DSA-44(1312) = 1344 o ; sig = 64 + 2420 = 2484 o ; composition AND | Une cle, une signature par signataire ; se combine avec les seuils | Moyen |
| D4 | Seuils et delegations | Seuils 1 et 2, uniformes ; pas de delegation dans le coeur | Couvre l'enonce sans deriver vers un Uptane complet | Oui |
| D5 | Format binaire | CBOR en encodage deterministe (RFC 8949) ; borne basse theorique calculee a part | Standard defendable ; compact | **Non, fige (voir docs/FORMAT.md)** |
| D6 | Bibliotheque | `pyca/cryptography` (>= 47, ML-DSA-44 present ; mesures faites avec 50.0.2) comme pile unique ; `liboqs-python` >= 0.16.0.2 reserve aux extensions | Pile unique pour Ed25519 et ML-DSA = mesures comparables | Oui (couche d'abstraction) |

## Version du TAP 21 utilisee comme reference

| Element | Valeur |
|---|---|
| Document | `tap21.md`, "TAP 21 : ML-DSA signing scheme for TUF metadata", auteur Fredrik Skogman |
| En-tete du document | Created 2026-04-29, Last-Modified 2026-04-30, **Status: Draft** |
| Source | Pull request 195 du depot `theupdateframework/taps` (https://github.com/theupdateframework/taps/pull/195) |
| Dernier commit de la PR | `070e030a00c5554fa3bdf5b5d6792dddb792af17` ("Spelling fixes", 28 mai 2026) |
| Integration | PR fusionnee le 29 juillet 2026 dans `master` (commit de fusion `38208093d16fcd121c8e41e144a8e020ec5aad02`), "as a draft" avec le numero 21 |
| Date de consultation | 30 novembre 2026, verifiee de nouveau le 15 decembre 2026 |

## Conformite au TAP 21 et ecarts

| Point | TAP 21 (brouillon) | Notre implementation | Nature |
|---|---|---|---|
| Pre-signature | 0x74 0x75 0x66 \|\| 0x01 \|\| SHA-512(MSG), ML-DSA pur, contexte vide | identique (`tap21_presign`, `tests/test_tap21.py`) | conforme |
| Identifiant de schema | `ml-dsa-44/1`, keytype `ml-dsa` | identique | conforme |
| Signature dans un fichier JSON | octets en hexadecimal | identique | conforme |
| Canonicalisation | JSON canonique (TUF 1.0.34) | JSON canonique ; **plus** une variante CBOR deterministe | **choix technique assume** : le sujet demande de mesurer un encodage binaire compact |
| Encodage de la cle publique | PEM (DER SubjectPublicKeyInfo, RFC 9881) | octets bruts : hexadecimal en JSON, byte string en CBOR | **choix technique assume** : meme representation pour les 3 schemas, donc tailles comparables ; la variante PEM est une **perspective** (mesurer son surcout) |
| Jeux de parametres | ML-DSA-44, 65 et 87 obligatoires ("MUST support") | ML-DSA-44 seulement | **contrainte d'implementation** (temps du projet) ; 65 et 87 sont une **perspective d'evolution** (deja fournis par `cryptography`) |
| Signature hybride | non prevue | cle composite `hybrid-ed25519-ml-dsa`, schema `ed25519+ml-dsa-44/1` | **extension du projet**, non normalisee : choix assume pour etudier la migration ; a aligner sur une future norme hybride (perspective) |

## Points a verifier (statut)

- [x] ML-DSA-44 dans pyca/cryptography : present depuis la version 47.0.0 (doc officielle, `MLDSA44PrivateKey` / `MLDSA44PublicKey`).
- [x] Section 5.3.2 du standard Uptane 2.1.0 : le Director genere Targets, Snapshot et Timestamp (decision D1).
- [x] TAP 21 : pre-hachage SHA-512, separateur "tuf", version 0x01, contexte vide ; jeux 44/65/87 tous obligatoires (voir tableau des ecarts).
- [ ] Verification croisee des tailles avec liboqs (1312 / 2420) : non realisee ; tailles confirmees par `cryptography` et par les tests (`tests/test_schemes.py`).

## Historique des changements

| Date | Changement | Raison |
|---|---|---|
| 2026-11-30 | D2 : pre-hachage TAP 21 par defaut (au lieu de la signature directe) | Lecture du TAP 21 |
| 2026-12-09 | Format gele ; campagne de mesures finale (`results/bench_verify_v2.csv`, run `20261209-170113`) | Fin de la phase de developpement |
| 2026-12-15 | Version du TAP 21 documentee, ecarts classes, cases mises a jour | Remarques de l'encadrante |
