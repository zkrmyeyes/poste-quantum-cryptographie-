# Journal des decisions (projet P1)

Date de la decision initiale : 2026-11-29. Toute modification ulterieure doit etre ecrite ici (date, raison, qui).

| # | Decision | Choix retenu | Justification | Reversible ? |
|---|---|---|---|---|
| D1 | Version Uptane / fichiers du Director | Generateur parametrable : 8 fichiers par defaut, option `director_roles` pour un Director allege | Couvre la borne haute (8) et le cas allege sans refaire le code | Oui |
| D2 | Pre-hachage TAP 21 ou signature directe | Signature directe (ML-DSA pur, contexte vide) d'abord ; pre-hachage en option (`mode=direct\|prehash`) apres lecture du TAP 21 | Simple ; details du brouillon non confirmes | Oui |
| D3 | Hybride | Cle composite : pk = Ed25519(32) \|\| ML-DSA-44(1312) = 1344 o ; sig = 64 + 2420 = 2484 o ; composition AND | Une cle, une signature par signataire ; se combine avec les seuils | Moyen |
| D4 | Seuils et delegations | Seuils 1 et 2, uniformes ; pas de delegation dans le coeur | Couvre l'enonce sans deriver vers un Uptane complet | Oui |
| D5 | Format binaire | CBOR en encodage deterministe (RFC 8949) ; borne basse theorique calculee a part | Standard defendable ; compact | **Non, fige fin S2** |
| D6 | Bibliotheque | `pyca/cryptography` (>= 47, ML-DSA-44 present) comme pile principale ; `liboqs-python` >= 0.16.0.2 en verification croisee et pour les extensions | Pile unique pour Ed25519 et ML-DSA = mesures comparables | Oui (couche d'abstraction) |

## Points a verifier (statut)

- [x] ML-DSA-44 dans pyca/cryptography : present depuis la version 47.0.0 (doc officielle, `MLDSA44PrivateKey` / `MLDSA44PublicKey`).
- [ ] Section 5.3.2 du standard Uptane 2.1.0 : fichiers obligatoires du Director.
- [ ] TAP 21 : algorithme de pre-hachage, prefixe / separateur de domaine, jeux de parametres obligatoires (44 seul ou 44/65/87).
- [ ] Verification croisee des tailles avec liboqs (1312 / 2420).

## Historique des changements

(rien pour l'instant)
