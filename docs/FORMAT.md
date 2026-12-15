# Format des metadonnees (version GELEE, `spec_version = "pqlab-0.1"`)

Gel : ce format est celui de la campagne de mesures finale du 9 decembre 2026 et n'a pas change depuis.
Document mis a jour le 15 decembre 2026 pour decrire exactement le code (`src/pqlab/metadata.py`, `keys.py`,
`canon.py`, `schemes.py`). Tout changement ulterieur doit etre inscrit dans DECISIONS.md.

## Fichier de metadonnees
Objet a deux parties : `signed` (contenu) et `signatures` (liste de `{keyid, sig}`).

```
{ "signed": { "_type", "spec_version", "version", "expires", ...contenu du role... },
  "signatures": [ { "keyid": <hex>, "sig": <octets> } ] }
```

- `_type` : `root`, `targets`, `snapshot` ou `timestamp`.
- `spec_version` : `pqlab-0.1` (version du format du projet, pas celle de TUF).
- `version` : entier ; 1 a la creation, +1 a chaque nouvelle version (rotation de la Root : exactement +1).
- `expires` : date UTC `AAAA-MM-JJThh:mm:ssZ`. Durees : root 365 j, targets 90 j, snapshot 7 j, timestamp 1 j.
- Date de reference fixe pour la reproductibilite : 2026-12-08T00:00:00Z.

## Champs par role
- **root** : `keys` {keyid -> {keytype, scheme, keyval: {public}}}, `roles` {role -> {keyids, threshold}} pour les
  4 roles. Pas de `consistent_snapshot`.
- **targets** : `targets` {nom -> {length, hashes: {sha256}, custom: {hardware_id, release_counter[, ecu_id]}}}.
  `ecu_id` est present seulement dans les Targets du **Director** (Uptane 5.2.3.1.1). Un seul firmware par depot.
- **snapshot** : `meta` {"targets.json" ou "targets.cbor" -> {version}}.
- **timestamp** : `meta` {"snapshot.json" ou "snapshot.cbor" -> {version, length, hashes: {sha256}}} : le Timestamp
  engage la taille et l'empreinte SHA-256 du fichier Snapshot.

Ordre de construction : root -> targets -> snapshot -> timestamp. Chaque role est signe par exactement `threshold`
de ses cles (seuils 1 et 2 ; autant de cles que le seuil). Les deux depots ont des cles distinctes.

## Types de cles
| keytype | scheme | Cle publique | Signature |
|---|---|---|---|
| `ed25519` | `ed25519` | 32 o | 64 o |
| `ml-dsa` | `ml-dsa-44/1` (TAP 21) | 1312 o | 2420 o |
| `hybrid-ed25519-ml-dsa` | `ed25519+ml-dsa-44/1` (extension du projet) | 32 + 1312 = 1344 o (concatenation) | 64 + 2420 = 2484 o (concatenation) |

Hybride : composition AND, la signature est valide si et seulement si les deux parties sont valides. Longueurs fixes :
pas de prefixe de longueur.

## Serialisation et signature
- **Ce qui est signe** : la serialisation canonique de `signed`, dans le MEME encodage que le fichier (JSON canonique
  pour un fichier JSON, CBOR deterministe pour un fichier CBOR). On signe donc une fois par encodage.
  - JSON canonique : cles triees, separateurs `,` et `:` sans espaces, UTF-8 (`ensure_ascii=False`), flottants interdits.
  - CBOR : `cbor2.dumps(obj, canonical=True)` (RFC 8949, encodage deterministe), flottants interdits.
- **Mode de signature (D2)** :
  - Ed25519 signe directement ces octets.
  - ML-DSA-44 signe la chaine de pre-signature du TAP 21 : `0x74 0x75 0x66 || 0x01 || SHA-512(octets)` (68 octets),
    ML-DSA pur, contexte vide.
  - Hybride : la partie Ed25519 signe les octets, la partie ML-DSA signe la pre-signature TAP 21.
- **JSON** : octets (cles, signatures, hachages) en hexadecimal minuscule.
- **CBOR** : octets bruts (type "byte string").
- **keyid** : SHA-256 de la forme JSON canonique (octets en hexadecimal) de l'objet cle ; il est identique dans les
  deux encodages.

## Rotation de la Root
Une Root v(N+1) est transmise dans une liste ordonnee `root_updates`. Elle doit etre signee par un seuil de cles de la
Root v(N) ET par un seuil de ses propres cles ; une cle commune aux deux ne signe qu'une fois.

## Ecarts avec le TAP 21
Voir le tableau "Conformite au TAP 21 et ecarts" de DECISIONS.md (CBOR, cles non PEM, ML-DSA-44 seul, hybride).

## Borne basse theorique (reference, sans en-tetes)
octets = F x t x s (signatures) + R x r x k x p (cles des Root). Comparaison faite par `scripts/generate_repos.py`.
