# Format des metadonnees (BROUILLON v0, a figer en fin de semaine 2)

Tout changement apres le gel doit etre inscrit dans DECISIONS.md.

## Fichier de metadonnees
Objet a deux parties : `signed` (contenu) et `signatures` (liste de `{keyid, sig}`).

```
{ "signed": { "_type", "spec_version", "version", "expires", ...contenu du role... },
  "signatures": [ { "keyid": ..., "sig": ... } ] }
```

## Champs par role (illustratif, a confirmer avec TUF/Uptane)
- root : `keys` {keyid -> {keytype, scheme, keyval.public}}, `roles` {role -> {keyids, threshold}}, `consistent_snapshot`
- targets : `targets` {nom -> {length, hashes{sha256}, custom{hardware_id, release_counter}}}
- snapshot : `meta` {"targets.json" -> {version}}
- timestamp : `meta` {"snapshot.json" -> {version}}

## Types de cles
| keytype | Cle publique | Signature |
|---|---|---|
| `ed25519` | 32 o | 64 o |
| `ml-dsa-44` | 1312 o | 2420 o |
| `hybrid-ed25519-ml-dsa-44` | 32 + 1312 = 1344 o (concatenation) | 64 + 2420 = 2484 o (concatenation) |

Composition AND : la signature est valide si et seulement si les deux parties sont valides. Longueurs fixes : pas de prefixe de longueur.

## Serialisation
- **Ce qui est signe** : la serialisation canonique de `signed`, dans le MEME encodage que le fichier (JSON canonique pour un fichier JSON, CBOR deterministe pour un fichier CBOR). Consequence : on signe une fois par encodage.
  - JSON canonique : cles triees, separateurs `,` et `:` sans espaces, UTF-8, pas de nombres a virgule.
  - CBOR : `cbor2.dumps(obj, canonical=True)` (RFC 8949, encodage deterministe), memes types dans les deux sens.
- **Mode de signature (D2)** : direct (ML-DSA pur, contexte vide). Option `prehash` a definir apres lecture du TAP 21.
- **JSON** : octets (cles, signatures) en hexadecimal. Variante base64 optionnelle.
- **CBOR** : octets bruts (type "byte string").
- **keyid** : SHA-256 de la serialisation canonique de l'objet cle, en hexadecimal.

## Borne basse theorique (reference, sans en-tetes)
octets = F x t x s (signatures) + R x r x k x p (cles des Root). Voir le guide, chapitre 9.
