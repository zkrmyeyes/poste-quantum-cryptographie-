"""Serialisation canonique des metadonnees (decision D5 et docs/FORMAT.md).

Pourquoi : une signature porte sur des OCTETS. Le signataire et le verificateur doivent obtenir
exactement les memes octets a partir du meme contenu. Il faut donc UNE seule ecriture possible.

Deux encodages, chacun avec sa propre forme canonique :
  - "json" : cles triees, separateurs "," et ":" sans espaces, UTF-8, pas de flottants.
             Les octets (cles, signatures) y sont ecrits en hexadecimal (voir jsonable()).
  - "cbor" : CBOR deterministe (RFC 8949), les octets restent des "byte strings".

Types autorises : dict (cles str), list/tuple, str, int, bool, None, et bytes (CBOR seulement).
Les flottants sont refuses : leur representation peut differer d'une implementation a l'autre.
"""
from __future__ import annotations

import json
from typing import Any

import cbor2

JSON, CBOR = "json", "cbor"


def _validate(obj: Any, allow_bytes: bool, path: str = "$") -> None:
    if obj is None or isinstance(obj, (bool, int, str)):
        return
    if isinstance(obj, float):
        raise TypeError(f"flottant interdit en format canonique ({path})")
    if isinstance(obj, (bytes, bytearray)):
        if not allow_bytes:
            raise TypeError(f"octets interdits en JSON, utiliser jsonable() ({path})")
        return
    if isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _validate(v, allow_bytes, f"{path}[{i}]")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"cle non textuelle interdite ({path}: {k!r})")
            _validate(v, allow_bytes, f"{path}.{k}")
        return
    raise TypeError(f"type non pris en charge : {type(obj).__name__} ({path})")


def jsonable(obj: Any) -> Any:
    """Copie de l'objet ou tous les octets sont remplaces par leur ecriture hexadecimale."""
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {k: jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [jsonable(v) for v in obj]
    return obj


def canonical_json(obj: Any) -> bytes:
    _validate(obj, allow_bytes=False)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def canonical_cbor(obj: Any) -> bytes:
    _validate(obj, allow_bytes=True)
    return cbor2.dumps(obj, canonical=True)


def serialize(obj: Any, encoding: str) -> bytes:
    """Octets canoniques de obj dans l'encodage demande : c'est ce qui est signe ET ce qui est ecrit."""
    if encoding == JSON:
        return canonical_json(obj)
    if encoding == CBOR:
        return canonical_cbor(obj)
    raise ValueError(f"encodage inconnu : {encoding!r}")


def deserialize(raw: bytes, encoding: str) -> Any:
    if encoding == JSON:
        return json.loads(raw.decode("utf-8"))
    if encoding == CBOR:
        return cbor2.loads(raw)
    raise ValueError(f"encodage inconnu : {encoding!r}")
