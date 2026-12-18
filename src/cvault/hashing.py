"""Calcul des empreintes SHA-256.

Les fichiers sont lus en mode binaire, par blocs : ils ne sont jamais
interprétés ni exécutés.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

CHUNK = 64 * 1024
IGNORED = {"manifest.json"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:          # lecture seule, binaire
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def sha256_bytes(contenu: bytes) -> str:
    """Empreinte d'un contenu déjà en mémoire (fichier reçu par une application...)."""
    return hashlib.sha256(contenu).hexdigest()


def hash_directory(directory: Path) -> list[dict]:
    """Retourne [{fichier, taille, sha256}] pour chaque fichier du dossier."""
    results = []
    for path in sorted(p for p in directory.iterdir() if p.is_file()):
        if path.name in IGNORED or path.name.startswith("."):  # fichiers cachés ignorés
            continue
        results.append({"fichier": path.name,
                        "taille": path.stat().st_size,
                        "sha256": sha256_file(path)})
    return results
