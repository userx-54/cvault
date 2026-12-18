"""Génération du jeu de test : 5 fichiers factices, inertes et reproductibles.

Chaque fichier a un contenu FIXE : son empreinte SHA-256 est donc identique
à chaque génération et sur chaque poste (exigence de reproductibilité).
Aucun fichier ne commence par un en-tête exécutable (MZ, ELF, #!, Mach-O).
"""

from __future__ import annotations

import json
import os
import random
from pathlib import Path

# Marqueur inventé pour la règle SIG-02 (on n'utilise PAS la chaîne EICAR,
# pour ne pas déclencher l'antivirus des postes des membres).
# Il est assemblé en deux morceaux : sinon ce fichier source contiendrait le
# motif en clair et serait lui-même signalé quand on analyse le code du projet.
MARQUEUR_SIG02 = b"CVAULT-MARQUEUR" + b"-SUSPECT"


def _donnees_bin() -> bytes:
    # Octets pseudo-aléatoires à graine fixe -> toujours les mêmes octets.
    rng = random.Random(24)
    return b"CVAULT-DATA\x00" + bytes(rng.randrange(256) for _ in range(512))


def _archive_connue_bin() -> bytes:
    # Contenu fixe dont l'empreinte sera inscrite dans la liste SIG-01.
    return b"CVAULT-ARCHIVE-CONNUE\x00" + bytes(range(256)) * 2


# nom -> (contenu, verdict attendu, règle attendue)
SAMPLES: dict[str, tuple[bytes, str, str | None]] = {
    "temoin_sain.txt": (
        "Fichier témoin sain.\nCe fichier ne doit déclencher aucune règle.\n".encode("utf-8"),
        "SAIN", None),
    "rapport.txt": (
        "Rapport hebdomadaire fictif - service informatique.\n"
        "Aucun incident à signaler.\n".encode("utf-8"),
        "SAIN", None),
    "donnees.bin": (_donnees_bin(), "SAIN", None),
    "archive_connue.bin": (_archive_connue_bin(), "SIGNALE", "SIG-01"),
    "facture_piegee.txt": (
        b"Facture fictive n. 2026-024\nMontant : 0,00 MAD\n" + MARQUEUR_SIG02 + b"\nFin.\n",
        "SIGNALE", "SIG-02"),
}

EXEC_MAGIC = (b"MZ", b"\x7fELF", b"#!", b"\xca\xfe\xba\xbe",
              b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa")


def generate(dest: Path) -> list[Path]:
    """Crée (ou recrée) les 5 fichiers dans `dest` et écrit manifest.json."""
    dest.mkdir(parents=True, exist_ok=True)
    written = []
    for name, (content, _, _) in SAMPLES.items():
        path = dest / name
        path.write_bytes(content)
        os.chmod(path, 0o644)  # lecture/écriture, jamais de bit d'exécution
        written.append(path)
    manifest = {name: {"verdict_attendu": v, "regle_attendue": r}
                for name, (_, v, r) in SAMPLES.items()}
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False),
                                        encoding="utf-8")
    return written
