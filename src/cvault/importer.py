"""Import d'une vraie liste d'empreintes (extension, règle SIG-08).

Sources acceptées :
  - liste texte (une empreinte par ligne, commentaires '#')
  - export CSV de MalwareBazaar (abuse.ch) ou de tout autre outil :
    la première empreinte SHA-256 de chaque ligne est retenue
  - archive ZIP contenant un de ces fichiers (exports « full »)

Une liste d'empreintes ne contient AUCUN fichier malveillant : seulement des
suites de 64 caractères hexadécimaux. Le résultat est écrit dans rules/listes/.
"""

from __future__ import annotations

import io
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path

SHA256 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
EXTENSIONS_TEXTE = (".txt", ".csv", ".tsv", ".lst")


def _lire_source(source: Path) -> tuple[str, str]:
    """Retourne (texte, description de la source)."""
    if zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as zf:
            candidats = [i for i in zf.infolist()
                         if not i.is_dir() and i.filename.lower().endswith(EXTENSIONS_TEXTE)]
            if not candidats:
                raise ValueError(f"{source.name} : aucun fichier .txt/.csv dans l'archive")
            info = max(candidats, key=lambda i: i.file_size)
            with zf.open(info) as f:
                return f.read().decode("utf-8", errors="replace"), f"{source.name}:{info.filename}"
    return source.read_text(encoding="utf-8", errors="replace"), source.name


def importer(source: Path, destination: Path, nom_source: str = "") -> dict:
    """Extrait, valide et dédoublonne les empreintes ; écrit destination. Retourne des statistiques."""
    texte, description = _lire_source(source)
    vues: dict[str, None] = {}          # dict = ensemble qui garde l'ordre
    lignes = ignorees = doublons = 0
    for ligne in texte.splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#"):
            continue
        lignes += 1
        m = SHA256.search(ligne)
        if not m:
            ignorees += 1               # en-tête CSV, ligne sans empreinte...
            continue
        h = m.group(0).lower()
        if h in vues:
            doublons += 1
        else:
            vues[h] = None

    date = datetime.now(timezone.utc).isoformat(timespec="seconds")
    destination.parent.mkdir(parents=True, exist_ok=True)
    entete = [f"# Liste d'empreintes SHA-256 importée par CVault",
              f"# Source : {nom_source or description}",
              f"# Importée le : {date}",
              f"# Empreintes : {len(vues)}"]
    destination.write_text("\n".join(entete + list(vues)) + "\n", encoding="utf-8")
    return {"source": description, "destination": str(destination), "lignes": lignes,
            "empreintes": len(vues), "doublons": doublons, "ignorees": ignorees}
