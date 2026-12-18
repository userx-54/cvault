"""Mise à jour des sources de détection (seule étape qui utilise le réseau).

- YARA-Forge (https://github.com/YARAHQ/yara-forge) : paquet « core » de règles YARA
  publiques, sélectionnées pour leur faible taux de fausses alertes ; chaque règle
  porte une métadonnée « score » utilisée comme gravité.
- MalwareBazaar (https://bazaar.abuse.ch) : export d'empreintes SHA-256 de malwares
  réels, importé dans la base indexée rules/listes/malwarebazaar.db et utilisé
  par la règle SIG-01 (avec la famille du malware).
- ClamAV se met à jour seul (service freshclam de son conteneur).
"""

from __future__ import annotations

import io
import urllib.request
import zipfile
from pathlib import Path

from .base_empreintes import construire_base

URL_YARA_FORGE = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"


def telecharger_yara_forge(dossier: Path, url: str = URL_YARA_FORGE) -> tuple[Path, int]:
    import yara
    with urllib.request.urlopen(url, timeout=120) as rep:
        archive = rep.read()
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        nom = next(n for n in z.namelist() if n.endswith(".yar"))
        source = z.read(nom)
    regles = yara.compile(source=source.decode("utf-8"))      # refuse d'installer des règles invalides
    dossier.mkdir(parents=True, exist_ok=True)
    cible = dossier / "yara-forge-core.yar"
    cible.write_bytes(source)
    return cible, sum(1 for _ in regles)


def importer_malwarebazaar(source: Path, destination: Path) -> dict:
    """Ajoute un export MalwareBazaar (recent.csv, full.csv.zip...) à la base rules/listes/malwarebazaar.db."""
    return construire_base(Path(source), destination, "MalwareBazaar")
