"""Configuration de l'outil (fichier config.toml + valeurs par défaut).

Un développeur ou un administrateur peut régler l'outil sans toucher au code :
seuils de verdict, taille maximale analysée, fichier de règles...
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


class ConfigInvalide(ValueError):
    """Le fichier de configuration est mal formé."""


@dataclass
class Config:
    regles: Path = Path("rules/signatures.json")
    seuil_suspect: int = 30           # score à partir duquel un fichier est SUSPECT
    seuil_malveillant: int = 70       # score à partir duquel un fichier est MALVEILLANT
    taille_max: int = 100 * 1024 * 1024   # au-delà, le fichier n'est pas lu (100 Mo)
    suivre_liens: bool = False        # ne jamais suivre les liens symboliques
    ignorer: list[str] = field(default_factory=lambda: [".git", "__pycache__", "node_modules", "quarantine"])
    quarantaine_niveau: str = "suspect"   # isoler à partir de : "suspect", "malveillant" ou "aucun"
    quarantaine_retention_jours: int = 30 # durée de conservation avant purge automatique
    analyseurs: list[str] = field(default_factory=lambda: ["type", "pdf", "office", "pe", "archives"])
    yara_dossier: Path = Path("rules/yara")   # règles YARA (.yar) ; vide = désactivé
    clamav: str = ""                       # ex. "tcp://clamav:3310" ; vide = désactivé
    liste_blanche: Path = Path("donnees/liste_blanche.txt")
    api_taille_max: int = 20 * 1024 * 1024   # taille maximale d'un fichier envoyé à l'API (20 Mo)

    def valider(self) -> "Config":
        if not 0 < self.seuil_suspect < self.seuil_malveillant <= 100:
            raise ConfigInvalide("il faut 0 < seuil_suspect < seuil_malveillant <= 100")
        if self.taille_max <= 0 or self.api_taille_max <= 0:
            raise ConfigInvalide("taille_max et api_taille_max doivent être positives")
        if self.quarantaine_retention_jours < 1:
            raise ConfigInvalide("quarantaine_retention_jours doit être >= 1")
        if self.quarantaine_niveau not in ("suspect", "malveillant", "aucun"):
            raise ConfigInvalide("quarantaine_niveau : 'suspect', 'malveillant' ou 'aucun'")
        return self


def charger_config(chemin: Path | None) -> Config:
    """Charge config.toml s'il existe ; sinon renvoie la configuration par défaut."""
    cfg = Config()
    if chemin is None or not Path(chemin).exists():
        return _environnement(cfg).valider()
    try:
        data = tomllib.loads(Path(chemin).read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise ConfigInvalide(f"{chemin} : {e}") from e
    for nom_section in ("detection", "quarantaine", "api"):
        for cle, valeur in data.get(nom_section, {}).items():
            if not hasattr(cfg, cle):
                raise ConfigInvalide(f"{chemin} : option inconnue '{cle}' dans [{nom_section}]")
            setattr(cfg, cle, Path(valeur) if cle in ("regles", "yara_dossier", "liste_blanche") else valeur)
    return _environnement(cfg).valider()


def _environnement(cfg: Config) -> Config:
    """Variables d'environnement prioritaires (déploiement Docker)."""
    if os.environ.get("CVAULT_CLAMAV") is not None:
        cfg.clamav = os.environ["CVAULT_CLAMAV"]
    return cfg


def cle_api(creer: bool = False) -> str:
    """Clé partagée entre l'API et les applications qui l'appellent.

    Ordre : variable CVAULT_API_CLE, sinon fichier <CVAULT_CLES>/api.cle (dossier « cles » par défaut).
    Avec creer=True (l'API au démarrage), le fichier est créé s'il n'existe pas : sous Docker, la clé est
    générée au premier lancement dans un volume privé, sans que personne ait à la manipuler.
    """
    env = os.environ.get("CVAULT_API_CLE", "").strip()
    if env:
        return env
    fichier = Path(os.environ.get("CVAULT_CLES", "cles")) / "api.cle"
    try:
        return fichier.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        if not creer:
            return ""
    import secrets
    fichier.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(fichier, "x", encoding="utf-8") as f:        # « x » : jamais d'écrasement
            f.write(secrets.token_hex(24))
        os.chmod(fichier, 0o640)
    except FileExistsError:                                    # créée au même moment par un autre processus
        pass
    return fichier.read_text(encoding="utf-8").strip()


def charger_env(fichier: Path) -> None:
    """Lit un fichier .env (CLE=valeur) sans écraser les variables déjà définies.

    Permet au mode local (sans Docker) d'utiliser les mêmes clés que les conteneurs.
    """
    if not Path(fichier).is_file():
        return
    for ligne in Path(fichier).read_text(encoding="utf-8").splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#") or "=" not in ligne:
            continue
        cle, valeur = ligne.split("=", 1)
        valeur = valeur.strip().strip('"').strip("'")
        if cle.strip().startswith("CVAULT_") and valeur:
            os.environ.setdefault(cle.strip(), valeur)
