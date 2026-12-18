"""Analyseurs spécialisés : chacun inspecte un type de fichier et produit des Detection.

Tous respectent la même interface (classe Analyseur) ; le moteur les appelle l'un
après l'autre. Aucun n'exécute le fichier : ils lisent ses octets en mémoire.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..scoring import Detection


class Analyseur(ABC):
    nom = ""

    @abstractmethod
    def detecter(self, contenu: bytes, empreinte: str, nom: str, moteur, profondeur: int) -> list[Detection] | tuple[list[Detection], list[str]]:
        """Retourne les détections, ou (détections, avertissements) si une partie n'a pas pu être analysée."""


def construire_analyseurs(config) -> tuple[list[Analyseur], list[str]]:
    """Crée les analyseurs activés dans la configuration. Retourne (analyseurs, avertissements)."""
    from .archives import AnalyseurArchives
    from .clamav import AnalyseurClamAV
    from .office import AnalyseurOffice
    from .pdf import AnalyseurPDF
    from .pe import AnalyseurPE
    from .typefichier import AnalyseurType
    from .yara_regles import AnalyseurYara

    disponibles = {"type": AnalyseurType, "pdf": AnalyseurPDF, "office": AnalyseurOffice, "pe": AnalyseurPE,
                   "archives": AnalyseurArchives}
    analyseurs, avert = [], []
    for nom in config.analyseurs:
        if nom not in disponibles:
            avert.append(f"analyseur inconnu ignoré : {nom}")
            continue
        try:
            analyseurs.append(disponibles[nom]())
        except ImportError as e:
            avert.append(f"analyseur {nom} désactivé : bibliothèque manquante ({e.name})")
    if config.yara_dossier:
        a, msg = AnalyseurYara.depuis_dossier(config.yara_dossier)
        if a:
            analyseurs.append(a)
        if msg:
            avert.append(msg)
    if config.clamav:
        analyseurs.append(AnalyseurClamAV(config.clamav))
    return analyseurs, avert
