"""Moteur de détection : règles + analyseurs spécialisés, score, verdict.

Verdicts :
  MALVEILLANT  signature certaine, ou score >= seuil_malveillant   (à bloquer)
  SUSPECT      seuil_suspect <= score < seuil_malveillant           (revue humaine)
  SAIN         score < seuil_suspect

Le contenu est analysé EN MÉMOIRE ou lu en binaire : il n'est jamais exécuté.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from .config import Config
from .hashing import IGNORED, sha256_bytes
from .rules import Regle, charger_regles
from .scoring import Detection, evaluer
from .typefichier import identifier

SAIN, SUSPECT, MALVEILLANT, ERREUR = "SAIN", "SUSPECT", "MALVEILLANT", "ERREUR"


@dataclass
class Resultat:
    fichier: str
    taille: int
    sha256: str
    type_reel: str = ""
    detections: list[Detection] = field(default_factory=list)
    score: int = 0
    verdict: str = SAIN
    decisif: bool = False
    liste_blanche: bool = False
    explication: list[dict] = field(default_factory=list)
    avertissements: list[str] = field(default_factory=list)
    erreur: str = ""
    chemin: str = field(default="", repr=False)
    duree_ms: float = field(default=0.0, repr=False)

    @property
    def regles(self) -> list[str]:
        return [d.id for d in self.detections]

    @property
    def signale(self) -> bool:
        return self.verdict in (SUSPECT, MALVEILLANT)

    def to_dict(self) -> dict:
        d = {"fichier": self.fichier, "taille": self.taille, "sha256": self.sha256, "type_reel": self.type_reel,
             "verdict": self.verdict, "score": self.score, "decisif": self.decisif,
             "detections": [{"id": x.id, "nom": x.nom, "score": x.score, "confiance": x.confiance,
                             "categorie": x.categorie, "famille": x.famille, "detail": x.detail}
                            for x in self.detections],
             "explication": self.explication}
        if self.liste_blanche:
            d["liste_blanche"] = True
        if self.avertissements:
            d["avertissements"] = self.avertissements
        if self.erreur:
            d["erreur"] = self.erreur
        return d


def charger_liste_blanche(chemin: Path | None) -> set[str]:
    if not chemin or not Path(chemin).exists():
        return set()
    return {l.strip().lower() for l in Path(chemin).read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.startswith("#")}


class MoteurDetection:
    def __init__(self, regles: list[Regle], config: Config | None = None, analyseurs: list | None = None,
                 liste_blanche: set[str] | None = None):
        self.regles = regles
        self.config = config or Config()
        self.analyseurs = analyseurs or []
        self.liste_blanche = liste_blanche or set()
        self.avertissements: list[str] = []
        self._chemin_lb: Path | None = None      # liste blanche relue quand le fichier change
        self._version_lb: tuple | None = None

    @classmethod
    def depuis_config(cls, config: Config) -> "MoteurDetection":
        from .analyseurs import construire_analyseurs
        analyseurs, avert = construire_analyseurs(config)
        m = cls(charger_regles(config.regles), config, analyseurs)
        m.avertissements = avert
        m._chemin_lb = Path(config.liste_blanche) if config.liste_blanche else None
        m._actualiser_liste_blanche()
        return m

    def _actualiser_liste_blanche(self) -> None:
        """Relit la liste blanche si elle a changé : une libération depuis le tableau de bord
        s'applique tout de suite, sans redémarrer l'API."""
        if self._chemin_lb is None:
            return
        try:
            s = self._chemin_lb.stat()
            version = (s.st_mtime_ns, s.st_size)
        except FileNotFoundError:
            version = None
        except OSError:
            return
        if version != self._version_lb:
            self.liste_blanche = charger_liste_blanche(self._chemin_lb)
            self._version_lb = version

    def verdict(self, score: int, decisif: bool = False) -> str:
        if decisif or score >= self.config.seuil_malveillant:
            return MALVEILLANT
        if score >= self.config.seuil_suspect:
            return SUSPECT
        return SAIN

    def detecter(self, contenu: bytes, empreinte: str, nom: str, profondeur: int = 0) -> tuple[list[Detection], list[str]]:
        detections, avert = [], []
        for r in self.regles:
            detections += r.detecter(contenu, empreinte, nom)
        for a in self.analyseurs:
            try:
                trouve = a.detecter(contenu, empreinte, nom, self, profondeur)
                if isinstance(trouve, tuple):       # (détections, avertissements) : analyse partielle
                    avert += trouve[1]
                    trouve = trouve[0]
                detections += trouve
            except Exception as e:                  # un analyseur en échec ne doit pas bloquer l'analyse
                avert.append(f"analyseur {a.nom} : {type(e).__name__} : {e}")
        return detections, avert

    def analyser_contenu(self, contenu: bytes, nom: str = "", profondeur: int = 0) -> Resultat:
        """Analyse des octets en mémoire (aucun fichier écrit, aucune exécution)."""
        debut = time.perf_counter()
        if profondeur == 0:
            self._actualiser_liste_blanche()
        empreinte = sha256_bytes(contenu)
        detections, avert = self.detecter(contenu, empreinte, nom, profondeur)
        blanc = empreinte in self.liste_blanche
        ev = evaluer(detections, liste_blanche=blanc)
        trouve = identifier(contenu)
        r = Resultat(nom, len(contenu), empreinte, trouve[1] if trouve else "", detections, ev.score,
                     self.verdict(ev.score, ev.decisif), ev.decisif, ev.liste_blanche, ev.contributions, avert)
        r.duree_ms = round((time.perf_counter() - debut) * 1000, 2)
        return r

    def analyser_fichier(self, chemin: Path, nom_affiche: str | None = None) -> Resultat:
        nom = nom_affiche or chemin.name
        try:
            taille = chemin.stat().st_size
            if taille > self.config.taille_max:
                return Resultat(nom, taille, "", verdict=ERREUR,
                                erreur=f"fichier trop volumineux ({taille} octets > {self.config.taille_max})")
            with open(chemin, "rb") as f:          # lecture seule, binaire
                contenu = f.read()
        except OSError as e:
            return Resultat(nom, 0, "", verdict=ERREUR, erreur=f"lecture impossible : {e.strerror or e}")
        r = self.analyser_contenu(contenu, nom)
        r.chemin = str(chemin)
        return r

    def lister(self, racine: Path) -> Iterator[tuple[Path, str]]:
        if racine.is_file():
            yield racine, racine.name
            return
        for dossier, sous_dossiers, fichiers in os.walk(racine, followlinks=self.config.suivre_liens):
            sous_dossiers[:] = sorted(d for d in sous_dossiers if d not in self.config.ignorer)
            for f in sorted(fichiers):
                p = Path(dossier) / f
                if f in IGNORED or f.startswith("."):
                    continue
                if p.is_symlink() and not self.config.suivre_liens:
                    continue
                yield p, p.relative_to(racine).as_posix()

    def analyser_chemins(self, chemins: list[Path]) -> list[Resultat]:
        resultats = []
        for racine in chemins:
            if not racine.exists():
                resultats.append(Resultat(str(racine), 0, "", verdict=ERREUR, erreur="chemin introuvable"))
                continue
            resultats += [self.analyser_fichier(p, nom) for p, nom in self.lister(racine)]
        return resultats
