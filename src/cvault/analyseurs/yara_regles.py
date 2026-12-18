"""Règles YARA : nos propres règles + les règles publiques de la communauté (YARA-Forge).

Tous les fichiers .yar / .yara du dossier rules/yara/ sont compilés au démarrage.
`python -m cvault update --yara` télécharge le paquet « core » de YARA-Forge
(plusieurs milliers de règles de chercheurs, sélectionnées pour leur faible taux de
fausses alertes).

YARA:<règle>  la règle a reconnu le contenu. Gravité = métadonnée « score » de la
              règle (fournie par YARA-Forge), 70 par défaut. YARA est une signature,
              mais jamais « certaine » : une règle peut se tromper.
"""

from __future__ import annotations

from pathlib import Path

from ..scoring import Detection
from . import Analyseur


def confiance_depuis_score(score: int) -> str:
    return "forte" if score >= 80 else "moyenne" if score >= 60 else "faible"


class AnalyseurYara(Analyseur):
    nom = "yara"

    def __init__(self, regles, fichiers: list[Path]):
        self.regles, self.fichiers = regles, fichiers

    @classmethod
    def depuis_dossier(cls, dossier) -> tuple["AnalyseurYara | None", str | None]:
        dossier = Path(dossier)
        fichiers = sorted(list(dossier.glob("*.yar")) + list(dossier.glob("*.yara"))) if dossier.exists() else []
        if not fichiers:
            return None, None
        try:
            import yara
        except ImportError:
            return None, "YARA désactivé : module yara-python non installé"
        try:
            regles = yara.compile(filepaths={f.stem: str(f) for f in fichiers})
        except yara.Error as e:
            return None, f"YARA désactivé : erreur de compilation ({e})"
        return cls(regles, fichiers), None

    def detecter(self, contenu, empreinte, nom, moteur, profondeur):
        d = []
        for m in self.regles.match(data=contenu, timeout=60):
            try:
                score = max(1, min(100, int(m.meta.get("score", 70))))
            except (TypeError, ValueError):
                score = 70
            description = str(m.meta.get("description", m.rule))[:150]
            d.append(Detection(f"YARA:{m.rule}", description, score, f"règle {m.namespace}/{m.rule}",
                               confiance_depuis_score(score), "signature", f"yara:{m.rule}"))
        return d
