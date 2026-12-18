"""Tableau de classement : CSV (pour un tableur) et JSON (pour un programme)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .scanner import ERREUR, MALVEILLANT, SAIN, SUSPECT, Resultat

ORDRE = {MALVEILLANT: 0, SUSPECT: 1, ERREUR: 2, SAIN: 3}
COLONNES = ["rang", "fichier", "verdict", "score", "regles", "sha256", "taille", "erreur"]


def classer(resultats: list[Resultat]) -> list[Resultat]:
    """Les plus dangereux d'abord : verdict, puis score décroissant, puis nom."""
    return sorted(resultats, key=lambda r: (ORDRE[r.verdict], -r.score, r.fichier))


def lignes(resultats: list[Resultat]) -> list[dict]:
    return [{"rang": i, "fichier": r.fichier, "verdict": r.verdict, "score": r.score,
             "regles": " ".join(r.regles) or "-", "sha256": r.sha256, "taille": r.taille, "erreur": r.erreur}
            for i, r in enumerate(classer(resultats), start=1)]


def ecrire_csv(resultats: list[Resultat], chemin: Path) -> Path:
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    with open(chemin, "w", newline="", encoding="utf-8-sig") as f:   # utf-8-sig : accents corrects dans Excel
        w = csv.DictWriter(f, fieldnames=COLONNES, delimiter=";")
        w.writeheader()
        w.writerows(lignes(resultats))
    return chemin


def ecrire_json(rapport: dict, chemin: Path) -> Path:
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_text(json.dumps(rapport, indent=2, ensure_ascii=False), encoding="utf-8")
    return chemin
