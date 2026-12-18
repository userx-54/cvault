"""Analyse du type réel, du nom et de l'entropie (tous les fichiers).

EXT-01  extension trompeuse : le contenu réel ne correspond pas à l'extension
        (ex. cv.pdf qui est en réalité un exécutable)
NOM-01  double extension (facture.pdf.exe)
NOM-02  caractère d'inversion RTLO dans le nom (fait apparaître « cv_exe.pdf » au lieu de « cv_fdp.exe »)
ENT-01  contenu très aléatoire (chiffré ou compressé) sans format connu
"""

from __future__ import annotations

import math
import re
from collections import Counter

from ..scoring import Detection
from ..typefichier import FAMILLES_COMPRESSEES, extension_trompeuse, identifier
from . import Analyseur

DOUBLE_EXTENSION = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|odt|rtf|txt|jpe?g|png|gif|zip|rar|mp3|mp4)\s*\."
    r"(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|ps1|hta|lnk|msi|jar|cpl)$", re.IGNORECASE)
RTLO = "‮"


def entropie(contenu: bytes) -> float:
    """Entropie de Shannon en bits par octet (0 = uniforme, 8 = aléatoire)."""
    if not contenu:
        return 0.0
    n = len(contenu)
    return -sum(c / n * math.log2(c / n) for c in Counter(contenu).values())


class AnalyseurType(Analyseur):
    nom = "type"
    SEUIL_ENTROPIE = 7.8
    TAILLE_MIN_ENTROPIE = 1024

    def detecter(self, contenu, empreinte, nom, moteur, profondeur):
        d = []
        trouve = identifier(contenu)
        if nom:
            explication = extension_trompeuse(contenu, nom)
            if explication:
                grave = trouve and trouve[0] in ("executable", "script")
                d.append(Detection("EXT-01", "Extension trompeuse", 85 if grave else 50, explication,
                                   "forte" if grave else "moyenne", "anomalie", "deguisement"))
            if DOUBLE_EXTENSION.search(nom):
                d.append(Detection("NOM-01", "Double extension", 70, f"nom « {nom.replace(RTLO, '<RTLO>')} »", "forte", "anomalie", "nom"))
            if RTLO in nom:
                d.append(Detection("NOM-02", "Caractère d'inversion (RTLO) dans le nom", 80,
                                   "le nom affiché est inversé pour cacher la vraie extension", "forte", "anomalie", "nom"))
        if len(contenu) >= self.TAILLE_MIN_ENTROPIE and not (trouve and trouve[0] in FAMILLES_COMPRESSEES):
            e = entropie(contenu)
            if e >= self.SEUIL_ENTROPIE:
                d.append(Detection("ENT-01", "Contenu chiffré ou compressé", 60,
                                   f"entropie {e:.2f} bits/octet sans format reconnu", "faible", "anomalie", "entropie"))
        return d
