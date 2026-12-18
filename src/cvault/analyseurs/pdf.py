"""Analyse des PDF : recherche des mots-clés dangereux (méthode de l'outil pdfid).

Le PDF n'est pas affiché ni interprété : on cherche ses « noms » (/JavaScript,
/OpenAction...) dans les octets bruts ET dans les flux compressés (FlateDecode),
après avoir décodé les noms masqués (/J#61vaScript = /JavaScript).

PDF-01  JavaScript intégré                          PDF-05  contenu Flash / formulaire XFA
PDF-02  action automatique à l'ouverture            PDF-06  chaîne d'attaque : action auto + JavaScript/lancement
PDF-03  lancement d'un programme (/Launch)          PDF-07  mot-clé masqué (obfuscation)
PDF-04  fichier intégré
"""

from __future__ import annotations

import re
import zlib

from ..scoring import Detection
from . import Analyseur

NOM_PDF = re.compile(rb"/([A-Za-z0-9#]{2,40})")
FLUX = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
MAX_FLUX, MAX_DECOMPRESSE = 2000, 50 * 1024 * 1024

MOTS = {   # nom -> (id, libellé, gravité, confiance, famille)
    "JavaScript": ("PDF-01", "JavaScript intégré", 60, "moyenne", "pdf-script"),
    "JS": ("PDF-01", "JavaScript intégré", 60, "moyenne", "pdf-script"),
    "OpenAction": ("PDF-02", "Action automatique à l'ouverture", 40, "faible", "pdf-auto"),
    "AA": ("PDF-02", "Action automatique à l'ouverture", 40, "faible", "pdf-auto"),
    "Launch": ("PDF-03", "Lancement d'un programme", 85, "forte", "pdf-launch"),
    "EmbeddedFile": ("PDF-04", "Fichier intégré", 40, "faible", "pdf-embarque"),
    "RichMedia": ("PDF-05", "Contenu Flash ou multimédia", 50, "faible", "pdf-media"),
    "XFA": ("PDF-05", "Formulaire XFA", 50, "faible", "pdf-media"),
}


def decoder_nom(brut: bytes) -> tuple[str, bool]:
    """/J#61vaScript -> ('JavaScript', True). Le booléen indique un masquage."""
    masque = b"#" in brut
    texte = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), brut)
    return texte.decode("latin-1"), masque


def noms_pdf(contenu: bytes) -> dict[str, dict]:
    """Compte les mots-clés trouvés (texte brut + flux décompressés)."""
    morceaux = [contenu]
    total = 0
    for i, m in enumerate(FLUX.finditer(contenu)):
        if i >= MAX_FLUX or total > MAX_DECOMPRESSE:
            break
        try:
            d = zlib.decompressobj().decompress(m.group(1), MAX_DECOMPRESSE - total)   # décompression bornée
        except zlib.error:
            continue
        total += len(d)
        morceaux.append(d)
    trouves: dict[str, dict] = {}
    for bloc in morceaux:
        for m in NOM_PDF.finditer(bloc):
            nom, masque = decoder_nom(m.group(1))
            if nom in MOTS:
                info = trouves.setdefault(nom, {"nombre": 0, "masque": False})
                info["nombre"] += 1
                info["masque"] |= masque
    return trouves


class AnalyseurPDF(Analyseur):
    nom = "pdf"

    def detecter(self, contenu, empreinte, nom, moteur, profondeur):
        if b"%PDF" not in contenu[:1024]:
            return []
        trouves = noms_pdf(contenu)
        d, vus = [], set()
        for mot, info in trouves.items():
            id_, libelle, score, conf, famille = MOTS[mot]
            d.append(Detection(id_, libelle, score, f"/{mot} x{info['nombre']}", conf, "heuristique", famille))
            vus.add(id_)
        masques = [f"/{m}" for m, i in trouves.items() if i["masque"]]
        if masques:
            d.append(Detection("PDF-07", "Mot-clé PDF masqué", 70, f"{', '.join(masques)} écrit avec des codes #xx",
                               "forte", "heuristique", "pdf-masque"))
        if "PDF-02" in vus and ({"PDF-01", "PDF-03"} & vus):
            d.append(Detection("PDF-06", "Chaîne d'attaque PDF", 90,
                               "action automatique à l'ouverture + JavaScript ou lancement de programme",
                               "forte", "heuristique", "pdf-chaine"))
        return d
