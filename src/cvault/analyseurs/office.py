"""Analyse des documents Office (Word, Excel, PowerPoint) : macros VBA.

Utilise oletools (olevba), l'outil de référence des analystes : il EXTRAIT le code
des macros et l'analyse comme du texte, sans jamais l'exécuter.

OFF-01  macro VBA présente                    OFF-04  adresse réseau ou fichier dans la macro
OFF-02  macro lancée automatiquement          OFF-05  macro obfusquée (chaînes encodées)
OFF-03  instructions dangereuses              OFF-06  chaîne d'attaque : lancement automatique
        (Shell, CreateObject, PowerShell...)          + instructions dangereuses
"""

from __future__ import annotations

import io
import zipfile

from ..scoring import Detection
from . import Analyseur

OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
OBFUSCATION = {"Hex String", "Base64 String", "Dridex string", "VBA string"}


def classer(resultats) -> list[Detection]:
    """Transforme les résultats d'olevba (type, mot-clé, description) en détections."""
    par_type: dict[str, list[str]] = {}
    for t in resultats:
        par_type.setdefault(t[0], [])
        if t[1] not in par_type[t[0]]:
            par_type[t[0]].append(str(t[1]))
    d = []
    auto, susp = par_type.get("AutoExec", []), par_type.get("Suspicious", [])
    if auto:
        d.append(Detection("OFF-02", "Macro lancée automatiquement", 50, ", ".join(auto[:8]),
                           "moyenne", "heuristique", "office-auto"))
    if susp:
        d.append(Detection("OFF-03", "Instructions dangereuses dans la macro", 60, ", ".join(susp[:8]),
                           "moyenne", "heuristique", "office-suspect"))
    if par_type.get("IOC"):
        d.append(Detection("OFF-04", "Adresse réseau ou fichier dans la macro", 40, ", ".join(par_type["IOC"][:5]),
                           "faible", "heuristique", "office-ioc"))
    obf = [k for t in OBFUSCATION for k in par_type.get(t, [])]
    if obf:
        d.append(Detection("OFF-05", "Macro obfusquée", 50, f"{len(obf)} chaîne(s) encodée(s)",
                           "moyenne", "heuristique", "office-obf"))
    if auto and susp:
        d.append(Detection("OFF-06", "Chaîne d'attaque macro", 90,
                           f"lancement automatique ({auto[0]}) + instructions dangereuses ({', '.join(susp[:3])})",
                           "forte", "heuristique", "office-chaine"))
    return d


def analyser_code_vba(code: str) -> list[Detection]:
    """Analyse du code VBA déjà extrait (utilisé aussi par les tests)."""
    from oletools.olevba import VBA_Scanner
    return classer(VBA_Scanner(code).scan(include_decoded_strings=False))


def est_ooxml_avec_macro(contenu: bytes) -> bool:
    if contenu[:4] != b"PK\x03\x04":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(contenu)) as z:
            return any(n.lower().endswith("vbaproject.bin") for n in z.namelist())
    except zipfile.BadZipFile:
        return False


class AnalyseurOffice(Analyseur):
    nom = "office"

    def __init__(self):
        import oletools.olevba  # noqa: F401  (ImportError -> analyseur désactivé)

    def detecter(self, contenu, empreinte, nom, moteur, profondeur):
        ooxml_macro = est_ooxml_avec_macro(contenu)
        if not (contenu.startswith(OLE) or ooxml_macro):
            return []
        from oletools.olevba import VBA_Parser
        d, avert = [], []
        try:
            vp = VBA_Parser(nom or "document", data=contenu)
            try:
                if vp.detect_vba_macros():
                    d.append(Detection("OFF-01", "Macro VBA présente", 30, "le document contient du code VBA",
                                       "moyenne", "heuristique", "office-macro"))
                    d += classer(vp.analyze_macros())
            finally:
                vp.close()
        except Exception as e:
            avert.append(f"macros non vérifiées ({type(e).__name__})")
        if ooxml_macro and not any(x.id == "OFF-01" for x in d):
            # oletools n'a pas pu lire le projet : on garde l'indice structurel
            d.append(Detection("OFF-01", "Macro VBA présente", 30, "vbaProject.bin dans le document",
                                   "moyenne", "heuristique", "office-macro"))
        return d, avert
