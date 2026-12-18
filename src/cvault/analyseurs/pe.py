"""Analyse statique des exécutables Windows (format PE) avec pefile.

Le programme n'est jamais lancé : on lit son en-tête, ses sections et la liste des
fonctions Windows qu'il importe.

PE-01  programme exécutable (inhabituel dans un dépôt de documents)
PE-02  pas de signature numérique
PE-03  compressé par un « packer » (UPX, MPRESS...) : cache le vrai code
PE-04  section à très forte entropie (code chiffré ou compressé)
PE-05  fonctions d'injection dans un autre processus
PE-06  fonctions de téléchargement
PE-07  fonctions d'espionnage du clavier
PE-08  en-tête exécutable invalide
"""

from __future__ import annotations

from ..scoring import Detection
from . import Analyseur

SECTIONS_PACKER = {"upx0", "upx1", "upx2", ".aspack", ".adata", "mpress1", "mpress2", ".petite",
                   ".nsp0", ".nsp1", ".nsp2", "themida", ".themida", "pec2", ".packed", ".enigma1", ".vmp0", ".vmp1"}
INJECTION = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}
TELECHARGEMENT = {"URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW"}
CLAVIER = ({"SetWindowsHookExA", "SetWindowsHookExW"}, {"GetAsyncKeyState", "GetKeyState"})


def detections_imports(imports: set[str]) -> list[Detection]:
    d = []
    if INJECTION <= imports:
        d.append(Detection("PE-05", "Injection dans un autre processus", 85, ", ".join(sorted(INJECTION)),
                           "forte", "heuristique", "pe-injection"))
    if imports & TELECHARGEMENT:
        d.append(Detection("PE-06", "Téléchargement de fichiers", 50, ", ".join(sorted(imports & TELECHARGEMENT)),
                           "moyenne", "heuristique", "pe-reseau"))
    if imports & CLAVIER[0] and imports & CLAVIER[1]:
        d.append(Detection("PE-07", "Espionnage du clavier", 70,
                           ", ".join(sorted(imports & (CLAVIER[0] | CLAVIER[1]))), "moyenne", "heuristique", "pe-espion"))
    return d


class AnalyseurPE(Analyseur):
    nom = "pe"

    def __init__(self):
        import pefile  # noqa: F401  (ImportError -> analyseur désactivé)

    def detecter(self, contenu, empreinte, nom, moteur, profondeur):
        if not contenu.startswith(b"MZ"):
            return []
        import pefile
        try:
            pe = pefile.PE(data=contenu, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                                   pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]])
        except pefile.PEFormatError as e:
            return [Detection("PE-08", "En-tête exécutable invalide", 40, str(e)[:120], "faible", "anomalie", "pe-invalide")]
        try:
            d = [Detection("PE-01", "Programme exécutable Windows", 30,
                           f"{len(pe.sections)} section(s), machine 0x{pe.FILE_HEADER.Machine:x}",
                           "moyenne", "anomalie", "pe-executable")]
            secu = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            if secu.VirtualAddress == 0 or secu.Size == 0:
                d.append(Detection("PE-02", "Exécutable non signé", 30, "aucune signature Authenticode",
                                   "faible", "anomalie", "pe-signature"))
            noms = [s.Name.rstrip(b"\x00").decode("latin-1") for s in pe.sections]
            packers = [n for n in noms if n.lower() in SECTIONS_PACKER]
            if packers:
                d.append(Detection("PE-03", "Exécutable compressé (packer)", 60, f"sections {', '.join(packers)}",
                                   "moyenne", "heuristique", "pe-packer"))
            fortes = [f"{n} ({s.get_entropy():.2f})" for n, s in zip(noms, pe.sections)
                      if s.SizeOfRawData > 1024 and s.get_entropy() > 7.2]
            if fortes:
                d.append(Detection("PE-04", "Section chiffrée ou compressée", 40, ", ".join(fortes),
                                   "faible", "heuristique", "pe-packer"))
            imports = {imp.name.decode("latin-1") for entree in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
                       for imp in entree.imports if imp.name}
            return d + detections_imports(imports)
        finally:
            pe.close()
