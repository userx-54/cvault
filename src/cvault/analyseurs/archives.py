"""Analyse des archives ZIP (et des documents Office récents, qui sont des ZIP).

Chaque fichier de l'archive est lu EN MÉMOIRE et repassé dans le moteur complet
(règles + analyseurs) : un malware dans un ZIP reste un malware. Rien n'est extrait
sur le disque.

ARC-01  archive dangereuse : « zip bomb » (taille ou taux de compression anormal),
        trop de fichiers, imbrication trop profonde
ARC-02  chemin piégé (« ../ », chemin absolu) : attaque « zip slip »
ARC-03  fichier chiffré par mot de passe : contenu impossible à analyser
"""

from __future__ import annotations

import io
import re
import zipfile
import zlib
from pathlib import PurePosixPath

from ..scoring import Detection
from . import Analyseur

MAX_MEMBRES = 1000
MAX_TAILLE_MEMBRE = 25 * 1024 * 1024
MAX_TOTAL = 100 * 1024 * 1024
MAX_RATIO = 100
PROFONDEUR_MAX = 3


def est_zip(contenu: bytes) -> bool:
    return contenu[:4] in (b"PK\x03\x04", b"PK\x05\x06") and zipfile.is_zipfile(io.BytesIO(contenu))


def chemin_piege(nom: str) -> bool:
    n = nom.replace("\\", "/")
    return n.startswith("/") or bool(re.match(r"^[A-Za-z]:", n)) or ".." in PurePosixPath(n).parts


def bombe(detail: str) -> Detection:
    return Detection("ARC-01", "Archive dangereuse (zip bomb / limites)", 75, detail, "forte", "anomalie", "archive-bombe")


class AnalyseurArchives(Analyseur):
    nom = "archives"

    def detecter(self, contenu, empreinte, nom, moteur, profondeur):
        if not est_zip(contenu):
            return []
        if profondeur >= PROFONDEUR_MAX:
            return [bombe(f"archive imbriquée au-delà de {PROFONDEUR_MAX} niveaux : non analysée")]
        try:
            zf = zipfile.ZipFile(io.BytesIO(contenu))
            infos = [i for i in zf.infolist() if not i.is_dir()]
        except (zipfile.BadZipFile, zlib.error, ValueError) as e:
            return [], [f"archive illisible : {type(e).__name__}"]
        d: list[Detection] = []
        avert: list[str] = []
        if len(infos) > MAX_MEMBRES:
            d.append(bombe(f"{len(infos)} fichiers (maximum {MAX_MEMBRES}) : seuls les premiers sont analysés"))
            infos = infos[:MAX_MEMBRES]
        total = 0
        for info in infos:
            membre = info.filename
            if chemin_piege(membre):
                d.append(Detection("ARC-02", "Chemin piégé dans l'archive (zip slip)", 75, membre,
                                   "forte", "anomalie", "archive-chemin"))
            if info.flag_bits & 0x1:
                # Confiance relevée de « moyenne » à « forte » après l'évaluation de précision.
                # Une archive protégée par mot de passe empêche toute analyse : c'est une technique
                # classique pour passer les antivirus, et un candidat n'a aucune raison d'en envoyer.
                d.append(Detection("ARC-03", "Fichier chiffré dans l'archive", 50, f"{membre} : non analysable",
                                   "forte", "anomalie", "archive-chiffree"))
                continue
            ratio = info.file_size / max(info.compress_size, 1)
            if info.file_size > MAX_TAILLE_MEMBRE or ratio > MAX_RATIO or total + info.file_size > MAX_TOTAL:
                d.append(bombe(f"{membre} : {info.file_size} octets annoncés, taux {ratio:.0f}:1, non décompressé"))
                continue
            try:
                with zf.open(info) as f:
                    data = f.read(MAX_TAILLE_MEMBRE + 1)      # lecture bornée, même si l'en-tête ment
            except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError, EOFError) as e:
                avert.append(f"dans {membre} : lecture impossible ({type(e).__name__})")
                continue
            if len(data) > MAX_TAILLE_MEMBRE:
                d.append(bombe(f"{membre} : taille réelle supérieure à l'en-tête"))
                continue
            total += len(data)
            nom_membre = PurePosixPath(membre.replace("\\", "/")).name
            sous = moteur.analyser_contenu(data, nom_membre, profondeur + 1)
            avert += [f"dans {membre} : {a}" for a in sous.avertissements]
            for x in sous.detections:                         # les détections remontent avec leur contexte
                d.append(Detection(x.id, x.nom, x.score, f"dans {membre} : {x.detail}", x.confiance,
                                   x.categorie, x.famille))
        return d, avert
