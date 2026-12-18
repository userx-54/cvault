"""Jeu de démonstration : des « CV » tels qu'un candidat pourrait en déposer.

Chaque fichier reproduit la FORME d'une vraie attaque par fichier, mais reste inoffensif :
- le JavaScript des PDF ne fait qu'afficher une boîte de message ;
- aucun fichier n'est un vrai programme (pas d'en-tête MZ, même ceux nommés .exe) ;
- la « bombe ZIP » ne contient que des zéros ;
- pas de fichier EICAR (il n'est jamais écrit sur le disque).

Les mots-clés sont assemblés en morceaux pour que ce fichier source ne soit pas
lui-même signalé quand on analyse le code du projet.
"""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

from .samples import MARQUEUR_SIG02

ENTETE = b"%" + b"PDF-1.4\n"
JS = b"/Java" + b"Script"
OUVERTURE = b"/Open" + b"Action"
PDF_SAIN = (ENTETE + b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Count 0>>endobj\n%%EOF\n")
PDF_PIEGE = (ENTETE + b"1 0 obj<</Type/Catalog" + OUVERTURE + b" 2 0 R>>endobj\n"
             b"2 0 obj<</S" + JS + b"/J" + b"S(app.alert('Demo CVault : script inoffensif'))>>endobj\n%%EOF\n")
PDF_MASQUE = PDF_PIEGE.replace(JS, b"/J#61va" + b"Script")
COMMANDE = b"cmd.exe" + b" /c "
RTLO = "‮"


def _zip(membres) -> bytes:
    t = io.BytesIO()
    with zipfile.ZipFile(t, "w", zipfile.ZIP_DEFLATED) as z:
        for nom, data in membres:
            z.writestr(nom, data)
    return t.getvalue()


def fichiers_demo() -> list[tuple[str, bytes, str, str]]:
    """(nom, contenu, verdict attendu, ce que le fichier montre)."""
    lettre = "Madame, Monsieur,\nVeuillez trouver ci-joint mon CV.\nCordialement.\n".encode("utf-8")
    return [
        ("01_cv_sain.pdf", PDF_SAIN, "SAIN", "un vrai CV au format PDF, sans rien de dangereux"),
        ("02_lettre_motivation.txt", lettre, "SAIN", "un texte normal"),
        ("03_cv_piege.pdf", PDF_PIEGE, "MALVEILLANT",
         "PDF qui lance du JavaScript dès l'ouverture (OpenAction + JavaScript)"),
        ("04_cv_masque.pdf", PDF_MASQUE, "MALVEILLANT",
         "même attaque, mot-clé masqué avec des codes #xx pour tromper les filtres"),
        ("05_photo_identite.jpg", PDF_PIEGE, "MALVEILLANT",
         "le PDF piégé n°03 renommé en photo : l'extension ment ; même contenu = une seule copie en quarantaine"),
        ("06_diplome.pdf.exe", b"Diplome de licence - copie numerisee.\n", "SUSPECT", "double extension : Windows affiche « diplome.pdf »"),
        (f"07_cv{RTLO}fdp.exe", b"Curriculum vitae - Sara.\n", "MALVEILLANT",
         "caractère RTLO : Windows affiche « 07_cvexe.pdf » alors que c'est un .exe"),
        ("08_notes_candidat.txt", b"Notes pour l'entretien.\nOutil utilise : " + COMMANDE + b"dir\n", "SUSPECT",
         "commande système connue : simple indice, à revoir par un humain"),
        ("09_dossier_candidature.zip", _zip([("lisez-moi.txt", lettre), ("pieces/facture.txt", MARQUEUR_SIG02)]),
         "MALVEILLANT", "archive dont un fichier, dans un sous-dossier, contient un motif connu"),
        ("10_archive_imbriquee.zip", _zip([("niveau2.zip", _zip([("cv.pdf", PDF_PIEGE)]))]), "MALVEILLANT",
         "PDF piégé caché dans une archive, elle-même dans une archive"),
        ("11_bombe.zip", _zip([("zeros.bin", bytes(50 * 1024 * 1024))]), "SUSPECT",
         "bombe ZIP : quelques Ko qui deviennent 50 Mo ; elle n'est jamais décompressée"),
        ("12_zip_slip.zip", _zip([("../../Windows/System32/x.txt", lettre)]), "SUSPECT",
         "chemin « ../ » : à l'extraction, écrirait en dehors du dossier prévu"),
    ]


def generer_demo(dest: Path) -> list[tuple[Path, str, str]]:
    dest.mkdir(parents=True, exist_ok=True)
    for ancien in dest.iterdir():                    # on repart d'un dossier propre
        if ancien.is_file() and ancien.name != ".gitkeep":
            ancien.unlink()
    resultat = []
    for nom, contenu, attendu, explication in fichiers_demo():
        chemin = dest / nom
        chemin.write_bytes(contenu)
        os.chmod(chemin, 0o644)
        resultat.append((chemin, attendu, explication))
    return resultat
