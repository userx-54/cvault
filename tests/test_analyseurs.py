"""Tests des analyseurs spécialisés et des sources réelles.

Tous les fichiers « piégés » sont fabriqués ici et totalement inoffensifs
(JavaScript qui ne fait rien, code VBA jamais exécuté, EICAR en mémoire).
"""

import glob
import io
import os
import socket
import struct
import threading
import zipfile
import zlib
from pathlib import Path

import pytest

from cvault.analyseurs.archives import AnalyseurArchives
from cvault.analyseurs.clamav import AnalyseurClamAV
from cvault.analyseurs.office import analyser_code_vba
from cvault.analyseurs.pdf import decoder_nom
from cvault.analyseurs.typefichier import AnalyseurType
from cvault.analyseurs.yara_regles import AnalyseurYara
from cvault.config import Config
from cvault.importer import importer
from cvault.rules import charger_regles
from cvault.scanner import MALVEILLANT, SAIN, SUSPECT, MoteurDetection
from cvault.scoring import evaluer

ROOT = Path(__file__).resolve().parents[1]
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-" + b"ANTIVIRUS-TEST-FILE!$H+H*"
MARQUEUR = b"CVAULT-MARQUEUR" + b"-SUSPECT"
try:    # setuptools fournit de vrais petits programmes Windows, sains, utiles pour les faux positifs
    import setuptools
    EXE = sorted(glob.glob(os.path.join(os.path.dirname(setuptools.__file__), "cli-64.exe")))
except ImportError:
    EXE = []
avec_exe = pytest.mark.skipif(not EXE, reason="exécutable de test (setuptools/cli-64.exe) indisponible")


@pytest.fixture(scope="module")
def moteur():
    cfg = Config(regles=ROOT / "rules" / "signatures.json", yara_dossier=ROOT / "rules" / "yara")
    return MoteurDetection.depuis_config(cfg)


def zipper(membres, chiffre=False):
    t = io.BytesIO()
    with zipfile.ZipFile(t, "w", zipfile.ZIP_DEFLATED) as z:
        for nom, data in membres:
            z.writestr(nom, data)
    data = bytearray(t.getvalue())
    if chiffre:                                   # bit « chiffré » dans les en-têtes
        for sig, dec in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            data[data.find(sig) + dec] |= 1
    return bytes(data)


def ids(r):
    return set(r.regles)


# --- PDF -------------------------------------------------------------------
PDF_PIEGE = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/OpenAction 2 0 R>>endobj\n"
             b"2 0 obj<</S/JavaScript/JS(app.alert('test CVault'))>>endobj\n%%EOF\n")
PDF_SAIN = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Count 0>>endobj\n%%EOF\n"


def test_pdf_chaine_attaque(moteur):
    r = moteur.analyser_contenu(PDF_PIEGE, "cv.pdf")
    assert {"PDF-01", "PDF-02", "PDF-06"} <= ids(r) and r.verdict == MALVEILLANT


def test_pdf_sain(moteur):
    assert moteur.analyser_contenu(PDF_SAIN, "cv.pdf").verdict == SAIN


def test_pdf_nom_masque(moteur):
    r = moteur.analyser_contenu(PDF_PIEGE.replace(b"/JavaScript", b"/J#61vaScript"), "cv.pdf")
    assert {"PDF-01", "PDF-07"} <= ids(r)
    assert decoder_nom(b"J#61vaScript") == ("JavaScript", True)


def test_pdf_javascript_dans_flux_compresse(moteur):
    flux = zlib.compress(b"<</S/JavaScript/JS(app.alert(1))>>")
    pdf = b"%PDF-1.5\n1 0 obj<</OpenAction 2 0 R>>endobj\n2 0 obj<</Filter/FlateDecode>>stream\n" + flux + b"\nendstream\n%%EOF"
    assert "PDF-01" in ids(moteur.analyser_contenu(pdf, "cv.pdf"))


def test_pdf_launch(moteur):
    r = moteur.analyser_contenu(b"%PDF-1.4\n<</S/Launch/F(cmd.exe)>>\n%%EOF", "f.pdf")
    assert "PDF-03" in ids(r) and r.signale


# --- Office ----------------------------------------------------------------
VBA = '''Sub AutoOpen()
    Set o = CreateObject("WScript.Shell")
    o.Run "powershell -w hidden -c Write-Host test"
End Sub'''


def test_vba_chaine_attaque():
    d = analyser_code_vba(VBA)
    assert {"OFF-02", "OFF-03", "OFF-06"} <= {x.id for x in d}
    assert evaluer(d).score >= 70


def test_vba_inoffensif():
    d = analyser_code_vba('Sub Calcul()\n  x = 1 + 1\nEnd Sub')
    assert evaluer(d).score < 30


def test_docx_sain(moteur):
    docx = zipper([("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w:document>Bonjour</w:document>")])
    assert moteur.analyser_contenu(docx, "cv.docx").verdict == SAIN


def test_docm_projet_vba_detecte(moteur):
    docm = zipper([("[Content_Types].xml", b"<Types/>"), ("word/vbaProject.bin", b"\x00" * 64)])
    assert "OFF-01" in ids(moteur.analyser_contenu(docm, "cv.docm"))


# --- Exécutables -------------------------------------------------------------
@avec_exe
def test_exe_normal_non_signe_reste_sain(moteur):
    r = moteur.analyser_contenu(Path(EXE[0]).read_bytes(), "outil.exe")
    assert {"PE-01", "PE-02"} <= ids(r) and r.verdict == SAIN


@avec_exe
def test_exe_avec_packer_suspect(moteur):
    data = bytearray(Path(EXE[0]).read_bytes())
    pos = data.find(b".text\x00\x00\x00")
    data[pos:pos + 8] = b"UPX0\x00\x00\x00\x00"
    r = moteur.analyser_contenu(bytes(data), "outil.exe")
    assert "PE-03" in ids(r) and r.verdict == SUSPECT


@avec_exe
def test_exe_deguise_en_pdf(moteur):
    r = moteur.analyser_contenu(Path(EXE[0]).read_bytes(), "cv.pdf")
    assert "EXT-01" in ids(r) and r.verdict == MALVEILLANT


def test_imports_injection():
    from cvault.analyseurs.pe import detections_imports
    d = detections_imports({"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "URLDownloadToFileA"})
    assert {"PE-05", "PE-06"} == {x.id for x in d}
    assert detections_imports({"CreateFileW", "ReadFile"}) == []


def test_faux_en_tete_mz(moteur):
    assert "PE-08" in ids(moteur.analyser_contenu(b"MZ" + b"\x00" * 100, "x.exe"))


# --- Type, nom, entropie -----------------------------------------------------
@pytest.mark.parametrize("nom, contenu, attendu", [
    ("photo.jpg", b"%PDF-1.4 faux", "EXT-01"),
    ("facture.pdf.exe", b"texte", "NOM-01"),
    ("cv‮fdp.exe", b"texte", "NOM-02"),
])
def test_type_et_nom(nom, contenu, attendu):
    assert attendu in {d.id for d in AnalyseurType().detecter(contenu, "", nom, None, 0)}


def test_entropie():
    import random
    rng = random.Random(1)
    alea = bytes(rng.randrange(256) for _ in range(4096))
    assert "ENT-01" in {d.id for d in AnalyseurType().detecter(alea, "", "x.bin", None, 0)}
    assert AnalyseurType().detecter(b"texte " * 500, "", "x.txt", None, 0) == []


# --- Archives ----------------------------------------------------------------
def test_archive_contenu_malveillant(moteur):
    r = moteur.analyser_contenu(zipper([("lisez-moi.txt", b"ok"), ("dossier/cv.txt", MARQUEUR)]), "cv.zip")
    assert "SIG-02" in ids(r) and r.verdict == MALVEILLANT
    assert "dans dossier/cv.txt" in next(d.detail for d in r.detections if d.id == "SIG-02")


def test_archive_eicar_decisif(moteur):
    r = moteur.analyser_contenu(zipper([("eicar.com", EICAR)]), "a.zip")
    assert r.decisif and r.score == 100


def test_archive_imbriquee(moteur):
    interne = zipper([("cv.txt", MARQUEUR)])
    assert "SIG-02" in ids(moteur.analyser_contenu(zipper([("interne.zip", interne)]), "a.zip"))


def test_zip_bomb_non_decompressee(moteur):
    r = moteur.analyser_contenu(zipper([("zeros.bin", bytes(30 * 1024 * 1024))]), "a.zip")
    assert "ARC-01" in ids(r) and r.signale


def test_zip_slip(moteur):
    assert "ARC-02" in ids(moteur.analyser_contenu(zipper([("../../etc/x.txt", b"x")]), "a.zip"))


def test_zip_chiffre(moteur):
    assert "ARC-03" in ids(moteur.analyser_contenu(zipper([("secret.txt", b"x")], chiffre=True), "a.zip"))


def test_imbrication_trop_profonde():
    d = AnalyseurArchives().detecter(zipper([("a.txt", b"x")]), "", "a.zip", None, 3)
    assert [x.id for x in d] == ["ARC-01"]


# --- ClamAV (faux serveur clamd qui parle le vrai protocole INSTREAM) --------
@pytest.fixture()
def faux_clamd():
    serveur = socket.socket()
    serveur.bind(("127.0.0.1", 0))
    serveur.listen(5)

    def boucle():
        while True:
            try:
                c, _ = serveur.accept()
            except OSError:
                return
            with c:
                assert c.recv(10) == b"zINSTREAM\0"
                donnees = b""
                while True:
                    n = struct.unpack("!L", c.recv(4))[0]
                    if n == 0:
                        break
                    while n:
                        bloc = c.recv(n)
                        donnees += bloc
                        n -= len(bloc)
                rep = b"stream: Eicar-Test-Signature FOUND\0" if b"EICAR-STANDARD" in donnees else b"stream: OK\0"
                c.sendall(rep)

    threading.Thread(target=boucle, daemon=True).start()
    yield f"tcp://127.0.0.1:{serveur.getsockname()[1]}"
    serveur.close()


def test_clamav_detecte(faux_clamd):
    m = MoteurDetection([], Config(), [AnalyseurClamAV(faux_clamd)])
    r = m.analyser_contenu(EICAR, "eicar.com")
    assert r.regles == ["CLAM-01"] and r.decisif and "Eicar-Test-Signature" in r.detections[0].detail
    assert m.analyser_contenu(b"bonjour", "x.txt").verdict == SAIN


def test_clamav_gros_fichier_par_blocs(faux_clamd):
    gros = b"A" * 300_000 + EICAR
    assert AnalyseurClamAV(faux_clamd).analyser_octets(gros).endswith("FOUND")


def test_clamav_injoignable_ne_bloque_pas():
    m = MoteurDetection([], Config(), [AnalyseurClamAV("tcp://127.0.0.1:1", delai=1)])
    r = m.analyser_contenu(b"bonjour", "x.txt")
    assert r.verdict == SAIN and "injoignable" in r.avertissements[0]


# --- YARA --------------------------------------------------------------------
def test_yara_score_et_confiance(tmp_path):
    pytest.importorskip("yara")
    (tmp_path / "r.yar").write_text('rule Test_CVault { meta: score = 90 description = "test" '
                                    'strings: $a = "motif-yara-cvault" condition: $a }', encoding="utf-8")
    a, msg = AnalyseurYara.depuis_dossier(tmp_path)
    d = a.detecter(b"xx motif-yara-cvault xx", "", "f", None, 0)
    assert msg is None and d[0].id == "YARA:Test_CVault" and (d[0].score, d[0].confiance) == (90, "forte")


def test_yara_dossier_vide_ou_invalide(tmp_path):
    pytest.importorskip("yara")
    assert AnalyseurYara.depuis_dossier(tmp_path / "absent") == (None, None)
    (tmp_path / "x.yar").write_text("rule {", encoding="utf-8")
    a, msg = AnalyseurYara.depuis_dossier(tmp_path)
    assert a is None and "compilation" in msg


def test_yara_projet_famille_archive_modifiee(moteur):
    """La règle YARA du projet reconnaît une archive modifiée que SIG-01 ne reconnaît plus."""
    from cvault.samples import _archive_connue_bin
    data = bytearray(_archive_connue_bin())
    data[-1] ^= 0xFF
    r = moteur.analyser_contenu(bytes(data), "archive.bin")
    assert "SIG-01" not in ids(r) and "YARA:CVault_Famille_Archive" in ids(r) and r.signale


# --- Listes d'empreintes (MalwareBazaar) ------------------------------------
def test_import_et_detection(tmp_path):
    from cvault.hashing import sha256_bytes
    cible = b"faux echantillon pour la liste"
    export = tmp_path / "recent.csv"
    export.write_text('# export\n"2026-12-01", "' + sha256_bytes(cible) + '", "md5"\n', encoding="utf-8")
    (tmp_path / "rules" / "listes").mkdir(parents=True)
    stats = importer(export, tmp_path / "rules" / "listes" / "malwarebazaar.txt")
    (tmp_path / "rules" / "r.json").write_text(
        '{"regles": [{"id": "SIG-01", "type": "sha256", "valeurs": [], "fichiers": ["listes/*.txt"]}]}', encoding="utf-8")
    r = MoteurDetection(charger_regles(tmp_path / "rules" / "r.json")).analyser_contenu(cible, "x")
    assert stats["empreintes"] == 1 and r.decisif


# --- Corpus sain : aucune fausse alerte -------------------------------------
def corpus_sain():
    png = b"\x89PNG\r\n\x1a\n" + zlib.compress(bytes(range(256)) * 40)
    fichiers = [("cv.pdf", PDF_SAIN), ("lettre.txt", "Madame, Monsieur, veuillez trouver mon CV.".encode() * 20),
                ("photo.png", png), ("donnees.csv", b"nom;age\nAli;30\nSara;25\n" * 50),
                ("cv.docx", zipper([("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w:document/>")])),
                ("archive.zip", zipper([("a.txt", b"bonjour"), ("b.csv", b"x;y")])),
                ("config.json", b'{"cle": "valeur", "liste": [1, 2, 3]}')]
    fichiers += [(p.name, p.read_bytes()) for p in (ROOT / "src").rglob("*.py")]
    fichiers += [(Path(e).name, Path(e).read_bytes()) for e in EXE]
    return fichiers


def test_aucune_fausse_alerte_sur_corpus_sain(moteur):
    alertes = [(nom, r.verdict, r.regles) for nom, data in corpus_sain()
               for r in [moteur.analyser_contenu(data, nom)] if r.signale]
    assert alertes == []


def test_taux_de_detection_corpus_piege(moteur):
    pieges = [("eicar.com", EICAR), ("cv.pdf", PDF_PIEGE), ("facture.txt", MARQUEUR),
              ("cv.zip", zipper([("cv.txt", MARQUEUR)])), ("bombe.zip", zipper([("z", bytes(30 * 1024 * 1024))])),
              ("photo.jpg", PDF_PIEGE), ("cv‮fdp.exe", b"x")]
    manques = [nom for nom, data in pieges if not moteur.analyser_contenu(data, nom).signale]
    assert manques == []


# --- Jeu de démonstration ----------------------------------------------------
def test_demo_verdicts_attendus(moteur):
    from cvault.demo import fichiers_demo
    for nom, contenu, attendu, _ in fichiers_demo():
        assert not contenu.startswith(b"MZ")                       # jamais un vrai programme
        assert moteur.analyser_contenu(contenu, nom).verdict == attendu, nom


def test_commande_demo(tmp_path):
    from cvault.__main__ import main
    code = main(["demo", "--demo", str(tmp_path / "demo"), "--reports", str(tmp_path / "r"),
                 "--logs", str(tmp_path / "l"), "--quarantine", str(tmp_path / "q")])
    import json
    rapport = json.loads((tmp_path / "r" / "demo.json").read_text(encoding="utf-8"))
    assert code == 0 and len(rapport["resultats"]) == 12
