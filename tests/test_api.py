"""Tests de l'API web utilisée par les développeurs."""

import io
from pathlib import Path

import pytest

from cvault.config import Config
from cvault.quarantine import SUFFIXE
from cvault.rules import charger_regles

flask = pytest.importorskip("flask")
from cvault.api import creer_app  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CLE = "cle-de-test"
MARQUEUR = b"CVAULT-MARQUEUR" + b"-SUSPECT"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-" + b"ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.fixture()
def env(tmp_path):
    cfg = Config(regles=ROOT / "rules" / "signatures.json", api_taille_max=1000)
    app = creer_app(cfg, tmp_path / "q", tmp_path / "logs", cle=CLE, cle_admin="admin-test")
    return app.test_client(), tmp_path


def envoyer(client, contenu, nom="cv.pdf", cle=CLE):
    return client.post("/api/v1/analyse", headers={"X-API-Key": cle} if cle else {},
                       data={"fichier": (io.BytesIO(contenu), nom)}, content_type="multipart/form-data")


def test_sante(env):
    c, _ = env
    rep = c.get("/api/v1/sante").get_json()
    assert rep["statut"] == "ok" and [r["id"] for r in rep["regles"]] == ["SIG-01", "SIG-02", "SIG-03"]
    assert {"type", "pdf", "office", "pe", "archives"} <= set(rep["analyseurs"])
    assert rep["authentification"] is True


def test_fichier_sain_accepte_et_jamais_ecrit(env):
    c, tmp = env
    rep = envoyer(c, b"Curriculum vitae de test").get_json()
    assert (rep["verdict"], rep["action"], rep["quarantaine"]) == ("SAIN", "accepter", None)
    assert rep["score"] == 0 and len(rep["sha256"]) == 64 and rep["id"]
    assert list((tmp / "q").glob("*" + SUFFIXE)) == []


def test_fichier_malveillant_refuse_et_isole(env):
    c, tmp = env
    rep = envoyer(c, b"CV " + MARQUEUR).get_json()
    assert (rep["verdict"], rep["action"]) == ("MALVEILLANT", "refuser")
    assert rep["detections"][0]["id"] == "SIG-02" and rep["explication"][0]["retenue"]
    assert len(rep["quarantaine"]) == 16
    blobs = list((tmp / "q").glob("*" + SUFFIXE))
    assert len(blobs) == 1 and MARQUEUR not in blobs[0].read_bytes(), "contenu chiffré en quarantaine"


def test_eicar_refuse(env):
    c, _ = env
    rep = envoyer(c, EICAR, "eicar.com").get_json()
    assert rep["verdict"] == "MALVEILLANT" and rep["detections"][0]["id"] == "SIG-01"


def test_nom_piege_neutralise(env):
    c, tmp = env
    rep = envoyer(c, MARQUEUR, "../../etc/cv.txt").get_json()
    assert rep["fichier"] == "cv.txt"
    assert all(p.parent == tmp / "q" for p in (tmp / "q").glob("*" + SUFFIXE))


@pytest.mark.parametrize("cle", [None, "mauvaise-cle"])
def test_cle_obligatoire(env, cle):
    c, _ = env
    r = envoyer(c, b"x", cle=cle)
    assert r.status_code == 401 and "clé" in r.get_json()["erreur"]


def test_fichier_absent(env):
    c, _ = env
    r = c.post("/api/v1/analyse", headers={"X-API-Key": CLE})
    assert r.status_code == 400


def test_fichier_trop_gros(env):
    c, _ = env
    r = envoyer(c, b"x" * 1001)
    assert r.status_code == 413 and r.get_json()["code"] == 413


def test_methode_et_route_inconnues(env):
    c, _ = env
    assert c.get("/api/v1/analyse").status_code == 405
    assert c.get("/inexistant").get_json()["code"] == 404


def test_journal_api(env):
    c, tmp = env
    envoyer(c, b"bonjour", "lettre.pdf")
    envoyer(c, b"x", cle="faux")
    journal = (tmp / "logs" / "api.log").read_text(encoding="utf-8")
    assert "ANALYSE" in journal and "fichier=lettre.pdf" in journal and "REFUS_AUTH" in journal


def test_mode_developpement_sans_cle(tmp_path):
    app = creer_app(Config(regles=ROOT / "rules" / "signatures.json"), tmp_path / "q", tmp_path / "l", cle="")
    assert envoyer(app.test_client(), b"x", cle=None).status_code == 200


def test_admin_quarantaine(env):
    c, _ = env
    id_q = envoyer(c, b"CV " + MARQUEUR).get_json()["quarantaine"]
    assert c.get("/api/v1/quarantaine").status_code == 403
    liste = c.get("/api/v1/quarantaine", headers={"X-Admin-Key": "admin-test"}).get_json()["elements"]
    assert [e["id"] for e in liste] == [id_q]
    det = c.get(f"/api/v1/quarantaine/{id_q}", headers={"X-Admin-Key": "admin-test"}).get_json()
    assert det["statut"] == "EN_QUARANTAINE" and det["historique"][0]["action"] == "ISOLEMENT"
    assert c.get("/api/v1/quarantaine/0000000000000000", headers={"X-Admin-Key": "admin-test"}).status_code == 404


def test_admin_desactive_sans_cle(tmp_path):
    app = creer_app(Config(regles=ROOT / "rules" / "signatures.json"), tmp_path / "q", tmp_path / "l", cle="", cle_admin="")
    assert app.test_client().get("/api/v1/quarantaine", headers={"X-Admin-Key": ""}).status_code == 403


def test_analyse_enregistree_dans_le_journal(env):
    from cvault.historique import Historique
    client, tmp_path = env
    client.post("/api/v1/analyse", headers={"X-API-Key": CLE},
                data={"fichier": (io.BytesIO(b"bonjour"), "lettre.txt")}, content_type="multipart/form-data")
    lignes = Historique(tmp_path / "logs" / "analyses.db").dernieres()
    assert lignes[0]["source"] == "api" and lignes[0]["fichier"] == "lettre.txt" and lignes[0]["verdict"] == "SAIN"


# --- Indices conservés, liste blanche à jour, analyse incomplète ---------------
@pytest.mark.parametrize("nom,regle", [("cv\u202efdp.exe", "NOM-02"), ("cv.pdf     .exe", "NOM-01"),
                                       ("C:\\temp\\cv.pdf.exe ", "NOM-01")])
def test_nom_trompeur_detecte_puis_nettoye(env, nom, regle):
    c, _ = env
    rep = envoyer(c, b"texte", nom).get_json()
    assert regle in [d["id"] for d in rep["detections"]] and rep["action"] != "accepter"
    assert rep["fichier"].isascii() and " " not in rep["fichier"] and "\\" not in rep["fichier"]


def test_corpus_piege_signale_par_l_api(tmp_path):
    """La détection mesurée sur le corpus doit être la même par l'API (le vrai canal d'utilisation)."""
    from cvault.corpus import corpus_pieges
    app = creer_app(Config(regles=ROOT / "rules" / "signatures.json"), tmp_path / "q", tmp_path / "l", cle="")
    c = app.test_client()
    rates = [e.nom for e in corpus_pieges() if envoyer(c, e.contenu, e.nom, None).get_json()["verdict"] == "SAIN"]
    assert rates == []


def test_liste_blanche_prise_en_compte_sans_redemarrage(tmp_path):
    lb = tmp_path / "donnees" / "lb.txt"
    app = creer_app(Config(regles=ROOT / "rules" / "signatures.json", liste_blanche=lb),
                    tmp_path / "q", tmp_path / "l", cle="")
    c = app.test_client()
    rep = envoyer(c, b"CV " + MARQUEUR, cle=None).get_json()
    assert rep["action"] == "refuser"
    lb.parent.mkdir()
    lb.write_text(rep["sha256"] + "\n", encoding="utf-8")
    assert envoyer(c, b"CV " + MARQUEUR, cle=None).get_json()["action"] == "accepter"
    lb.unlink()
    assert envoyer(c, b"CV " + MARQUEUR, cle=None).get_json()["action"] == "refuser"


def test_analyse_incomplete_envoyee_en_revue(tmp_path):
    cfg = Config(regles=ROOT / "rules" / "signatures.json", clamav="tcp://127.0.0.1:1")
    c = creer_app(cfg, tmp_path / "q", tmp_path / "l", cle="").test_client()
    rep = envoyer(c, b"bonjour", "lettre.txt", None).get_json()
    assert (rep["verdict"], rep["action"], rep["analyse_incomplete"]) == ("SAIN", "revue", True)
    rep = envoyer(c, b"CV " + MARQUEUR, "cv.txt", None).get_json()
    assert rep["action"] == "refuser"                       # une détection reste prioritaire


def test_membre_d_archive_illisible_envoye_en_revue(tmp_path):
    import zipfile
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w") as z:
        z.writestr("cv.txt", b"contenu a corrompre")
    corrompu = tampon.getvalue().replace(b"contenu a corrompre", b"CONTENU A CORROMPRE")   # CRC faux
    c = creer_app(Config(regles=ROOT / "rules" / "signatures.json"), tmp_path / "q", tmp_path / "l", cle="").test_client()
    rep = envoyer(c, corrompu, "cv.zip", None).get_json()
    assert rep["action"] == "revue" and "cv.txt" in rep["avertissements"][0]
