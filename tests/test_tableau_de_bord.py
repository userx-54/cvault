"""Tableau de bord de l'administrateur."""

import re
from pathlib import Path

import pytest

from cvault.config import Config
from cvault.corpus import corpus_pieges, corpus_sains
from cvault.historique import Historique
from cvault.quarantine import Journal, Quarantaine
from cvault.scanner import MoteurDetection
from cvault.tableau_de_bord import creer_tableau, definir_mot_de_passe

ROOT = Path(__file__).resolve().parents[1]
CLE = "mot-de-passe-test"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CVAULT_QUARANTAINE_CLE", "")
    cfg = Config(regles=ROOT / "rules" / "signatures.json", liste_blanche=tmp_path / "lb.txt")
    moteur = MoteurDetection.depuis_config(cfg)
    q = Quarantaine(tmp_path / "q", Journal(tmp_path / "l" / "q.log"))
    h = Historique(tmp_path / "l" / "analyses.db")
    ids = {}
    for e in corpus_pieges()[:3] + corpus_sains()[:2]:
        r = moteur.analyser_contenu(e.contenu, e.nom)
        i = q.isoler(r, contenu=e.contenu, source="api")
        h.enregistrer(r, "api", i)
        if i:
            ids[e.nom] = i
    definir_mot_de_passe(tmp_path / "admin.json", CLE)
    app = creer_tableau(cfg, tmp_path / "q", tmp_path / "l", tmp_path / "liberes", tmp_path / "admin.json")
    app.config["TESTING"] = True
    return app.test_client(), ids, tmp_path


def csrf(client, url="/connexion"):
    return re.search(r'name="csrf" value="([^"]+)"', client.get(url).get_data(as_text=True)).group(1)


def connecte(client):
    rep = client.post("/connexion", data={"mdp": CLE, "csrf": csrf(client)})
    assert rep.status_code == 302


def test_premiere_visite_creation_du_mot_de_passe(tmp_path):
    f = tmp_path / "donnees" / "admin.json"
    c = creer_tableau(Config(regles=ROOT / "rules" / "signatures.json"), tmp_path / "q", tmp_path / "l", tmp_path / "x", f).test_client()
    assert "Créer et se connecter" in c.get("/connexion").get_data(as_text=True)
    assert c.post("/connexion", data={"mdp": "court", "mdp2": "court", "csrf": csrf(c)}).status_code == 400
    assert c.post("/connexion", data={"mdp": "longueur-ok", "mdp2": "different", "csrf": csrf(c)}).status_code == 400
    assert not f.exists()
    assert c.post("/connexion", data={"mdp": "longueur-ok", "mdp2": "longueur-ok", "csrf": csrf(c)}).status_code == 302
    assert c.get("/").status_code == 200
    assert "longueur-ok" not in f.read_text() and '"algo": "scrypt"' in f.read_text()   # seule l'empreinte
    c.get("/deconnexion")
    assert "Créer et se connecter" not in c.get("/connexion").get_data(as_text=True)
    assert c.post("/connexion", data={"mdp": "longueur-ok", "csrf": csrf(c)}).status_code == 302


def test_reinitialisation_ferme_les_sessions(env):
    from cvault.tableau_de_bord import reinitialiser_mot_de_passe
    client, _, tmp = env
    connecte(client)
    assert client.get("/").status_code == 200
    assert reinitialiser_mot_de_passe(tmp / "admin.json")
    rep = client.get("/")
    assert rep.status_code == 302 and "/connexion" in rep.headers["Location"]
    assert "Créer et se connecter" in client.get("/connexion").get_data(as_text=True)


def test_pages_protegees(env):
    client, ids, _ = env
    for url in ["/", "/analyses", "/quarantaine", f"/quarantaine/{next(iter(ids.values()))}", "/evaluation"]:
        rep = client.get(url)
        assert rep.status_code == 302 and "/connexion" in rep.headers["Location"]


def test_mauvaise_cle_puis_blocage(env):
    client, _, _ = env
    for _ in range(5):
        assert client.post("/connexion", data={"mdp": "faux", "csrf": csrf(client)}).status_code == 401
    assert client.post("/connexion", data={"mdp": CLE, "csrf": csrf(client)}).status_code == 429


def test_csrf_obligatoire(env):
    client, ids, _ = env
    assert client.post("/connexion", data={"mdp": CLE}).status_code == 400
    connecte(client)
    i = next(iter(ids.values()))
    assert client.post(f"/quarantaine/{i}/supprimer", data={"motif": "x"}).status_code == 400


def test_vue_ensemble_et_entetes(env):
    client, _, _ = env
    connecte(client)
    rep = client.get("/")
    html = rep.get_data(as_text=True)
    assert rep.status_code == 200 and "Fichiers analysés" in html and "PDF-06" in html
    assert "frame-ancestors 'none'" in rep.headers["Content-Security-Policy"]
    assert "<script" not in html
    assert "HttpOnly" in rep.headers.get("Set-Cookie", "HttpOnly")


def test_analyses_filtre(env):
    client, _, _ = env
    connecte(client)
    html = client.get("/analyses?verdict=SAIN").get_data(as_text=True)
    assert "cv_sara.pdf" in html and "cv_ouverture_js.pdf" not in html


def test_liberer_et_supprimer_depuis_le_web(env):
    client, ids, tmp = env
    connecte(client)
    a, b = list(ids.values())[:2]
    jeton = csrf(client, f"/quarantaine/{a}")
    assert client.post(f"/quarantaine/{a}/liberer", data={"motif": "", "csrf": jeton}).status_code == 400
    rep = client.post(f"/quarantaine/{a}/liberer", data={"motif": "faux positif vérifié", "liste_blanche": "1", "csrf": jeton})
    assert rep.status_code == 200 and "libéré" in rep.get_data(as_text=True)
    assert any((tmp / "liberes").iterdir()) and (tmp / "lb.txt").read_text().strip()
    rep = client.post(f"/quarantaine/{b}/supprimer", data={"motif": "attaque confirmée", "csrf": jeton})
    html = client.get(f"/quarantaine/{b}").get_data(as_text=True)
    assert "Suppression" in html and "admin-web" in html and "attaque confirmée" in html


def test_controle_integrite(env):
    client, ids, tmp = env
    connecte(client)
    jeton = csrf(client, "/quarantaine")
    html = client.post("/quarantaine/verifier", data={"csrf": jeton}).get_data(as_text=True)
    assert f"{len(ids)}/{len(ids)} élément(s) intact(s)" in html
    blob = next((tmp / "q").glob("*.qtn"))
    blob.chmod(0o600)
    blob.write_bytes(blob.read_bytes() + b"X")
    html = client.post("/quarantaine/verifier", data={"csrf": jeton}).get_data(as_text=True)
    assert "ALTERE" in html and "problème" in html


def test_page_evaluation(env):
    from cvault.__main__ import main
    client, _, tmp = env
    main(["evaluer", "--reports", str(tmp / "r"), "--logs", str(tmp / "l")])
    connecte(client)
    html = client.get("/evaluation").get_data(as_text=True)
    assert "Matrice de confusion" in html and "Taux de détection" in html


def test_element_inconnu(env):
    client, _, _ = env
    connecte(client)
    assert client.get("/quarantaine/0123456789abcdef").status_code == 404


def test_analyses_pagination_recherche_et_detail(env):
    client, _, _ = env
    connecte(client)
    html = client.get("/analyses?q=cv_ouverture").get_data(as_text=True)
    assert "cv_ouverture_js.pdf" in html and "cv_sara.pdf" not in html and "Page 1 sur 1" in html
    i = re.search(r'href="/analyses/(\d+)"', html).group(1)
    detail = client.get(f"/analyses/{i}").get_data(as_text=True)
    assert "Règles déclenchées" in detail and "PDF-06" in detail and "Le même fichier ailleurs" in detail
    assert client.get("/analyses/999999").status_code == 404
    assert client.get("/analyses?page=abc").status_code == 200


def test_accueil_activite_et_etat_systeme(env):
    client, _, _ = env
    connecte(client)
    jeton = csrf(client, "/quarantaine")
    client.post("/quarantaine/verifier", data={"csrf": jeton})
    html = client.get("/").get_data(as_text=True)
    assert "Activité récente" in html and "État du système" in html and "pdf · office" in html
    assert "intact(s)" in html

