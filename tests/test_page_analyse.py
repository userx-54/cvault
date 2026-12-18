"""Page « Vérifier un fichier » destinée aux utilisateurs non techniciens."""

import io
import re
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from cvault import page_analyse
from cvault.api import creer_app
from cvault.config import Config

ROOT = Path(__file__).resolve().parents[1]
MARQUEUR = b"CVAULT-MARQUEUR" + b"-SUSPECT"


@pytest.fixture()
def page(tmp_path, monkeypatch):
    """La page branchée sur une vraie API, par HTTP, comme dans Docker Compose."""
    api = creer_app(Config(regles=ROOT / "rules" / "signatures.json", api_taille_max=5000),
                    tmp_path / "q", tmp_path / "l", cle="cle-page")
    serveur = make_server("127.0.0.1", 0, api, threaded=True)
    threading.Thread(target=serveur.serve_forever, daemon=True).start()
    monkeypatch.setenv("CVAULT_API_URL", f"http://127.0.0.1:{serveur.server_port}")
    monkeypatch.setenv("CVAULT_API_CLE", "cle-page")
    yield page_analyse.creer_page().test_client()
    serveur.shutdown()


def envoyer(client, *fichiers, **kw):
    return client.post("/", data={"fichiers": [(io.BytesIO(c), n) for n, c in fichiers]},
                       content_type="multipart/form-data", **kw)


def titres(rep):
    return re.findall(r"<h2>(.*?)</h2>", rep.get_data(as_text=True))


def test_accueil(page):
    rep = page.get("/")
    html = rep.get_data(as_text=True)
    assert 'type="file"' in html and "<script" not in html and "default-src 'none'" in rep.headers["Content-Security-Policy"]


def test_plusieurs_fichiers_le_plus_grave_en_premier(page):
    rep = envoyer(page, ("lettre.txt", b"bonjour"), ("cv.txt", b"CV " + MARQUEUR))
    html = rep.get_data(as_text=True)
    assert titres(rep) == ["Fichier dangereux", "Aucune menace trouvée"]
    assert page_analyse.RAISONS["SIG-02"].split("'")[0] in html and "quarantaine" in html


def test_nom_trompeur_transmis_et_affiche_sans_inversion(page):
    html = envoyer(page, ("cv‮fdp.exe", b"texte")).get_data(as_text=True)
    assert "caractère invisible" in html and "‮" not in html and "cv�fdp.exe" in html


def test_nom_hostile_echappe(page):
    rep = envoyer(page, ('<b>x</b>".txt', b"bonjour"))
    assert titres(rep) == ["Aucune menace trouvée"] and "<b>x</b>" not in rep.get_data(as_text=True)


def test_fichier_trop_gros_et_fichier_sain(page):
    assert titres(envoyer(page, ("a.txt", b"x" * 5001), ("b.txt", b"ok"))) == ["Fichier trop volumineux", "Aucune menace trouvée"]


def test_envois_invalides(page):
    assert page.post("/").status_code == 400
    assert envoyer(page, *[(f"{i}.txt", b"x") for i in range(11)]).status_code == 400
    assert envoyer(page, ("a.txt", b"x"), headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_api_injoignable_ne_rassure_pas(page, monkeypatch):
    monkeypatch.setenv("CVAULT_API_URL", "http://127.0.0.1:1")
    assert titres(envoyer(page, ("a.txt", b"x"))) == ["Vérification impossible pour le moment"]


def test_analyse_incomplete():
    r = page_analyse.presenter("a.txt", {"action": "revue", "verdict": "SAIN", "score": 0, "sha256": "0" * 64,
                                         "analyse_incomplete": True, "avertissements": ["ClamAV injoignable"]})
    assert r["titre"] == "Analyse incomplète"


def test_chaque_regle_a_une_explication_simple():
    """Une nouvelle règle doit être traduite pour les utilisateurs."""
    source = "".join(f.read_text(encoding="utf-8") for f in (ROOT / "src" / "cvault" / "analyseurs").glob("*.py"))
    source += (ROOT / "rules" / "signatures.json").read_text(encoding="utf-8")
    ids = set(re.findall(r'"((?:SIG|CLAM|EXT|NOM|ENT|PDF|OFF|PE|ARC)-\d\d)"', source))
    assert len(ids) > 25 and ids <= set(page_analyse.RAISONS)
