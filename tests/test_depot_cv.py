"""Application de démonstration RecruteHub (intégration de l'API CVault)."""

import importlib.util
import io
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def demo(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("depot_cv", ROOT / "examples" / "depot_cv" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "DEPOTS", tmp_path / "depots")
    mod.app.config["TESTING"] = True
    return mod


def envoyer(client, nom, contenu=b"%PDF-1.4"):
    return client.post("/", data={"nom": "Sara <b>", "email": "s@x.ma", "poste": "Ingénieur·e DevOps",
                                  "cv": (io.BytesIO(contenu), nom)}, content_type="multipart/form-data")


def reponse(action, verdict, score, detections=()):
    return {"action": action, "verdict": verdict, "score": score, "sha256": "ab" * 32, "type_reel": "pdf",
            "quarantaine": None if action == "accepter" else "0123456789abcdef", "detections": list(detections)}


def test_page_accueil(demo):
    html = demo.app.test_client().get("/").get_data(as_text=True)
    assert "RecruteHub" in html and "Protégé par CVault" in html and "<script" not in html


def test_cv_accepte_et_enregistre(demo, monkeypatch):
    monkeypatch.setattr(demo, "analyser_par_api", lambda n, c: reponse("accepter", "SAIN", 0))
    html = envoyer(demo.app.test_client(), "cv.pdf").get_data(as_text=True)
    assert "Candidature envoyée" in html
    assert len(list((demo.DEPOTS / "acceptes").iterdir())) == 1


def test_cv_refuse_non_enregistre(demo, monkeypatch):
    d = [{"id": "PDF-06", "nom": "Chaîne d'attaque PDF", "score": 90, "confiance": "forte", "detail": "JS"}]
    monkeypatch.setattr(demo, "analyser_par_api", lambda n, c: reponse("refuser", "MALVEILLANT", 89, d))
    html = envoyer(demo.app.test_client(), "cv.pdf").get_data(as_text=True)
    assert "Fichier refusé" in html
    assert "PDF-06" not in html and "0123456789abcdef" not in html     # aucun détail technique pour le candidat
    assert not demo.DEPOTS.exists()


def test_format_refuse_sans_appel_api(demo, monkeypatch):
    monkeypatch.setattr(demo, "analyser_par_api", lambda n, c: pytest.fail("ne doit pas appeler l'API"))
    assert "Format non accepté" in envoyer(demo.app.test_client(), "diplome.pdf.exe").get_data(as_text=True)


def test_api_injoignable(demo, monkeypatch):
    monkeypatch.setattr(demo, "API_URL", "http://127.0.0.1:1")
    assert "indisponible" in envoyer(demo.app.test_client(), "cv.pdf").get_data(as_text=True)


def test_nom_original_transmis_a_l_api(demo, monkeypatch):
    recus = []
    monkeypatch.setattr(demo, "analyser_par_api", lambda n, c: recus.append(n) or reponse("accepter", "SAIN", 0))
    envoyer(demo.app.test_client(), "cv\u202e.pdf")
    assert recus == ["cv\u202e.pdf"]
    assert all(p.name.isascii() for p in (demo.DEPOTS / "acceptes").iterdir())
