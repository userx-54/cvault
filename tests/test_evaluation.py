"""Mesure de précision et journal des analyses."""

import json
from pathlib import Path

import pytest

from cvault.config import Config
from cvault.corpus import PIEGE, SAIN, Echantillon, corpus_pieges, corpus_sains
from cvault.evaluation import Ligne, evaluer_moteur, matrice, rapport_markdown, score_ancien
from cvault.historique import Historique, familles_de
from cvault.scanner import MoteurDetection
from cvault.scoring import Detection

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def moteur():
    return MoteurDetection.depuis_config(Config(regles=ROOT / "rules" / "signatures.json",
                                                yara_dossier=ROOT / "rules" / "yara"))


def ligne(etiquette, score, ancien=None):
    e = Echantillon("f", b"", etiquette, "c", "")
    return Ligne(e, score, "", score if ancien is None else ancien, [], 0.0)


def test_matrice_et_indicateurs():
    lignes = [ligne(PIEGE, 80), ligne(PIEGE, 40), ligne(PIEGE, 10), ligne(SAIN, 50), ligne(SAIN, 0), ligne(SAIN, 0)]
    m = matrice(lignes, 30)
    assert (m["VP"], m["FN"], m["FP"], m["VN"]) == (2, 1, 1, 2)
    assert m["rappel"] == round(2 / 3, 4) and m["precision"] == round(2 / 3, 4)
    assert m["taux_fausses_alertes"] == round(1 / 3, 4)
    assert matrice(lignes, 70)["VP"] == 1


def test_score_ancien_somme_plafonnee():
    d = [Detection("A", "a", 60, ""), Detection("B", "b", 70, "")]
    assert score_ancien(d) == 100 and score_ancien(d[:1]) == 60 and score_ancien([]) == 0


def test_corpus_etiquete_coherent():
    pieges, sains = corpus_pieges(), corpus_sains()
    assert len(pieges) >= 25 and len(sains) >= 40
    assert all(e.etiquette == PIEGE for e in pieges) and all(e.etiquette == SAIN for e in sains)
    assert not any(e.contenu.startswith(b"MZ") for e in pieges)        # jamais un vrai programme
    assert len({e.nom for e in pieges + sains}) == len(pieges + sains)


def test_precision_minimale(moteur):
    """Garde-fou : une modification des règles ne doit pas dégrader la précision sans qu'on le voie."""
    res = evaluer_moteur(moteur, ROOT)
    n = res["nouveau"]
    assert n["signale"]["rappel"] >= 0.95
    assert n["signale"]["taux_fausses_alertes"] <= 0.05
    assert n["bloque"]["taux_fausses_alertes"] == 0.0
    # le nouveau calcul fait au moins aussi peu de fausses alertes que l'ancien
    assert n["signale"]["taux_fausses_alertes"] <= res["ancien"]["signale"]["taux_fausses_alertes"]
    assert "Matrice de confusion" in rapport_markdown(res)


def test_dossier_sain_fourni(moteur, tmp_path):
    (tmp_path / "a.txt").write_text("bonjour", encoding="utf-8")
    (tmp_path / "sous").mkdir()
    (tmp_path / "sous" / "b.csv").write_text("x;y", encoding="utf-8")
    res = evaluer_moteur(moteur, ROOT, tmp_path)
    assert {"etiquette": "sain", "categorie": "dossier_fourni", "total": 2, "signales": 0} in res["categories"]


def test_commande_evaluer(tmp_path):
    from cvault.__main__ import main
    assert main(["evaluer", "--reports", str(tmp_path / "r"), "--logs", str(tmp_path / "l")]) == 0
    res = json.loads((tmp_path / "l" / "derniere_evaluation.json").read_text(encoding="utf-8"))
    assert res["corpus"]["pieges"] >= 25 and (tmp_path / "r" / "evaluation.md").exists()


# --- journal des analyses ---------------------------------------------------
def test_historique_enregistre_et_statistiques(moteur, tmp_path):
    h = Historique(tmp_path / "analyses.db")
    for e in corpus_pieges()[:5] + corpus_sains()[:3]:
        h.enregistrer(moteur.analyser_contenu(e.contenu, e.nom), "api", None)
    st = h.statistiques()
    assert st["total"] == 8 and st["dernieres_24h"] == 8 and st["verdicts"]["SAIN"] == 3
    assert st["top_regles"][0][0] in ("PDF-01", "PDF-02", "PDF-06")
    assert len(h.dernieres(limite=3)) == 3 and all(x["verdict"] == "SAIN" for x in h.dernieres(verdict="SAIN"))


def test_familles_extraites():
    class R:
        detections = [Detection("SIG-01", "", 100, "malware connu de MalwareBazaar : famille AgentTesla, type exe"),
                      Detection("CLAM-01", "", 100, "stream: Win.Trojan.Agent-1 FOUND"),
                      Detection("SIG-01", "", 100, "malware connu de MalwareBazaar : famille inconnue, type elf")]
    assert familles_de(R()) == ["AgentTesla", "Win.Trojan.Agent-1"]


def test_scan_alimente_le_journal(tmp_path):
    from cvault.__main__ import main
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "a.txt").write_text("bonjour", encoding="utf-8")
    main(["scan", str(tmp_path / "d"), "--logs", str(tmp_path / "l"), "--reports", str(tmp_path / "r"),
          "--quarantine", str(tmp_path / "q")])
    assert Historique(tmp_path / "l" / "analyses.db").statistiques()["sources"] == {"scan": 1}
