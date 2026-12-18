"""Tests du calcul du score (voir scoring.py pour la logique)."""

import pytest

from cvault.config import Config
from cvault.rules import RegleMotif
from cvault.scanner import MALVEILLANT, SAIN, SUSPECT, MoteurDetection
from cvault.scoring import Detection, evaluer


def ind(id_, score, confiance="moyenne", famille=""):
    return Detection(id_, id_, score, "", confiance, "heuristique", famille)


def test_aucun_indice():
    assert evaluer([]).score == 0


def test_probabilite_gravite_x_confiance():
    assert ind("A", 50, "forte").probabilite == 0.45
    assert ind("A", 50, "moyenne").probabilite == 0.30
    assert ind("A", 50, "faible").probabilite == 0.15


def test_ou_probabiliste():
    # 1 - (1 - 0,54) x (1 - 0,36) = 0,7056 -> 71
    assert evaluer([ind("A", 90), ind("B", 60)]).score == 71


def test_rendements_decroissants():
    scores = [evaluer([ind(f"I{i}", 50, "forte") for i in range(n)]).score for n in range(1, 6)]
    gains = [b - a for a, b in zip(scores, scores[1:])]
    assert scores == sorted(scores) and all(g > 0 for g in gains)
    assert gains == sorted(gains, reverse=True), "chaque indice en plus rapporte moins"
    assert scores[-1] < 100


def test_indices_faibles_ne_valent_pas_un_grave():
    faibles = evaluer([ind(f"F{i}", 40, "faible") for i in range(3)]).score       # 3 x p=0,12
    grave = evaluer([ind("G", 90, "forte")]).score                                  # p=0,81
    assert faibles < 40 < grave


def test_une_voix_par_famille():
    """Cinq mots suspects d'une même macro ne comptent qu'une fois."""
    ev = evaluer([ind(f"M{i}", 60, famille="macro") for i in range(5)])
    assert ev.score == 36
    assert sum(c["retenue"] for c in ev.contributions) == 1


def test_famille_garde_le_plus_fort():
    ev = evaluer([ind("FAIBLE", 20, famille="f"), ind("FORT", 90, "forte", famille="f")])
    assert ev.score == 81
    assert next(c for c in ev.contributions if c["id"] == "FORT")["retenue"]


def test_signature_certaine_decisive():
    certaine = Detection("SIG", "connu", 100, "", "certaine", "signature")
    ev = evaluer([certaine, ind("A", 10, "faible")])
    assert (ev.score, ev.decisif) == (100, True)


def test_certitude_seulement_pour_une_signature():
    """Un indice, même « certain », n'est pas décisif : seule une signature l'est."""
    ev = evaluer([Detection("H", "h", 50, "", "certaine", "heuristique")])
    assert not ev.decisif and ev.score == 50


def test_liste_blanche_annule_les_indices():
    ev = evaluer([ind("A", 90, "forte")], liste_blanche=True)
    assert (ev.score, ev.liste_blanche) == (0, True)


def test_liste_blanche_n_annule_pas_une_signature_certaine():
    ev = evaluer([Detection("SIG", "connu", 100, "", "certaine", "signature")], liste_blanche=True)
    assert ev.score == 100 and ev.decisif


def test_detection_invalide():
    with pytest.raises(ValueError):
        Detection("X", "x", 50, "", "inventee")


@pytest.mark.parametrize("indices, verdict", [
    ([], SAIN),
    ([("A", 30, "faible")], SAIN),                       # p=0,09
    ([("A", 60, "moyenne")], SUSPECT),                   # p=0,36
    ([("A", 60, "moyenne"), ("B", 60, "moyenne")], SUSPECT),   # 59
    ([("A", 90, "forte")], MALVEILLANT),                 # 81
])
def test_verdicts(indices, verdict):
    m = MoteurDetection([RegleMotif(i, i, [i.lower() * 3], s, c, "heuristique") for i, s, c in indices], Config())
    texte = " ".join(i.lower() * 3 for i, _, _ in indices).encode()
    assert m.analyser_contenu(texte, "x.txt").verdict == verdict


def test_liste_blanche_dans_le_moteur():
    m = MoteurDetection([RegleMotif("A", "a", ["aaa"], 90, "forte", "heuristique")], Config())
    r1 = m.analyser_contenu(b"aaa", "x")
    m.liste_blanche = {r1.sha256}
    r2 = m.analyser_contenu(b"aaa", "x")
    assert r1.verdict == MALVEILLANT and r2.verdict == SAIN and r2.liste_blanche
