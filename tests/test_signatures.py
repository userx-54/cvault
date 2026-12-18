"""Tests des règles : deux fichiers déclenchent les règles attendues,
le témoin sain reste non signalé.
"""

import json
import shutil
from pathlib import Path

import pytest

from cvault.config import Config
from cvault.rules import RegleEmpreinte, RegleInvalide, RegleMotif, charger_regles
from cvault.samples import MARQUEUR_SIG02, generate
from cvault.scanner import MALVEILLANT, SAIN, MoteurDetection

ROOT = Path(__file__).resolve().parents[1]
REGLES = ROOT / "rules" / "signatures.json"


@pytest.fixture()
def samples(tmp_path):
    d = tmp_path / "samples"
    generate(d)
    return d


@pytest.fixture()
def moteur():
    return MoteurDetection(charger_regles(REGLES), Config())


def test_regles_chargees(moteur):
    assert [r.id for r in moteur.regles] == ["SIG-01", "SIG-02", "SIG-03"]
    assert isinstance(moteur.regles[0], RegleEmpreinte) and moteur.regles[0].confiance == "certaine"
    assert isinstance(moteur.regles[1], RegleMotif) and (moteur.regles[1].score, moteur.regles[1].confiance) == (80, "forte")
    assert moteur.regles[2].categorie == "heuristique" and moteur.regles[2].famille == "commande"


def test_regles_attendues(samples, moteur):
    """archive_connue.bin -> SIG-01, facture_piegee.txt -> SIG-02, le reste SAIN."""
    v = {r.fichier: r for r in moteur.analyser_chemins([samples])}
    assert len(v) == 5
    assert v["archive_connue.bin"].regles == ["SIG-01"]
    assert v["facture_piegee.txt"].regles == ["SIG-02"]
    assert sorted(n for n, r in v.items() if r.signale) == ["archive_connue.bin", "facture_piegee.txt"]


def test_temoin_non_signale(samples, moteur):
    r = moteur.analyser_fichier(samples / "temoin_sain.txt")
    assert r.verdict == SAIN and r.score == 0 and r.detections == []


def test_verdicts_conformes_au_manifeste(samples, moteur):
    manifeste = json.loads((samples / "manifest.json").read_text(encoding="utf-8"))
    for r in moteur.analyser_chemins([samples]):
        att = manifeste[r.fichier]
        assert r.signale == (att["verdict_attendu"] == "SIGNALE"), r.fichier
        assert r.regles == ([att["regle_attendue"]] if att["regle_attendue"] else [])


def test_sig01_independante_du_nom(samples, moteur):
    copie = samples / "renomme.dat"
    shutil.copyfile(samples / "archive_connue.bin", copie)
    assert moteur.analyser_fichier(copie).regles == ["SIG-01"]


def test_sig02_detecte_motif_au_milieu(moteur):
    r = moteur.analyser_contenu(b"\x00" * 1000 + MARQUEUR_SIG02 + b"\xff" * 1000, "x.bin")
    assert r.regles == ["SIG-02"] and r.verdict == MALVEILLANT


def test_un_octet_modifie_change_empreinte(samples, moteur):
    """Limite connue de SIG-01 : elle ne reconnaît que le fichier exact."""
    data = bytearray((samples / "archive_connue.bin").read_bytes())
    data[-1] ^= 0xFF
    assert moteur.analyser_contenu(bytes(data), "archive_connue.bin").verdict == SAIN


def test_listes_empreintes_importees(tmp_path):
    (tmp_path / "listes").mkdir()
    (tmp_path / "listes" / "a.txt").write_text("# liste\n" + "a" * 64 + "\n", encoding="utf-8")
    (tmp_path / "r.json").write_text(json.dumps({"regles": [
        {"id": "S", "type": "sha256", "valeurs": ["b" * 64], "fichiers": ["listes/*.txt"]}]}), encoding="utf-8")
    assert set(charger_regles(tmp_path / "r.json")[0].valeurs) == {"a" * 64, "b" * 64}


@pytest.mark.parametrize("contenu, message", [
    ("{pas du json", "JSON invalide"),
    ('{"autre": []}', "regles"),
    ('{"regles": [{"id": "X", "type": "inconnu", "valeurs": ["a"]}]}', "type inconnu"),
    ('{"regles": [{"id": "X", "type": "sha256", "valeurs": ["abc"]}]}', "invalide"),
    ('{"regles": [{"id": "X", "type": "motif", "valeurs": []}]}', "vide"),
    ('{"regles": [{"id": "X", "type": "motif", "valeurs": ["a"]},'
     ' {"id": "X", "type": "motif", "valeurs": ["b"]}]}', "double"),
    ('{"regles": [{"id": "X", "type": "motif", "valeurs": ["a"], "score": 150}]}', "score"),
])
def test_fichier_de_regles_invalide(tmp_path, contenu, message):
    f = tmp_path / "r.json"
    f.write_text(contenu, encoding="utf-8")
    with pytest.raises(RegleInvalide, match=message):
        charger_regles(f)
