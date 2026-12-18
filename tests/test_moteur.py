"""Tests du moteur de détection : score, verdicts, fichiers réels, analyse en mémoire,
EICAR, configuration et ligne de commande (intégration continue).
"""

import json
import os
import sys
from pathlib import Path

import pytest

from cvault.__main__ import main
from cvault.config import Config, ConfigInvalide, charger_config
from cvault.rules import RegleMotif, charger_regles
from cvault.scanner import ERREUR, MALVEILLANT, SAIN, SUSPECT, MoteurDetection

ROOT = Path(__file__).resolve().parents[1]
REGLES = ROOT / "rules" / "signatures.json"

# Fichier de test EICAR : standard officiel pour tester un antivirus, totalement inoffensif.
# Il est assemblé en mémoire au moment du test et n'est JAMAIS écrit sur le disque
# (l'antivirus de Windows le supprimerait aussitôt).
EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-" + b"ANTIVIRUS-TEST-FILE!$H+H*")


@pytest.fixture()
def moteur():
    return MoteurDetection(charger_regles(REGLES), Config())


# --- Score et verdict ---------------------------------------------------
@pytest.mark.parametrize("score, verdict", [(0, SAIN), (29, SAIN), (30, SUSPECT), (69, SUSPECT),
                                            (70, MALVEILLANT), (100, MALVEILLANT)])
def test_seuils_de_verdict(moteur, score, verdict):
    assert moteur.verdict(score) == verdict


def test_indices_cumules():
    """Deux indices indépendants (p = 0,18 chacun) rendent un fichier SUSPECT ; un seul ne suffit pas."""
    m = MoteurDetection([RegleMotif("A", "a", ["aaa"], 20, "forte", "heuristique"),
                         RegleMotif("B", "b", ["bbb"], 20, "forte", "heuristique")])
    assert m.analyser_contenu(b"aaa", "x").score == 18
    r = m.analyser_contenu(b"aaa bbb", "x")
    assert r.score == 33 and r.verdict == SUSPECT       # 100 x (1 - 0,82 x 0,82)


# --- Vraie signature : EICAR -------------------------------------------
def test_eicar_detecte_en_memoire(moteur):
    r = moteur.analyser_contenu(EICAR, "eicar.com")
    assert r.sha256 == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    assert r.regles == ["SIG-01"] and r.verdict == MALVEILLANT


# --- Fichiers réels -----------------------------------------------------
def test_analyse_recursive(tmp_path, moteur):
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "b" / "profond.txt").write_bytes(b"CVAULT-MARQUEUR" + b"-SUSPECT")
    (tmp_path / "racine.txt").write_bytes(b"bonjour")
    v = {r.fichier: r.verdict for r in moteur.analyser_chemins([tmp_path])}
    assert v == {"a/b/profond.txt": MALVEILLANT, "racine.txt": SAIN}


def test_dossiers_ignores(tmp_path, moteur):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "objet").write_bytes(b"x")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_bytes(b"x")
    (tmp_path / "app.py").write_bytes(b"x")
    assert [r.fichier for r in moteur.analyser_chemins([tmp_path])] == ["app.py"]


@pytest.mark.skipif(sys.platform == "win32", reason="liens symboliques POSIX")
def test_liens_symboliques_non_suivis(tmp_path, moteur):
    dehors = tmp_path / "dehors"
    dehors.mkdir()
    (dehors / "secret.txt").write_bytes(b"x")
    analyse = tmp_path / "analyse"
    analyse.mkdir()
    (analyse / "lien").symlink_to(dehors / "secret.txt")
    assert moteur.analyser_chemins([analyse]) == []


def test_fichier_trop_gros(tmp_path):
    m = MoteurDetection(charger_regles(REGLES), Config(taille_max=10))
    (tmp_path / "gros.bin").write_bytes(b"x" * 11)
    r = m.analyser_fichier(tmp_path / "gros.bin")
    assert r.verdict == ERREUR and "volumineux" in r.erreur


def test_chemin_introuvable(tmp_path, moteur):
    r = moteur.analyser_chemins([tmp_path / "absent"])[0]
    assert r.verdict == ERREUR and "introuvable" in r.erreur


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="droits POSIX, hors root")
def test_fichier_illisible(tmp_path, moteur):
    f = tmp_path / "prive.txt"
    f.write_bytes(b"x")
    os.chmod(f, 0)
    r = moteur.analyser_fichier(f)
    assert r.verdict == ERREUR and "lecture impossible" in r.erreur


def test_analyse_en_memoire_sans_fichier(tmp_path, moteur, monkeypatch):
    monkeypatch.chdir(tmp_path)
    moteur.analyser_contenu(b"contenu recu par une application", "cv.pdf")
    assert list(tmp_path.iterdir()) == []


# --- Configuration ------------------------------------------------------
def test_config_par_defaut_si_absente(tmp_path):
    c = charger_config(tmp_path / "absent.toml")
    assert (c.seuil_suspect, c.seuil_malveillant) == (30, 70)


def test_config_du_projet():
    assert charger_config(ROOT / "config.toml").seuil_malveillant == 70


@pytest.mark.parametrize("texte, message", [
    ("[detection]\nseuil_suspect = 80\nseuil_malveillant = 70\n", "seuil"),
    ("[detection]\ninconnue = 1\n", "inconnue"),
    ("[detection\n", "config"),
])
def test_config_invalide(tmp_path, texte, message):
    f = tmp_path / "c.toml"
    f.write_text(texte, encoding="utf-8")
    with pytest.raises(ConfigInvalide):
        charger_config(f)


# --- Ligne de commande --------------------------------------------------
def _cli(tmp_path, *args):
    return main(list(args) + ["--regles", str(REGLES), "--config", str(tmp_path / "absent.toml"),
                              "--logs", str(tmp_path / "logs"), "--quarantine", str(tmp_path / "q"),
                              "--reports", str(tmp_path / "reports")])


def test_cli_json(tmp_path, capsys):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f.txt").write_bytes(b"CVAULT-MARQUEUR" + b"-SUSPECT")
    assert _cli(tmp_path, "scan", str(tmp_path / "d"), "--format", "json") == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["resume"] == {"total": 1, "sain": 0, "suspect": 0, "malveillant": 1, "erreur": 0}
    assert rep["resultats"][0]["detections"][0]["id"] == "SIG-02"


def test_cli_echec_si_pour_integration_continue(tmp_path):
    (tmp_path / "propre").mkdir()
    (tmp_path / "propre" / "a.txt").write_bytes(b"ok")
    assert _cli(tmp_path, "scan", str(tmp_path / "propre"), "--echec-si", "suspect") == 0
    (tmp_path / "propre" / "b.txt").write_bytes(b"CVAULT-MARQUEUR" + b"-SUSPECT")
    assert _cli(tmp_path, "scan", str(tmp_path / "propre"), "--echec-si", "suspect") == 2


def test_cli_rapport_fichier(tmp_path):
    (tmp_path / "f.txt").write_bytes(b"x")
    _cli(tmp_path, "scan", str(tmp_path / "f.txt"), "--sortie", str(tmp_path / "r" / "rapport.json"))
    assert json.loads((tmp_path / "r" / "rapport.json").read_text(encoding="utf-8"))["resume"]["sain"] == 1


def test_cli_regles_invalides(tmp_path):
    (tmp_path / "r.json").write_text("{", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--regles", str(tmp_path / "r.json"),
                 "--logs", str(tmp_path / "logs")]) == 1


def test_code_projet_sans_faux_positif(moteur):
    """Le code source du projet lui-même ne doit pas être signalé."""
    assert [r.fichier for r in moteur.analyser_chemins([ROOT / "src"]) if r.signale] == []
