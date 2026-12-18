"""Tests de la quarantaine chiffrée (aucune exécution, trace écrite)
et cycle de vie (libérer, supprimer, purger, vérifier).
"""

import csv
import os
import stat
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from cvault.__main__ import main
from cvault.config import Config
from cvault.hashing import sha256_file
from cvault.quarantine import (EN_QUARANTAINE, EXPIRE, LIBERE, SUFFIXE, SUPPRIME, ErreurQuarantaine, Journal,
                              Quarantaine, maintenant, nom_sur)
from cvault.rules import charger_regles
from cvault.scanner import MoteurDetection

ROOT = Path(__file__).resolve().parents[1]
REGLES = ROOT / "rules" / "signatures.json"
MARQUEUR = b"CVAULT-MARQUEUR" + b"-SUSPECT"
CLE = b"k" * 32


@pytest.fixture()
def projet(tmp_path):
    d = {k: tmp_path / k for k in ("samples", "reports", "logs", "quarantine")}
    args = ["run", "--regles", str(REGLES), "--config", str(tmp_path / "absent.toml")]
    for k, v in d.items():
        args += [f"--{k}", str(v)]
    assert main(args) == 0
    d["args"] = args
    d["q"] = Quarantaine(d["quarantine"], Journal(d["logs"] / "q.log"))
    return d


@pytest.fixture()
def q(tmp_path):
    return Quarantaine(tmp_path / "q", Journal(tmp_path / "j.log"), cle=CLE)


@pytest.fixture()
def moteur():
    return MoteurDetection(charger_regles(REGLES), Config())


def isoler(q, moteur, contenu, nom="cv.txt"):
    return q.isoler(moteur.analyser_contenu(contenu, nom), contenu=contenu, source="test")


# --- Isolement ----------------------------------------------------------
def test_seuls_les_fichiers_signales_sont_isoles(projet):
    assert sorted(e["nom"] for e in projet["q"].lister()) == ["archive_connue.bin", "facture_piegee.txt"]


def test_contenu_chiffre_et_sans_execution(projet):
    for blob in projet["quarantine"].glob("*" + SUFFIXE):
        assert MARQUEUR not in blob.read_bytes() and b"CVAULT" not in blob.read_bytes()
        if sys.platform != "win32":
            assert not stat.S_IMODE(blob.stat().st_mode) & 0o333, "lecture seule, aucun bit d'exécution"


def test_originaux_intacts_et_contenu_restituable(projet):
    for e in projet["q"].lister():
        original = projet["samples"] / e["nom"]
        assert original.exists() and sha256_file(original) == e["sha256"]
        assert projet["q"].lire_contenu(e["id"]) == original.read_bytes()


def test_trace(projet):
    journal = (projet["logs"] / "quarantaine.log").read_text(encoding="utf-8")
    assert journal.count("| QUARANTAINE |") == 2 and "regles=SIG-01" in journal and "regles=SIG-02" in journal
    for e in projet["q"].lister():
        assert projet["q"].details(e["id"])["historique"][0]["action"] == "ISOLEMENT"


def test_classement_csv(projet):
    with open(projet["reports"] / "classement.csv", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    assert [r["verdict"] for r in rows] == ["MALVEILLANT", "MALVEILLANT", "SAIN", "SAIN", "SAIN"]


# --- Dédoublonnage -------------------------------------------------------
def test_meme_fichier_stocke_une_fois(q, moteur):
    a, b = isoler(q, moteur, MARQUEUR), isoler(q, moteur, MARQUEUR, "autre_nom.txt")
    assert a == b and q.details(a)["occurrences"] == 2 and len(q.lister()) == 1


def test_relance_du_scan_sans_doublon(projet):
    assert main(projet["args"]) == 0
    assert len(projet["q"].lister()) == 2 and all(e["occurrences"] == 2 for e in projet["q"].lister())


# --- Cycle de vie --------------------------------------------------------
def test_liberer_restaure_le_fichier_identique(q, moteur, tmp_path):
    id_ = isoler(q, moteur, b"CV " + MARQUEUR)
    cible = q.liberer(id_, tmp_path / "liberes", "faux positif vérifié par l'équipe RH")
    assert cible.read_bytes() == b"CV " + MARQUEUR
    d = q.details(id_)
    assert d["statut"] == LIBERE and d["historique"][-1]["action"] == "LIBERATION"
    assert not (q.dossier / f"{id_}{SUFFIXE}").exists()


def test_liberer_motif_obligatoire(q, moteur, tmp_path):
    with pytest.raises(ErreurQuarantaine, match="motif"):
        q.liberer(isoler(q, moteur, MARQUEUR), tmp_path / "l", "  ")


def test_liberer_ajoute_a_la_liste_blanche(q, moteur, tmp_path):
    id_ = isoler(q, moteur, b"faux positif " + MARQUEUR)
    q.liberer(id_, tmp_path / "l", "erreur de détection", liste_blanche=tmp_path / "blanche.txt")
    assert q.details(id_)["sha256"] in (tmp_path / "blanche.txt").read_text()


def test_liberer_refuse_si_altere(q, moteur, tmp_path):
    id_ = isoler(q, moteur, MARQUEUR)
    blob = q.dossier / f"{id_}{SUFFIXE}"
    os.chmod(blob, 0o600)
    data = bytearray(blob.read_bytes())
    data[-1] ^= 1
    blob.write_bytes(bytes(data))
    with pytest.raises(ErreurQuarantaine, match="altéré"):
        q.liberer(id_, tmp_path / "l", "test")
    assert q.details(id_)["statut"] == EN_QUARANTAINE


def test_supprimer(q, moteur):
    id_ = isoler(q, moteur, MARQUEUR)
    q.supprimer(id_, "malware confirmé")
    assert q.details(id_)["statut"] == SUPPRIME and q.lister() == []
    with pytest.raises(ErreurQuarantaine, match="n'est plus en quarantaine"):
        q.supprimer(id_, "deux fois")


def test_purger_les_elements_expires(q, moteur):
    id_ = isoler(q, moteur, MARQUEUR)
    assert q.purger() == []
    assert q.purger(maintenant() + timedelta(days=31)) == [id_]
    assert q.details(id_)["statut"] == EXPIRE


def test_verifier(q, moteur):
    a, b = isoler(q, moteur, MARQUEUR), isoler(q, moteur, b"x " + MARQUEUR)
    os.chmod(q.dossier / f"{a}{SUFFIXE}", 0o600)
    (q.dossier / f"{a}{SUFFIXE}").write_bytes(b"remplace")
    os.chmod(q.dossier / f"{b}{SUFFIXE}", 0o600)
    (q.dossier / f"{b}{SUFFIXE}").unlink()
    assert {r["id"]: r["etat"] for r in q.verifier()} == {a: "ALTERE", b: "MANQUANT"}


def test_mauvaise_cle_ne_dechiffre_pas(q, moteur):
    id_ = isoler(q, moteur, MARQUEUR)
    autre = Quarantaine(q.dossier, q.journal, cle=b"z" * 32)
    with pytest.raises(ErreurQuarantaine, match="altéré"):
        autre.lire_contenu(id_)


def test_cle_depuis_environnement(tmp_path, monkeypatch, moteur):
    import base64
    monkeypatch.setenv("CVAULT_QUARANTAINE_CLE", base64.b64encode(b"e" * 32).decode())
    q1 = Quarantaine(tmp_path / "q", Journal(tmp_path / "j"))
    id_ = isoler(q1, moteur, MARQUEUR)
    assert not (tmp_path / "q" / ".cle").exists()
    assert Quarantaine(tmp_path / "q", Journal(tmp_path / "j"), cle=b"e" * 32).lire_contenu(id_) == MARQUEUR


def test_identifiant_invalide(q):
    with pytest.raises(ErreurQuarantaine, match="identifiant"):
        q.details("../../etc/passwd")


def test_fichier_modifie_apres_analyse(q, moteur, tmp_path):
    f = tmp_path / "cv.txt"
    f.write_bytes(MARQUEUR)
    r = moteur.analyser_fichier(f)
    f.write_bytes(b"autre contenu")
    with pytest.raises(ErreurQuarantaine, match="a changé"):
        q.isoler(r)


@pytest.mark.parametrize("nom, attendu", [("../../etc/passwd", "passwd"), ("C:\\Windows\\x.exe", "x.exe"), ("", "fichier")])
def test_nom_sur(nom, attendu):
    assert nom_sur(nom) == attendu


# --- Ligne de commande ---------------------------------------------------
def _cli(projet, *args):
    return main(["quarantaine", *args, "--quarantine", str(projet["quarantine"]), "--logs", str(projet["logs"]),
                 "--config", str(projet["quarantine"].parent / "x.toml")])


def test_cli_cycle_complet(projet, capsys):
    ids = [e["id"] for e in projet["q"].lister()]
    capsys.readouterr()
    assert _cli(projet, "lister") == 0
    sortie = capsys.readouterr().out
    assert all(i in sortie for i in ids)
    assert _cli(projet, "verifier") == 0
    assert _cli(projet, "liberer", ids[0]) == 3, "motif obligatoire"
    assert _cli(projet, "liberer", ids[0], "--motif", "test", "--destination", str(projet["reports"] / "lib")) == 0
    assert _cli(projet, "supprimer", ids[1], "--motif", "confirmé") == 0
    assert projet["q"].lister() == []
    assert _cli(projet, "details", "inconnu") == 3


def test_fichier_env(tmp_path, monkeypatch):
    from cvault.config import charger_env
    monkeypatch.setenv("CVAULT_ADMIN_CLE", "x")   # mémorise l état initial pour le restaurer
    monkeypatch.delenv("CVAULT_ADMIN_CLE")
    monkeypatch.setenv("CVAULT_API_CLE", "deja-definie")
    (tmp_path / ".env").write_text('# commentaire\nCVAULT_API_CLE=autre\nCVAULT_ADMIN_CLE="abc"\nAUTRE=x\nCVAULT_CLAMAV=\n',
                                   encoding="utf-8")
    charger_env(tmp_path / ".env")
    import os
    assert os.environ["CVAULT_API_CLE"] == "deja-definie" and os.environ["CVAULT_ADMIN_CLE"] == "abc"
    assert "AUTRE" not in os.environ
