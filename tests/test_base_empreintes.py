"""Base d'empreintes MalwareBazaar (SQLite) : import, recherche, intégration à SIG-01."""

import io
import zipfile

import pytest

from cvault.base_empreintes import BaseEmpreintes, construire_base
from cvault.hashing import sha256_bytes
from cvault.rules import RegleInvalide, charger_regles
from cvault.scanner import MoteurDetection

CIBLE = b"faux echantillon : contenu inoffensif dont l'empreinte figure dans la base"
ENTETE = ('# MalwareBazaar recent malware samples (CSV)\n'
          '# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess",'
          '"mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"\n')


def ligne(h, famille="AgentTesla", type_="exe", date="2026-12-01 10:00:00"):
    return (f'"{date}", "{h}", "md5", "sha1", "abuse_ch", "facture.exe", "{type_}", '
            f'"application/x-dosexec", "{famille}", "n/a", "n/a", "n/a", "n/a", "n/a"\n')


@pytest.fixture()
def export(tmp_path):
    f = tmp_path / "recent.csv"
    f.write_text(ENTETE + ligne(sha256_bytes(CIBLE)) + ligne("ab" * 32, "n/a", "elf") + ligne("ab" * 32)
                 + "ligne sans empreinte\n# Number of entries: 3\n", encoding="utf-8")
    return f


def test_import_csv_malwarebazaar(export, tmp_path):
    stats = construire_base(export, tmp_path / "mb.db", "MalwareBazaar")
    assert (stats["lues"], stats["nouvelles"], stats["doublons"], stats["ignorees"]) == (3, 2, 1, 1)
    b = BaseEmpreintes(tmp_path / "mb.db")
    assert len(b) == 2
    assert b.chercher(sha256_bytes(CIBLE)) == {"famille": "AgentTesla", "type": "exe", "vu_le": "2026-12-01",
                                               "source": "MalwareBazaar"}
    assert b.chercher("ab" * 32)["famille"] is None            # « n/a » = famille inconnue
    assert b.chercher("cd" * 32) is None and b.chercher("pas-hex") is None


def test_import_incremental_et_zip(export, tmp_path):
    construire_base(export, tmp_path / "mb.db")
    archive = tmp_path / "full.csv.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("full.csv", ENTETE + ligne("ef" * 32, "Mirai", "elf") + ligne(sha256_bytes(CIBLE)))
    stats = construire_base(archive, tmp_path / "mb.db")
    assert (stats["nouvelles"], stats["empreintes"]) == (1, 3)
    assert not (tmp_path / "mb.db.tmp").exists()


def test_sig01_utilise_la_base_avec_la_famille(export, tmp_path):
    (tmp_path / "listes").mkdir()
    construire_base(export, tmp_path / "listes" / "malwarebazaar.db", "MalwareBazaar")
    (tmp_path / "r.json").write_text('{"regles": [{"id": "SIG-01", "type": "sha256", "valeurs": [],'
                                     ' "fichiers": ["listes/*.txt", "listes/*.db"]}]}', encoding="utf-8")
    regles = charger_regles(tmp_path / "r.json")
    assert regles[0].nombre == 2
    r = MoteurDetection(regles).analyser_contenu(CIBLE, "facture.pdf")
    assert r.decisif and r.score == 100
    assert "famille AgentTesla" in r.detections[0].detail
    assert MoteurDetection(regles).analyser_contenu(b"autre", "x.txt").verdict == "SAIN"


def test_base_avec_type_motif_refusee(export, tmp_path):
    (tmp_path / "listes").mkdir()
    construire_base(export, tmp_path / "listes" / "mb.db")
    (tmp_path / "r.json").write_text('{"regles": [{"id": "X", "type": "motif", "valeurs": ["a"],'
                                     ' "fichiers": ["listes/*.db"]}]}', encoding="utf-8")
    with pytest.raises(RegleInvalide):
        charger_regles(tmp_path / "r.json")


def test_base_ouverte_en_lecture_seule(export, tmp_path):
    construire_base(export, tmp_path / "mb.db")
    b = BaseEmpreintes(tmp_path / "mb.db")
    import sqlite3
    with pytest.raises(sqlite3.OperationalError):
        b._c.execute("DELETE FROM empreintes")


def test_commande_chercher(export, tmp_path, capsys):
    from cvault.__main__ import main
    (tmp_path / "listes").mkdir()
    construire_base(export, tmp_path / "listes" / "malwarebazaar.db", "MalwareBazaar")
    (tmp_path / "r.json").write_text('{"regles": [{"id": "SIG-01", "type": "sha256", "valeurs": [],'
                                     ' "fichiers": ["listes/*.db"]}]}', encoding="utf-8")
    code = main(["chercher", sha256_bytes(CIBLE), "cd" * 32, "--regles", str(tmp_path / "r.json"),
                 "--config", str(tmp_path / "absent.toml"), "--logs", str(tmp_path / "l")])
    sortie = capsys.readouterr().out
    assert code == 2 and "CONNU" in sortie and "AgentTesla" in sortie and "inconnu" in sortie
