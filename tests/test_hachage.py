"""Tests du hachage : chaque fichier possède une empreinte calculée.

Lancement : docker compose run --rm tests   (ou : python -m pytest -v)
"""

import hashlib
import re
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cvault.hashing import hash_directory, sha256_file  # noqa: E402
from cvault.samples import EXEC_MAGIC, SAMPLES, generate  # noqa: E402

HEX64 = re.compile(r"^[0-9a-f]{64}$")


@pytest.fixture()
def samples(tmp_path):
    generate(tmp_path)
    return tmp_path


def test_cinq_fichiers_generes(samples):
    """Exactement 5 fichiers de test sont créés."""
    files = [p.name for p in samples.iterdir() if p.name != "manifest.json"]
    assert sorted(files) == sorted(SAMPLES)
    assert len(files) == 5


def test_fichiers_non_executables(samples):
    """Aucun bit d'exécution, aucun en-tête exécutable."""
    for name in SAMPLES:
        path = samples / name
        if sys.platform != "win32":
            mode = path.stat().st_mode
            assert not mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH), name
        head = path.read_bytes()[:8]
        assert not head.startswith(EXEC_MAGIC), name


def test_chaque_fichier_a_une_empreinte(samples):
    """Chaque fichier possède une empreinte SHA-256 valide."""
    results = hash_directory(samples)
    assert len(results) == 5
    for r in results:
        assert HEX64.match(r["sha256"]), r


def test_fichiers_caches_et_manifest_ignores(samples):
    """Les fichiers cachés (.gitkeep) et manifest.json ne sont pas analysés."""
    (samples / ".gitkeep").write_bytes(b"")
    noms = [r["fichier"] for r in hash_directory(samples)]
    assert ".gitkeep" not in noms and "manifest.json" not in noms


def test_empreinte_conforme_a_hashlib(samples):
    """Le hachage par blocs donne le même résultat que hashlib sur le contenu complet."""
    for name in SAMPLES:
        path = samples / name
        assert sha256_file(path) == hashlib.sha256(path.read_bytes()).hexdigest()


def test_generation_reproductible(tmp_path):
    """Deux générations donnent les mêmes empreintes (et donc tout poste)."""
    a, b = tmp_path / "a", tmp_path / "b"
    generate(a)
    generate(b)
    assert hash_directory(a) == hash_directory(b)


def test_empreintes_toutes_distinctes(samples):
    hashes = [r["sha256"] for r in hash_directory(samples)]
    assert len(set(hashes)) == len(hashes)


def test_code_source_n_execute_rien():
    """Contrôle statique - le code ne contient aucun appel d'exécution."""
    interdits = re.compile(r"\b(subprocess|os\.system|os\.popen|os\.exec\w*|exec\(|eval\()")
    for src in (ROOT / "src").rglob("*.py"):
        code = src.read_text(encoding="utf-8")
        assert not interdits.search(code), f"appel interdit dans {src.name}"


def test_aide_et_commandes_de_l_outil(capsys):
    """L'outil en ligne de commande (« cvault ») : aide, version, état."""
    from cvault.__main__ import main
    import pytest
    with pytest.raises(SystemExit) as e:
        main(["--help"])
    sortie = capsys.readouterr().out
    assert e.value.code == 0 and "docker compose up -d" in sortie and "status" in sortie and "preuve" in sortie
    assert main(["version"]) == 0 and "CVault" in capsys.readouterr().out


def test_status_sans_service(tmp_path, monkeypatch):
    from cvault import statut
    for nom in ("API", "PAGE", "ADMIN", "DEMO"):
        monkeypatch.setenv(f"CVAULT_URL_{nom}", "http://127.0.0.1:1")
    infos = statut.etat(tmp_path)
    assert not any(s["actif"] for s in infos["services"][:4]) and infos["mot_de_passe_admin"] is False
    texte = statut.afficher(infos)
    assert "arrêté" in texte and "docker compose up -d" in texte


def test_cle_api_creee_une_seule_fois(tmp_path, monkeypatch):
    from cvault.config import cle_api
    monkeypatch.delenv("CVAULT_API_CLE", raising=False)
    monkeypatch.setenv("CVAULT_CLES", str(tmp_path / "cles"))
    assert cle_api() == ""                                   # un client ne crée pas la clé
    cle = cle_api(creer=True)
    assert len(cle) == 48 and cle_api() == cle and cle_api(creer=True) == cle
    monkeypatch.setenv("CVAULT_API_CLE", "fixee")
    assert cle_api(creer=True) == "fixee"


def test_journal_sur_la_console_si_dossier_en_lecture_seule(tmp_path, monkeypatch):
    """Dans un conteneur en lecture seule sans volume de journaux, l'outil démarre quand même."""
    import logging
    from cvault import __main__ as m
    monkeypatch.setattr(logging.getLogger("cvault"), "handlers", [])
    lecture_seule = tmp_path / "ro"
    lecture_seule.mkdir()
    lecture_seule.chmod(0o500)
    try:
        log = m._setup_logging(lecture_seule / "logs")
        assert isinstance(log.handlers[0], logging.StreamHandler) and not isinstance(log.handlers[0], logging.FileHandler)
    finally:
        lecture_seule.chmod(0o700)
