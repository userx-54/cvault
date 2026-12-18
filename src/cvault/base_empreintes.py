"""Base d'empreintes de malwares connus (export MalwareBazaar d'abuse.ch).

L'export complet de MalwareBazaar contient plus d'un million d'empreintes. Les charger
en mémoire à chaque démarrage serait lent et coûteux ; on les range donc dans une base
SQLite indexée :
- recherche d'une empreinte en quelques microsecondes (index B-arbre), sans tout charger ;
- base ouverte en LECTURE SEULE pendant l'analyse ;
- on garde aussi la famille du malware (ex. AgentTesla), son type et sa date de
  première observation, pour un rapport compréhensible.

La base ne contient AUCUN fichier malveillant : uniquement des empreintes et du texte.
"""

from __future__ import annotations

import csv
import io
import os
import re
import shutil
import sqlite3
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path

SHA256 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
EXTENSIONS_TEXTE = (".txt", ".csv", ".tsv", ".lst")
LOT = 50_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS empreintes (
    sha256  BLOB PRIMARY KEY,      -- 32 octets (deux fois plus compact que le texte hexadécimal)
    famille TEXT, type TEXT, vu_le TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta (cle TEXT PRIMARY KEY, valeur TEXT);
"""


class BaseEmpreintes:
    """Base ouverte en lecture seule (compatible avec un conteneur en lecture seule)."""

    def __init__(self, chemin: Path):
        self.chemin = Path(chemin)
        uri = self.chemin.resolve().as_uri() + "?mode=ro&immutable=1"
        self._c = sqlite3.connect(uri, uri=True, check_same_thread=False)
        self._verrou = threading.Lock()
        with self._verrou:
            self.nombre = self._c.execute("SELECT COUNT(*) FROM empreintes").fetchone()[0]
            self.meta = dict(self._c.execute("SELECT cle, valeur FROM meta"))

    def __len__(self) -> int:
        return self.nombre

    def chercher(self, empreinte: str) -> dict | None:
        try:
            cle = bytes.fromhex(empreinte)
        except ValueError:
            return None
        with self._verrou:
            ligne = self._c.execute("SELECT famille, type, vu_le FROM empreintes WHERE sha256 = ?",
                                    (cle,)).fetchone()
        if ligne is None:
            return None
        return {"famille": ligne[0], "type": ligne[1], "vu_le": ligne[2],
                "source": self.meta.get("source", self.chemin.name)}


def _lignes(source: Path):
    """Lit la source ligne par ligne (texte, CSV, ou ZIP de l'export « full ») sans tout charger."""
    if zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as zf:
            candidats = [i for i in zf.infolist()
                         if not i.is_dir() and i.filename.lower().endswith(EXTENSIONS_TEXTE)]
            if not candidats:
                raise ValueError(f"{source.name} : aucun fichier .txt/.csv dans l'archive")
            info = max(candidats, key=lambda i: i.file_size)
            with zf.open(info) as f:
                yield from io.TextIOWrapper(f, encoding="utf-8", errors="replace")
    else:
        with open(source, encoding="utf-8", errors="replace") as f:
            yield from f


def _valeur(v: str) -> str | None:
    v = v.strip()
    return None if v.lower() in ("", "n/a", "none", "null") else v[:80]


def lire_entrees(source: Path):
    """Produit (sha256, famille, type, date) pour chaque ligne utile.

    Format MalwareBazaar : "first_seen_utc","sha256_hash",...,"file_type_guess"(7e),...,"signature"(9e)
    Autres formats : la première empreinte SHA-256 trouvée sur la ligne.
    Les statistiques (lignes lues, ignorées) sont renvoyées à la fin par la valeur de retour.
    """
    lues = ignorees = 0
    for brut in _lignes(Path(source)):
        brut = brut.strip()
        if not brut or brut.startswith("#"):
            continue
        lues += 1
        try:
            champs = next(csv.reader([brut], skipinitialspace=True))
        except csv.Error:
            champs = []
        if len(champs) >= 9 and HEX64.match(champs[1].strip()):
            yield champs[1].strip().lower(), _valeur(champs[8]), _valeur(champs[6]), _valeur(champs[0][:10])
            continue
        m = SHA256.search(brut)
        if m:
            yield m.group(0).lower(), None, None, None
        else:
            ignorees += 1
    return lues, ignorees


def construire_base(source: Path, destination: Path, nom_source: str = "") -> dict:
    """Importe une source dans la base (ajout aux empreintes déjà présentes).

    La nouvelle base est construite dans un fichier temporaire puis remplace l'ancienne
    d'un coup : une API en cours d'exécution n'est jamais face à une base à moitié écrite.
    """
    source, destination = Path(source), Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_name(destination.name + ".tmp")
    if tmp.exists():
        tmp.unlink()
    if destination.exists():
        shutil.copyfile(destination, tmp)
    c = sqlite3.connect(tmp)
    try:
        c.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;" + SCHEMA)
        avant = c.execute("SELECT COUNT(*) FROM empreintes").fetchone()[0]
        lot, total = [], 0
        gen = lire_entrees(source)
        while True:
            try:
                h, famille, type_, date = next(gen)
            except StopIteration as fin:
                lues, ignorees = fin.value
                break
            lot.append((bytes.fromhex(h), famille, type_, date))
            total += 1
            if len(lot) >= LOT:
                c.executemany("INSERT OR IGNORE INTO empreintes VALUES (?, ?, ?, ?)", lot)
                lot.clear()
        if lot:
            c.executemany("INSERT OR IGNORE INTO empreintes VALUES (?, ?, ?, ?)", lot)
        apres = c.execute("SELECT COUNT(*) FROM empreintes").fetchone()[0]
        date = datetime.now(timezone.utc).isoformat(timespec="seconds")
        c.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)",
                      [("source", nom_source or source.name), ("mise_a_jour", date), ("empreintes", str(apres))])
        c.commit()
    finally:
        c.close()
    os.replace(tmp, destination)
    return {"source": nom_source or source.name, "destination": str(destination), "lignes": lues,
            "lues": total, "nouvelles": apres - avant, "empreintes": apres,
            "doublons": total - (apres - avant), "ignorees": ignorees}
