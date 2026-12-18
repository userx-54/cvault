"""Journal des analyses (SQLite) : une ligne par fichier analysé.

Sert au tableau de bord de l'administrateur (combien de fichiers, quels verdicts,
quelles règles se déclenchent le plus...) et à la traçabilité : on peut retrouver
quand un fichier a été vu, par quel canal (scan, api) et avec quel résultat.

On n'enregistre que des métadonnées (nom, empreinte, score...), jamais le contenu.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    date        TEXT NOT NULL,
    source      TEXT NOT NULL,          -- scan, api, demo, evaluation
    fichier     TEXT NOT NULL,
    taille      INTEGER,
    sha256      TEXT,
    type_reel   TEXT,
    score       INTEGER,
    verdict     TEXT NOT NULL,
    decisif     INTEGER,
    regles      TEXT,                   -- liste JSON des identifiants de règles
    familles    TEXT,                   -- liste JSON des familles de malwares (MalwareBazaar, ClamAV)
    duree_ms    REAL,
    quarantaine TEXT
);
CREATE INDEX IF NOT EXISTS idx_analyses_date ON analyses(date);
CREATE INDEX IF NOT EXISTS idx_analyses_sha ON analyses(sha256);
"""


def maintenant() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def familles_de(resultat) -> list[str]:
    """Famille de malware lisible dans le détail d'une signature (ex. « famille AgentTesla »)."""
    out = []
    for d in resultat.detections:
        if "famille " in d.detail and "famille inconnue" not in d.detail:
            out.append(d.detail.split("famille ", 1)[1].split(",")[0].strip())
        elif d.id == "CLAM-01":
            out.append(d.detail.split(":")[-1].replace("FOUND", "").strip() or "ClamAV")
    return sorted(set(out))


class Historique:
    def __init__(self, chemin: Path):
        self.chemin = Path(chemin)
        self.chemin.parent.mkdir(parents=True, exist_ok=True)
        self._verrou = threading.Lock()
        with self._connexion() as c:
            c.executescript(SCHEMA)

    def _connexion(self):
        c = sqlite3.connect(self.chemin, timeout=10)
        c.row_factory = sqlite3.Row
        return c

    def enregistrer(self, resultat, source: str, quarantaine: str | None = None) -> None:
        ligne = (maintenant(), source, resultat.fichier, resultat.taille, resultat.sha256, resultat.type_reel,
                 resultat.score, resultat.verdict, int(resultat.decisif), json.dumps(resultat.regles),
                 json.dumps(familles_de(resultat)), getattr(resultat, "duree_ms", None), quarantaine)
        with self._verrou, self._connexion() as c:
            c.execute("INSERT INTO analyses (date, source, fichier, taille, sha256, type_reel, score, verdict, "
                      "decisif, regles, familles, duree_ms, quarantaine) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", ligne)

    def enregistrer_tous(self, resultats, source: str, ids_quarantaine: dict | None = None) -> None:
        ids_quarantaine = ids_quarantaine or {}
        for r in resultats:
            self.enregistrer(r, source, ids_quarantaine.get(r.sha256))

    # --- lecture (tableau de bord) ---------------------------------------
    @staticmethod
    def _filtres(verdict: str | None, recherche: str | None) -> tuple[str, list]:
        conditions, params = [], []
        if verdict:
            conditions.append("verdict = ?")
            params.append(verdict)
        if recherche:                           # nom de fichier (contient) ou début d'empreinte
            conditions.append("(fichier LIKE ? ESCAPE '\\' OR sha256 LIKE ? ESCAPE '\\')")
            motif = recherche.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params += [f"%{motif}%", f"{motif.lower()}%"]
        return (" WHERE " + " AND ".join(conditions) if conditions else ""), params

    def compter(self, verdict: str | None = None, recherche: str | None = None) -> int:
        clause, params = self._filtres(verdict, recherche)
        with self._connexion() as c:
            return c.execute("SELECT COUNT(*) FROM analyses" + clause, params).fetchone()[0]

    def comptes_verdicts(self, recherche: str | None = None) -> dict[str, int]:
        clause, params = self._filtres(None, recherche)
        with self._connexion() as c:
            return dict(c.execute("SELECT verdict, COUNT(*) FROM analyses" + clause + " GROUP BY verdict", params))

    def par_id(self, id_: int) -> dict | None:
        with self._connexion() as c:
            x = c.execute("SELECT * FROM analyses WHERE id = ?", (id_,)).fetchone()
        if x is None:
            return None
        d = dict(x)
        d["regles"], d["familles"] = json.loads(d["regles"] or "[]"), json.loads(d["familles"] or "[]")
        return d

    def meme_empreinte(self, sha256: str, sauf: int, limite: int = 20) -> list[dict]:
        with self._connexion() as c:
            return [dict(x) for x in c.execute("SELECT id, date, source, fichier, verdict, score FROM analyses "
                                               "WHERE sha256 = ? AND id != ? ORDER BY date DESC LIMIT ?",
                                               (sha256, sauf, limite))]

    def dernieres(self, limite: int = 100, verdict: str | None = None, recherche: str | None = None,
                  decalage: int = 0) -> list[dict]:
        clause, params = self._filtres(verdict, recherche)
        req = "SELECT * FROM analyses" + clause + " ORDER BY date DESC, id DESC LIMIT ? OFFSET ?"
        with self._connexion() as c:
            lignes = [dict(x) for x in c.execute(req, tuple(params) + (limite, max(0, decalage)))]
        for d in lignes:
            d["regles"] = json.loads(d["regles"] or "[]")
            d["familles"] = json.loads(d["familles"] or "[]")
        return lignes

    def par_jour(self, jours: int = 14) -> dict[str, dict]:
        """Nombre d'analyses par jour (UTC) et par verdict sur les « jours » derniers jours."""
        depuis = (datetime.now(timezone.utc) - timedelta(days=jours)).isoformat(timespec="seconds")
        with self._connexion() as c:
            lignes = c.execute("SELECT substr(date, 1, 10), verdict, COUNT(*) FROM analyses WHERE date >= ? "
                               "GROUP BY 1, 2", (depuis,)).fetchall()
        out: dict[str, dict] = {}
        for jour, verdict, n in lignes:
            out.setdefault(jour, {})[verdict] = n
        return out

    def statistiques(self, jours: int = 7) -> dict:
        depuis = (datetime.now(timezone.utc) - timedelta(days=jours)).isoformat(timespec="seconds")
        hier = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
        with self._connexion() as c:
            total = c.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
            jour = c.execute("SELECT COUNT(*) FROM analyses WHERE date >= ?", (hier,)).fetchone()[0]
            verdicts = dict(c.execute("SELECT verdict, COUNT(*) FROM analyses GROUP BY verdict").fetchall())
            sources = dict(c.execute("SELECT source, COUNT(*) FROM analyses GROUP BY source").fetchall())
            par_jour = [dict(x) for x in c.execute(
                "SELECT substr(date, 1, 10) AS jour, COUNT(*) AS total, "
                "SUM(verdict = 'MALVEILLANT') AS malveillant, SUM(verdict = 'SUSPECT') AS suspect "
                "FROM analyses WHERE date >= ? GROUP BY jour ORDER BY jour", (depuis,))]
            duree = c.execute("SELECT AVG(duree_ms), MAX(duree_ms) FROM analyses WHERE duree_ms IS NOT NULL").fetchone()
            regles, familles = {}, {}
            for ligne in c.execute("SELECT regles, familles FROM analyses WHERE verdict != 'SAIN'"):
                for r in json.loads(ligne[0] or "[]"):
                    regles[r] = regles.get(r, 0) + 1
                for f in json.loads(ligne[1] or "[]"):
                    familles[f] = familles.get(f, 0) + 1
        top = lambda d: sorted(d.items(), key=lambda x: (-x[1], x[0]))[:10]
        return {"total": total, "dernieres_24h": jour, "verdicts": verdicts, "sources": sources,
                "par_jour": par_jour, "duree_moyenne_ms": round(duree[0] or 0, 2), "duree_max_ms": duree[1] or 0,
                "top_regles": top(regles), "top_familles": top(familles)}
