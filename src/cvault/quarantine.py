"""Quarantaine chiffrée avec cycle de vie.

Stockage
- Le fichier isolé est CHIFFRÉ (AES-256-GCM) dans quarantine/<id>.qtn :
  * il ne peut être ni ouvert ni exécuté par erreur ;
  * l'antivirus du serveur ne le supprime pas (le contenu n'est plus reconnaissable) ;
  * les données personnelles (un CV !) restent confidentielles (loi 09-08) ;
  * GCM authentifie le contenu : toute modification du fichier chiffré est détectée.
- La clé vient de CVAULT_QUARANTAINE_CLE (base64, 32 octets) ; à défaut, une clé est
  générée dans quarantine/.cle (droits 0600) au premier usage.
- Les informations (empreinte, verdict, score, détections, origine...) sont dans une
  base SQLite : quarantine/quarantaine.db.

Cycle de vie        EN_QUARANTAINE --liberer--> LIBERE     (faux positif, motif obligatoire)
                                    --supprimer--> SUPPRIME
                                    --purger----> EXPIRE    (après la durée de conservation)
- Dédoublonnage : un même fichier (même empreinte) n'est stocké qu'une fois ; on compte les occurrences.
- Traçabilité : chaque action est enregistrée (date, action, auteur, motif) dans la table « actions »
  et dans logs/quarantaine.log.
- L'original n'est jamais déplacé ni modifié.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .hashing import sha256_bytes
from .scanner import MALVEILLANT, SUSPECT, Resultat

SUFFIXE = ".qtn"
DROITS = 0o400
NIVEAUX = {"suspect": (SUSPECT, MALVEILLANT), "malveillant": (MALVEILLANT,), "aucun": ()}
EN_QUARANTAINE, LIBERE, SUPPRIME, EXPIRE = "EN_QUARANTAINE", "LIBERE", "SUPPRIME", "EXPIRE"

SCHEMA = """
CREATE TABLE IF NOT EXISTS elements (
    id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, nom TEXT NOT NULL, taille INTEGER NOT NULL,
    verdict TEXT NOT NULL, score INTEGER NOT NULL, detections TEXT NOT NULL,
    source TEXT NOT NULL, origine TEXT NOT NULL, statut TEXT NOT NULL,
    date_entree TEXT NOT NULL, date_expiration TEXT NOT NULL, occurrences INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_sha ON elements(sha256, statut);
CREATE TABLE IF NOT EXISTS actions (
    id_element TEXT NOT NULL, date TEXT NOT NULL, action TEXT NOT NULL, acteur TEXT NOT NULL, motif TEXT NOT NULL
);
"""


class ErreurQuarantaine(Exception):
    pass


def maintenant() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def nom_sur(nom: str) -> str:
    """Nom sans chemin ni caractère dangereux (un nom reçu peut contenir '../')."""
    base = re.split(r"[\\/]", nom)[-1] or "fichier"
    return re.sub(r"[^A-Za-z0-9._-]", "_", base)[:100]


class Journal:
    def __init__(self, fichier: Path):
        self.fichier = Path(fichier)
        self.fichier.parent.mkdir(parents=True, exist_ok=True)

    def ecrire(self, evenement: str, **champs) -> str:
        ligne = " | ".join([maintenant().isoformat(), evenement] + [f"{k}={v}" for k, v in champs.items()])
        with open(self.fichier, "a", encoding="utf-8") as f:
            f.write(ligne + "\n")
        return ligne


def charger_cle(dossier: Path) -> bytes:
    """Clé AES-256 : variable d'environnement, sinon fichier .cle (créé au premier usage)."""
    env = os.environ.get("CVAULT_QUARANTAINE_CLE")
    if env:
        cle = base64.b64decode(env)
        if len(cle) != 32:
            raise ErreurQuarantaine("CVAULT_QUARANTAINE_CLE doit contenir 32 octets encodés en base64")
        return cle
    fichier = dossier / ".cle"
    if not fichier.exists():
        try:                                   # « x » : si deux services démarrent ensemble, une seule clé est créée
            with open(fichier, "xb") as f:
                f.write(base64.b64encode(AESGCM.generate_key(bit_length=256)))
            os.chmod(fichier, 0o600)
        except FileExistsError:
            pass
    return base64.b64decode(fichier.read_bytes())


class Quarantaine:
    def __init__(self, dossier: Path, journal: Journal, niveau: str = "suspect", retention_jours: int = 30,
                 cle: bytes | None = None):
        self.dossier = Path(dossier)
        self.dossier.mkdir(parents=True, exist_ok=True)
        self.journal = journal
        self.verdicts = NIVEAUX[niveau]
        self.retention = timedelta(days=retention_jours)
        self._aes = AESGCM(cle or charger_cle(self.dossier))
        with closing(self._db()) as c, c:
            c.executescript(SCHEMA)

    # --- outils internes --------------------------------------------------
    def _db(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.dossier / "quarantaine.db", timeout=30)
        c.row_factory = sqlite3.Row
        return c

    def _fichier(self, id_: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{16}", id_):
            raise ErreurQuarantaine(f"identifiant invalide : {id_!r}")
        return self.dossier / f"{id_}{SUFFIXE}"

    def _action(self, c, id_: str, action: str, acteur: str, motif: str = "") -> None:
        c.execute("INSERT INTO actions VALUES (?, ?, ?, ?, ?)", (id_, maintenant().isoformat(), action, acteur, motif))

    def chiffrer(self, contenu: bytes, id_: str) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + self._aes.encrypt(nonce, contenu, id_.encode())   # l'identifiant est authentifié aussi

    def dechiffrer(self, blob: bytes, id_: str) -> bytes:
        return self._aes.decrypt(blob[:12], blob[12:], id_.encode())

    # --- entrée en quarantaine --------------------------------------------
    def doit_isoler(self, r: Resultat) -> bool:
        return r.verdict in self.verdicts

    def isoler(self, r: Resultat, contenu: bytes | None = None, source: str = "scan", acteur: str = "systeme") -> str | None:
        """Isole un fichier signalé. Retourne l'identifiant de quarantaine (ou None)."""
        if not self.doit_isoler(r):
            return None
        if contenu is None:
            contenu = Path(r.chemin).read_bytes()
        if sha256_bytes(contenu) != r.sha256:
            raise ErreurQuarantaine(f"{r.fichier} a changé depuis son analyse : isolement annulé")
        origine = r.chemin or "(reçu en mémoire)"
        with closing(self._db()) as c, c:
            existant = c.execute("SELECT id FROM elements WHERE sha256 = ? AND statut = ?",
                                 (r.sha256, EN_QUARANTAINE)).fetchone()
            if existant:                                       # dédoublonnage
                c.execute("UPDATE elements SET occurrences = occurrences + 1 WHERE id = ?", (existant["id"],))
                self._action(c, existant["id"], "NOUVELLE_OCCURRENCE", acteur, f"{source} : {r.fichier}")
                self.journal.ecrire("NOUVELLE_OCCURRENCE", id=existant["id"], fichier=r.fichier, sha256=r.sha256)
                return existant["id"]
            id_ = secrets.token_hex(8)
            f = self._fichier(id_)
            f.write_bytes(self.chiffrer(contenu, id_))
            os.chmod(f, DROITS)
            entree = maintenant()
            dets = json.dumps([{"id": d.id, "nom": d.nom, "score": d.score, "confiance": d.confiance,
                               "detail": d.detail[:300]} for d in r.detections], ensure_ascii=False)
            c.execute("INSERT INTO elements VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)",
                      (id_, r.sha256, nom_sur(r.fichier), r.taille, r.verdict, r.score, dets, source, origine,
                       EN_QUARANTAINE, entree.isoformat(), (entree + self.retention).isoformat()))
            self._action(c, id_, "ISOLEMENT", acteur, f"{r.verdict} score {r.score} ({','.join(r.regles)})")
        self.journal.ecrire("QUARANTAINE", id=id_, fichier=r.fichier, sha256=r.sha256, verdict=r.verdict,
                            score=r.score, regles=",".join(r.regles), source=source)
        return id_

    def isoler_tous(self, resultats: list[Resultat], acteur: str = "systeme") -> list[str]:
        return [i for i in (self.isoler(r, source="scan", acteur=acteur) for r in resultats if r.chemin) if i]

    # --- consultation ------------------------------------------------------
    def lister(self, statut: str | None = EN_QUARANTAINE) -> list[dict]:
        with closing(self._db()) as c:
            req = "SELECT * FROM elements" + (" WHERE statut = ?" if statut else "") + " ORDER BY date_entree DESC"
            lignes = [dict(x) for x in c.execute(req, (statut,) if statut else ())]
        for d in lignes:
            d["detections"] = json.loads(d["detections"])
        return lignes

    def details(self, id_: str) -> dict:
        self._fichier(id_)
        with closing(self._db()) as c:
            e = c.execute("SELECT * FROM elements WHERE id = ?", (id_,)).fetchone()
            if not e:
                raise ErreurQuarantaine(f"élément inconnu : {id_}")
            d = dict(e)
            d["detections"] = json.loads(d["detections"])
            d["historique"] = [dict(a) for a in c.execute(
                "SELECT date, action, acteur, motif FROM actions WHERE id_element = ? ORDER BY rowid", (id_,))]
        return d

    def lire_contenu(self, id_: str) -> bytes:
        """Déchiffre et vérifie un élément (lève ErreurQuarantaine si altéré)."""
        e = self.details(id_)
        try:
            contenu = self.dechiffrer(self._fichier(id_).read_bytes(), id_)
        except FileNotFoundError as ex:
            raise ErreurQuarantaine(f"{id_} : fichier chiffré manquant") from ex
        except InvalidTag as ex:
            raise ErreurQuarantaine(f"{id_} : fichier chiffré altéré (authentification GCM invalide)") from ex
        if sha256_bytes(contenu) != e["sha256"]:
            raise ErreurQuarantaine(f"{id_} : empreinte différente après déchiffrement")
        return contenu

    # --- décisions ----------------------------------------------------------
    def _changer_statut(self, id_: str, statut: str, action: str, acteur: str, motif: str) -> dict:
        e = self.details(id_)
        if e["statut"] != EN_QUARANTAINE:
            raise ErreurQuarantaine(f"{id_} n'est plus en quarantaine (statut {e['statut']})")
        f = self._fichier(id_)
        if f.exists():
            os.chmod(f, 0o600)
            f.unlink()
        with closing(self._db()) as c, c:
            c.execute("UPDATE elements SET statut = ? WHERE id = ?", (statut, id_))
            self._action(c, id_, action, acteur, motif)
        self.journal.ecrire(action, id=id_, fichier=e["nom"], sha256=e["sha256"], acteur=acteur, motif=motif)
        return e

    def liberer(self, id_: str, destination: Path, motif: str, acteur: str = "admin",
                liste_blanche: Path | None = None) -> Path:
        """Faux positif : restaure le fichier (après vérification) et, si demandé, l'ajoute à la liste blanche."""
        if not motif.strip():
            raise ErreurQuarantaine("un motif est obligatoire pour libérer un fichier")
        contenu = self.lire_contenu(id_)                      # vérifie l'intégrité AVANT de restaurer
        e = self.details(id_)
        destination = Path(destination)
        destination.mkdir(parents=True, exist_ok=True)
        cible = destination / f"{id_}_{e['nom']}"
        if cible.exists():
            raise ErreurQuarantaine(f"{cible} existe déjà")
        cible.write_bytes(contenu)
        os.chmod(cible, 0o644)
        if liste_blanche:
            liste_blanche = Path(liste_blanche)
            liste_blanche.parent.mkdir(parents=True, exist_ok=True)
            with open(liste_blanche, "a", encoding="utf-8") as f:
                f.write(f"{e['sha256']}\n")
            motif += " ; ajouté à la liste blanche"
        self._changer_statut(id_, LIBERE, "LIBERATION", acteur, motif)
        return cible

    def supprimer(self, id_: str, motif: str, acteur: str = "admin") -> None:
        if not motif.strip():
            raise ErreurQuarantaine("un motif est obligatoire pour supprimer un fichier")
        self._changer_statut(id_, SUPPRIME, "SUPPRESSION", acteur, motif)

    def purger(self, date: datetime | None = None) -> list[str]:
        """Supprime les éléments dont la durée de conservation est dépassée."""
        date = date or maintenant()
        expires = [e["id"] for e in self.lister() if datetime.fromisoformat(e["date_expiration"]) <= date]
        for id_ in expires:
            self._changer_statut(id_, EXPIRE, "EXPIRATION", "systeme", "durée de conservation dépassée")
        return expires

    def verifier(self) -> list[dict]:
        """Vérifie chaque élément en quarantaine : déchiffrement authentifié + empreinte."""
        rapport = []
        for e in self.lister():
            try:
                self.lire_contenu(e["id"])
                etat = "INTACT"
            except ErreurQuarantaine as ex:
                etat = "MANQUANT" if "manquant" in str(ex) else "ALTERE"
            rapport.append({"id": e["id"], "nom": e["nom"], "etat": etat})
        return rapport
