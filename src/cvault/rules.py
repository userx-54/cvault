"""Règles de signatures, chargées depuis rules/signatures.json.

Chaque règle a un identifiant, un nom, une GRAVITÉ (score 1-100), une CONFIANCE
(certaine / forte / moyenne / faible), une CATÉGORIE (signature / heuristique)
et éventuellement une FAMILLE (voir scoring.py).

  sha256  l'empreinte du fichier figure dans une liste connue
          valeurs en ligne et/ou listes importées ("fichiers", jokers acceptés)
  motif   une séquence d'octets est présente dans le contenu

Les analyseurs spécialisés (PDF, Office, exécutables, archives, ClamAV, YARA) sont
dans le paquet analyseurs/ ; ils produisent les mêmes objets Detection.
"""

from __future__ import annotations

import json
import re
import sqlite3
from abc import ABC, abstractmethod
from pathlib import Path

from .base_empreintes import BaseEmpreintes
from .scoring import CATEGORIES, POIDS_CONFIANCE, Detection

HEX64 = re.compile(r"^[0-9a-f]{64}$")


class RegleInvalide(ValueError):
    """Le fichier de règles est mal formé."""


class Regle(ABC):
    type = ""
    score_defaut = 50
    confiance_defaut = "forte"
    categorie_defaut = "signature"

    def __init__(self, id_: str, nom: str, valeurs: list[str], score: int | None = None,
                 confiance: str | None = None, categorie: str | None = None, famille: str = ""):
        if not valeurs and not getattr(self, "bases", None):
            raise RegleInvalide(f"{id_} : la liste 'valeurs' est vide")
        score = self.score_defaut if score is None else score
        if not isinstance(score, int) or not 1 <= score <= 100:
            raise RegleInvalide(f"{id_} : le score doit être un entier entre 1 et 100")
        confiance = confiance or self.confiance_defaut
        categorie = categorie or self.categorie_defaut
        if confiance not in POIDS_CONFIANCE:
            raise RegleInvalide(f"{id_} : confiance inconnue '{confiance}' ({', '.join(POIDS_CONFIANCE)})")
        if categorie not in CATEGORIES:
            raise RegleInvalide(f"{id_} : catégorie inconnue '{categorie}' ({', '.join(CATEGORIES)})")
        self.id, self.nom, self.valeurs, self.score = id_, nom, valeurs, score
        self.confiance, self.categorie, self.famille = confiance, categorie, famille or id_

    @abstractmethod
    def verifier(self, contenu: bytes, empreinte: str, nom: str) -> str | None:
        """Retourne un détail (texte) si la règle se déclenche, sinon None."""

    def detecter(self, contenu: bytes, empreinte: str, nom: str) -> list[Detection]:
        detail = self.verifier(contenu, empreinte, nom)
        if not detail:
            return []
        return [Detection(self.id, self.nom, self.score, detail, self.confiance, self.categorie, self.famille)]

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.id} score={self.score} {self.confiance}>"


class RegleEmpreinte(Regle):
    """Empreinte SHA-256 connue : identification exacte du fichier."""
    type = "sha256"
    score_defaut = 100
    confiance_defaut = "certaine"      # même empreinte = même fichier : signature décisive

    def __init__(self, id_, nom, valeurs, score=None, confiance=None, categorie=None, famille="", bases=()):
        self.bases = list(bases)          # bases SQLite (MalwareBazaar), consultées sans tout charger
        valeurs = [v.strip().lower() for v in valeurs]
        for v in valeurs:
            if not HEX64.match(v):
                raise RegleInvalide(f"{id_} : empreinte SHA-256 invalide : {v[:70]!r}")
        super().__init__(id_, nom, valeurs, score, confiance, categorie, famille)
        self._ensemble = set(valeurs)

    @property
    def nombre(self) -> int:
        return len(self._ensemble) + sum(len(b) for b in self.bases)

    def verifier(self, contenu, empreinte, nom):
        if empreinte in self._ensemble:
            return "empreinte présente dans la liste"
        for b in self.bases:
            info = b.chercher(empreinte)
            if info:
                morceaux = [f"famille {info['famille']}" if info["famille"] else "famille inconnue"]
                if info["type"]:
                    morceaux.append(f"type {info['type']}")
                if info["vu_le"]:
                    morceaux.append(f"signalé le {info['vu_le']}")
                return f"malware connu de {info['source']} : " + ", ".join(morceaux)
        return None


class RegleMotif(Regle):
    """Séquence d'octets caractéristique présente dans le contenu."""
    type = "motif"
    score_defaut = 50

    def __init__(self, id_, nom, valeurs, score=None, confiance=None, categorie=None, famille=""):
        if any(not v for v in valeurs):
            raise RegleInvalide(f"{id_} : motif vide interdit")
        super().__init__(id_, nom, valeurs, score, confiance, categorie, famille)
        self._motifs = [(v, v.encode("utf-8").lower() if self.insensible else v.encode("utf-8")) for v in valeurs]

    insensible = False

    def verifier(self, contenu, empreinte, nom):
        donnees = contenu.lower() if self.insensible else contenu
        trouves = [texte for texte, octets in self._motifs if octets in donnees]
        return f"motif trouvé : {', '.join(trouves)}" if trouves else None


class RegleMotifInsensible(RegleMotif):
    """Comme motif, sans tenir compte des majuscules (commandes, scripts)."""
    type = "motif_i"
    insensible = True


TYPES: dict[str, type[Regle]] = {c.type: c for c in (RegleEmpreinte, RegleMotif, RegleMotifInsensible)}


def lire_liste_empreintes(chemin: Path) -> list[str]:
    out = []
    for n, ligne in enumerate(chemin.read_text(encoding="utf-8").splitlines(), start=1):
        ligne = ligne.strip()
        if ligne and not ligne.startswith("#"):
            if not HEX64.match(ligne.lower()):
                raise RegleInvalide(f"{chemin.name}, ligne {n} : empreinte invalide {ligne[:70]!r}")
            out.append(ligne.lower())
    return out


def charger_regles(chemin: Path) -> list[Regle]:
    chemin = Path(chemin)
    try:
        data = json.loads(chemin.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise RegleInvalide(f"{chemin} : JSON invalide ({e})") from e
    if not isinstance(data, dict) or not isinstance(data.get("regles"), list):
        raise RegleInvalide(f"{chemin} : clé 'regles' (liste) manquante")

    regles, ids = [], set()
    for i, r in enumerate(data["regles"], start=1):
        for cle in ("id", "type"):
            if cle not in r:
                raise RegleInvalide(f"règle n°{i} : clé '{cle}' manquante")
        if "valeurs" not in r and "fichiers" not in r:
            raise RegleInvalide(f"règle n°{i} : clé 'valeurs' manquante")
        if r["id"] in ids:
            raise RegleInvalide(f"identifiant en double : {r['id']}")
        if r["type"] not in TYPES:
            raise RegleInvalide(f"{r['id']} : type inconnu '{r['type']}' (attendu : {', '.join(TYPES)})")
        if not isinstance(r.get("valeurs", []), list) or not isinstance(r.get("fichiers", []), list):
            raise RegleInvalide(f"{r['id']} : 'valeurs' et 'fichiers' doivent être des listes")
        ids.add(r["id"])
        valeurs, bases = list(r.get("valeurs", [])), []
        for motif in r.get("fichiers", []):             # listes d'empreintes importées (MalwareBazaar...)
            for f in sorted(chemin.parent.glob(motif)):
                if f.suffix == ".db":
                    if r["type"] != "sha256":
                        raise RegleInvalide(f"{r['id']} : une base .db ne s'utilise qu'avec le type sha256")
                    try:
                        bases.append(BaseEmpreintes(f))
                    except sqlite3.Error as e:
                        raise RegleInvalide(f"{f.name} : base d'empreintes illisible ({e})") from e
                else:
                    valeurs += lire_liste_empreintes(f)
        if not valeurs and not bases and r.get("fichiers"):
            continue                                    # aucune liste importée pour l'instant
        options = {"bases": bases} if bases else {}
        regles.append(TYPES[r["type"]](r["id"], r.get("nom", r["id"]), valeurs, r.get("score"),
                                       r.get("confiance"), r.get("categorie"), r.get("famille", ""), **options))
    if not regles:
        raise RegleInvalide(f"{chemin} : aucune règle définie")
    return regles
