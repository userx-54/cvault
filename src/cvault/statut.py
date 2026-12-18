"""État de CVault : quels services répondent, et ce que contient l'installation.

Fonctionne sans accès au moteur Docker (pas de socket Docker monté : ce serait donner
au conteneur le contrôle de la machine). Chaque service est interrogé par le réseau :
- dans Docker Compose, par son nom de service (api, page, admin, demo, clamav) ;
- en local, sur 127.0.0.1.
"""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import urllib.error
import urllib.request
from pathlib import Path

DANS_DOCKER = Path("/.dockerenv").exists()


def _hote(service: str) -> str:
    return service if DANS_DOCKER else "127.0.0.1"


# service, port interne, chemin testé, adresse pour l'utilisateur (sur sa machine)
SERVICES = [
    ("api", 5000, "/api/v1/sante", "réseau interne (non exposée)"),
    ("page", 8002, "/", "http://127.0.0.1:8002"),
    ("admin", 8001, "/connexion", "http://127.0.0.1:8001"),
    ("demo", 8000, "/", "http://127.0.0.1:8000"),
]
NOMS = {"api": "API d'analyse", "page": "Vérifier un fichier", "admin": "Tableau de bord", "demo": "Site de démonstration (CV)",
        "clamav": "Antivirus ClamAV (option)"}


def _get(url: str, delai: float = 2.0) -> tuple[bool, bytes]:
    try:
        with urllib.request.urlopen(url, timeout=delai) as r:
            return True, r.read(200_000)
    except urllib.error.HTTPError as e:              # le service répond (ex. 404) : il tourne
        return True, b""
    except (OSError, ValueError):
        return False, b""


def _tcp(hote: str, port: int, delai: float = 2.0) -> bool:
    try:
        with socket.create_connection((hote, port), timeout=delai):
            return True
    except OSError:
        return False


def _compter(base: Path, requete: str) -> int | None:
    if not base.is_file():
        return None
    try:
        c = sqlite3.connect(f"{base.resolve().as_uri()}?mode=ro", uri=True, timeout=2)
        try:
            return c.execute(requete).fetchone()[0]
        finally:
            c.close()
    except sqlite3.Error:
        return None


def etat(racine: Path) -> dict:
    services, sante = [], None
    for nom, port, chemin, adresse in SERVICES:
        url = os.environ.get(f"CVAULT_URL_{nom.upper()}", f"http://{_hote(nom)}:{port}") + chemin
        ok, corps = _get(url)
        if nom == "api" and ok:
            try:
                sante = json.loads(corps)
            except ValueError:
                pass
        services.append({"service": nom, "nom": NOMS[nom], "actif": ok, "adresse": adresse})
    services.append({"service": "clamav", "nom": NOMS["clamav"], "actif": _tcp(_hote("clamav"), 3310, 1.0),
                     "adresse": "réseau interne"})
    infos = {"services": services, "dans_docker": DANS_DOCKER}
    if sante:
        infos["version"] = sante.get("version")
        infos["analyseurs"] = sante.get("analyseurs", [])
        infos["empreintes"] = sum(r.get("empreintes") or 0 for r in sante.get("regles", []))
        infos["avertissements"] = sante.get("avertissements", [])
    infos["mot_de_passe_admin"] = (racine / "donnees" / "admin.json").is_file()
    infos["quarantaine"] = _compter(racine / "quarantine" / "quarantaine.db",
                                    "SELECT COUNT(*) FROM elements WHERE statut = 'EN_QUARANTAINE'")
    infos["analyses"] = _compter(racine / "logs" / "analyses.db", "SELECT COUNT(*) FROM analyses")
    return infos


def afficher(infos: dict) -> str:
    l = ["CVault - état", ""]
    for s in infos["services"]:
        l.append(f"  {'EN MARCHE' if s['actif'] else 'arrêté':<10} {s['nom']:<28} {s['adresse'] if s['actif'] else ''}")
    l.append("")
    if "version" in infos:
        l.append(f"  Version du moteur       {infos['version']}")
        l.append(f"  Analyseurs              {', '.join(infos['analyseurs'])}")
        l.append(f"  Malwares connus         {infos['empreintes']:,} empreintes".replace(",", " "))
        for a in infos["avertissements"]:
            l.append(f"  Avertissement           {a}")
    else:
        l.append("  L'API ne répond pas : démarrer CVault avec « docker compose up -d ».")
    if infos["quarantaine"] is not None:
        l.append(f"  En quarantaine          {infos['quarantaine']} fichier(s)")
    if infos["analyses"] is not None:
        l.append(f"  Analyses enregistrées   {infos['analyses']}")
    l.append(f"  Mot de passe admin      {'défini' if infos['mot_de_passe_admin'] else 'à choisir à la première visite du tableau de bord'}")
    return "\n".join(l)
