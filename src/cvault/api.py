"""API web pour les développeurs.

  POST /api/v1/analyse   (formulaire multipart, champ « fichier », en-tête X-API-Key)
       -> verdict JSON : SAIN / SUSPECT / MALVEILLANT, score, détections,
          action conseillée : accepter / revue / refuser
          (revue aussi si l'analyse est incomplète : « analyse_incomplete » vaut alors true)
  GET  /api/v1/sante     -> état du service, version, règles et analyseurs chargés
  GET  /api/v1/quarantaine          (en-tête X-Admin-Key) -> éléments en quarantaine
  GET  /api/v1/quarantaine/<id>     (en-tête X-Admin-Key) -> détails et historique d'un élément

Principes de sécurité :
- le fichier reçu est analysé EN MÉMOIRE : un fichier sain n'est jamais écrit sur le disque ;
- un fichier signalé est écrit directement en quarantaine (lecture seule) ;
- clé d'API obligatoire (CVAULT_API_CLE, sinon cles/api.cle créé au premier démarrage), comparée en temps constant ;
- routes d'administration protégées par une seconde clé (CVAULT_ADMIN_CLE), désactivées sans elle ;
- le contenu en quarantaine n'est jamais renvoyé par l'API (la libération se fait en ligne de commande) ;
- taille maximale par fichier (api_taille_max dans config.toml) ;
- toutes les réponses, y compris les erreurs, sont en JSON.
"""

from __future__ import annotations

import hmac
import os
import re
import uuid
from pathlib import Path

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from . import __version__
from .config import Config, cle_api
from .historique import Historique
from .quarantine import ErreurQuarantaine, Journal, Quarantaine, nom_sur
from .scanner import MALVEILLANT, SAIN, SUSPECT, MoteurDetection

ACTIONS = {SAIN: "accepter", SUSPECT: "revue", MALVEILLANT: "refuser"}


def creer_app(config: Config, dossier_quarantaine: Path, dossier_logs: Path, cle: str | None = None,
              cle_admin: str | None = None) -> Flask:
    cle = cle if cle is not None else cle_api(creer=True)
    cle_admin = cle_admin if cle_admin is not None else os.environ.get("CVAULT_ADMIN_CLE", "")
    moteur = MoteurDetection.depuis_config(config)        # règles chargées une seule fois
    journal = Journal(Path(dossier_logs) / "api.log")
    historique = Historique(Path(dossier_logs) / "analyses.db")
    quarantaine = Quarantaine(dossier_quarantaine, Journal(Path(dossier_logs) / "quarantaine.log"),
                              config.quarantaine_niveau, config.quarantaine_retention_jours)

    app = Flask(__name__)
    app.json.ensure_ascii = False                  # accents lisibles dans les réponses JSON
    app.config["MAX_CONTENT_LENGTH"] = config.api_taille_max + 64 * 1024   # marge pour l'enveloppe multipart

    def erreur(code: int, message: str):
        return jsonify({"erreur": message, "code": code}), code

    @app.errorhandler(HTTPException)
    def erreur_http(e: HTTPException):
        messages = {404: "ressource introuvable", 405: "méthode non autorisée",
                    413: f"fichier trop volumineux (maximum {config.api_taille_max} octets)"}
        return erreur(e.code, messages.get(e.code, e.description))

    def admin_autorise() -> bool:
        fournie = request.headers.get("X-Admin-Key", "")
        return bool(cle_admin) and hmac.compare_digest(fournie.encode(), cle_admin.encode())

    def autorise() -> bool:
        if not cle:
            return True                       # mode développement : aucune clé configurée
        fournie = request.headers.get("X-API-Key", "")
        return hmac.compare_digest(fournie.encode(), cle.encode())

    @app.get("/api/v1/sante")
    def sante():
        return jsonify({"statut": "ok", "version": __version__,
                        "regles": [{"id": r.id, "nom": r.nom, "score": r.score, "confiance": r.confiance,
                                    "empreintes": getattr(r, "nombre", None)}
                                   for r in moteur.regles],
                        "analyseurs": [a.nom for a in moteur.analyseurs],
                        "avertissements": moteur.avertissements,
                        "seuils": {"suspect": config.seuil_suspect, "malveillant": config.seuil_malveillant},
                        "authentification": bool(cle)})

    @app.post("/api/v1/analyse")
    def analyse():
        if not autorise():
            journal.ecrire("REFUS_AUTH", ip=request.remote_addr)
            return erreur(401, "clé d'API absente ou invalide (en-tête X-API-Key)")
        f = request.files.get("fichier")
        if f is None:
            return erreur(400, "aucun fichier reçu : envoyer le champ multipart 'fichier'")
        contenu = f.read()                    # en mémoire uniquement
        if len(contenu) > config.api_taille_max:
            return erreur(413, f"fichier trop volumineux (maximum {config.api_taille_max} octets)")
        # Le moteur reçoit le nom ORIGINAL (sans le chemin) : le nettoyer avant effacerait les indices
        # (caractère RTLO, espaces avant « .exe »). Le nom nettoyé sert ensuite au stockage et aux journaux.
        # Windows ignore les espaces et points finaux : on les retire pour voir la vraie extension.
        original = re.split(r"[\\/]", f.filename or "")[-1].rstrip(" .") or "fichier"
        r = moteur.analyser_contenu(contenu, original)
        r.fichier = nom = nom_sur(original)
        # Un analyseur en panne (ex. ClamAV injoignable) ne prouve pas que le fichier est sain.
        incomplete = bool(r.avertissements) and not r.liste_blanche
        action = "revue" if incomplete and r.verdict == SAIN else ACTIONS[r.verdict]
        id_quarantaine = quarantaine.isoler(r, contenu=contenu, source="api", acteur=request.remote_addr or "api")
        id_analyse = str(uuid.uuid4())
        historique.enregistrer(r, "api", id_quarantaine)
        journal.ecrire("ANALYSE", id=id_analyse, fichier=nom, taille=r.taille, sha256=r.sha256,
                       verdict=r.verdict, score=r.score, action=action, regles=",".join(r.regles) or "-", ip=request.remote_addr)
        return jsonify({"id": id_analyse, **r.to_dict(), "action": action, "analyse_incomplete": incomplete,
                        "quarantaine": id_quarantaine})

    @app.get("/api/v1/quarantaine")
    def quarantaine_liste():
        if not admin_autorise():
            return erreur(403, "accès administrateur refusé (en-tête X-Admin-Key, CVAULT_ADMIN_CLE)")
        return jsonify({"elements": quarantaine.lister(request.args.get("statut", "EN_QUARANTAINE") or None)})

    @app.get("/api/v1/quarantaine/<id_>")
    def quarantaine_details(id_: str):
        if not admin_autorise():
            return erreur(403, "accès administrateur refusé (en-tête X-Admin-Key, CVAULT_ADMIN_CLE)")
        try:
            return jsonify(quarantaine.details(id_))
        except ErreurQuarantaine as e:
            return erreur(404, str(e))

    return app


def servir(app: Flask, hote: str, port: int) -> None:
    """Serveur de production (waitress) : multi-thread, fonctionne aussi sous Windows."""
    from waitress import serve
    serve(app, host=hote, port=port, threads=8)
