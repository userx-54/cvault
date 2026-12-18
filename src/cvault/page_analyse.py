"""Page « Vérifier un fichier » : CVault pour tout le monde, sans commande ni clé à connaître.

L'utilisateur dépose un ou plusieurs fichiers et lit une réponse en français simple.
Cette page ne contient aucune logique de détection : elle transmet les fichiers à l'API,
qui les analyse dans son conteneur sans accès à Internet.

- aucun JavaScript, en-têtes CSP ; les noms de fichiers sont échappés et nettoyés à l'affichage ;
- la page n'écrit rien et n'affiche que les résultats de l'envoi en cours ;
- on ne dit jamais « sans danger » : seulement « aucune menace trouvée ».

Variables : CVAULT_API_URL (défaut http://127.0.0.1:5000), CVAULT_API_CLE (sinon cles/api.cle).
Lancement : python -m cvault page   puis   http://127.0.0.1:8002
"""

from __future__ import annotations

import json
import os
import unicodedata
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from flask import Flask, render_template_string, request

from .config import charger_env, cle_api

MAX_FICHIERS = 10
MAX_ENVOI = 100 * 1024 * 1024

# action de l'API -> (titre, conseil)
REPONSES = {
    "accepter": ("Aucune menace trouvée",
                 "Vous pouvez l'ouvrir si vous attendiez ce fichier et connaissez l'expéditeur."),
    "revue": ("À vérifier avant d'ouvrir",
              "Ne l'ouvrez pas tout de suite : demandez confirmation à l'expéditeur ou à votre administrateur."),
    "refuser": ("Fichier dangereux",
                "Ne l'ouvrez pas et supprimez-le de votre ordinateur."),
}
INCOMPLET = ("Analyse incomplète",
             "CVault n'a pas pu tout vérifier. Réessayez plus tard ou demandez à votre administrateur avant d'ouvrir.")

# identifiant de règle -> raison compréhensible par tous
RAISONS = {
    "SIG-01": "Ce fichier figure dans une liste de fichiers malveillants connus.",
    "SIG-02": "Il contient un motif connu comme malveillant.",
    "SIG-03": "Il contient une commande souvent utilisée dans des attaques.",
    "CLAM-01": "L'antivirus ClamAV le reconnaît comme malveillant.",
    "EXT-01": "Son nom ne correspond pas à son vrai contenu.",
    "NOM-01": "Son nom cache un programme derrière une extension de document.",
    "NOM-02": "Son nom contient un caractère invisible qui cache sa vraie extension.",
    "ENT-01": "Son contenu est chiffré ou illisible.",
    "PDF-01": "Ce PDF contient du code JavaScript.",
    "PDF-02": "Ce PDF déclenche une action dès son ouverture.",
    "PDF-03": "Ce PDF essaie de lancer un programme.",
    "PDF-04": "Ce PDF contient un autre fichier caché à l'intérieur.",
    "PDF-05": "Ce PDF contient du multimédia ou un formulaire avancé.",
    "PDF-06": "Ce PDF lance du code dès son ouverture, comme dans une attaque.",
    "PDF-07": "Ce PDF cherche à masquer une partie de son contenu.",
    "OFF-01": "Ce document contient une macro (un petit programme).",
    "OFF-02": "Ce document contient une macro qui se lance toute seule.",
    "OFF-03": "Sa macro utilise des instructions dangereuses.",
    "OFF-04": "Sa macro contient une adresse Internet ou un nom de fichier.",
    "OFF-05": "Sa macro cherche à masquer son contenu.",
    "OFF-06": "Sa macro se lance toute seule et utilise des instructions dangereuses.",
    "PE-01": "C'est un programme, pas un document.",
    "PE-02": "Ce programme n'a pas de signature de son éditeur.",
    "PE-03": "Ce programme est compressé d'une façon qui cache son code.",
    "PE-04": "Une partie de ce programme est chiffrée ou compressée.",
    "PE-05": "Ce programme peut s'introduire dans d'autres programmes.",
    "PE-06": "Ce programme peut télécharger des fichiers.",
    "PE-07": "Ce programme peut enregistrer ce que vous tapez au clavier.",
    "PE-08": "Ce programme est abîmé ou volontairement déformé.",
    "ARC-01": "Cette archive est anormale et pourrait bloquer l'ordinateur.",
    "ARC-02": "Cette archive essaie d'écrire des fichiers en dehors de son dossier.",
    "ARC-03": "Cette archive est protégée par un mot de passe : son contenu n'a pas pu être vérifié.",
}

PAGE = """<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Vérifier un fichier · CVault</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f7f8fc;color:#2d3748;font:16px/1.55 "Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif}
main{max-width:680px;margin:auto;padding:40px 20px}
.marque{display:flex;align-items:center;gap:10px;font-weight:700;color:#4c59c9;margin-bottom:28px}
.marque span{width:32px;height:32px;border-radius:50%;background:#4c59c9;color:#fff;display:grid;place-items:center}
h1{font-size:28px;line-height:1.25;margin:0 0 6px;color:#1a202c} .sous{margin:0 0 24px;color:#5a6478}
.carte{background:#fff;border:1px solid #e4e8ef;border-radius:14px;padding:22px;margin-bottom:18px;overflow-wrap:anywhere}
label{display:block;font-weight:600;color:#1a202c;margin-bottom:10px}
input[type=file]{display:block;width:100%;padding:52px 18px;border:2px dashed #aab3ee;border-radius:12px;background:#fafbff;font:inherit;cursor:pointer}
input[type=file]:hover{background:#f0f2fe;border-color:#4c59c9}
input[type=file]::file-selector-button{font:inherit;font-weight:600;padding:9px 16px;margin-right:14px;border:1px solid #4c59c9;border-radius:8px;background:#fff;color:#4c59c9;cursor:pointer}
button{width:100%;margin-top:16px;padding:14px;border:0;border-radius:10px;background:#4c59c9;color:#fff;font:inherit;font-weight:600;cursor:pointer}
button:hover{background:#3d49b3} :focus-visible{outline:3px solid #f5a03a;outline-offset:2px}
.note{font-size:14px;color:#5a6478;margin:14px 0 0}
.resultat{border-left:7px solid} .resultat h2{margin:0;font-size:20px} .resultat .fichier{margin:2px 0 10px;color:#5a6478}
.resultat p{margin:0 0 10px} .resultat ul{margin:0 0 12px;padding-left:20px}
.accepter{border-left-color:#1b8a5a}.accepter h2{color:#14704a} .revue{border-left-color:#d97a06}.revue h2{color:#9a5200}
.refuser{border-left-color:#d3353a}.refuser h2{color:#b3262b} .erreur{border-left-color:#718096}.erreur h2{color:#2d3748}
details{font-size:14px;color:#5a6478} summary{cursor:pointer} details code{font-size:13px}
</style></head><body><main>
<div class="marque"><span>C</span>CVault</div>
<h1>Un doute sur un fichier ?</h1><p class="sous">Vérifiez-le ici avant de l'ouvrir.</p>
{% for r in resultats %}<section class="carte resultat {{ r.classe }}">
<h2>{{ r.titre }}</h2>{% if r.fichier %}<div class="fichier">{{ r.fichier }}</div>{% endif %}
{% if r.raisons %}<ul>{% for x in r.raisons %}<li>{{ x }}</li>{% endfor %}</ul>{% endif %}
<p><b>{{ r.conseil }}</b></p>
{% if r.isole %}<p>Une copie chiffrée a été mise en quarantaine pour l'administrateur. Votre fichier d'origine est toujours sur votre ordinateur.</p>{% endif %}
{% if r.details %}<details><summary>Détails techniques</summary>Verdict {{ r.details.verdict }}, score {{ r.details.score }}/100<br>
{% for d in r.details.detections %}<code>{{ d.id }}</code> {{ d.nom }}<br>{% endfor %}{% for a in r.details.avertissements %}{{ a }}<br>{% endfor %}SHA-256 : <code>{{ r.details.sha256 }}</code></details>{% endif %}
</section>{% endfor %}
<form class="carte" method="post" enctype="multipart/form-data">
<label for="fichiers">{{ "Vérifier d'autres fichiers" if resultats else "Glissez vos fichiers dans le cadre, ou choisissez-les" }}</label>
<input type="file" id="fichiers" name="fichiers" multiple required>
<button type="submit">Vérifier</button>
<p class="note">20 Mo par fichier, {{ max_fichiers }} fichiers à la fois. Vos fichiers ne sont jamais exécutés. Le nom et le résultat sont
enregistrés dans l'historique de l'administrateur ; seuls les fichiers signalés sont conservés, chiffrés.</p></form>
<p class="note">CVault aide à trier les fichiers et ne remplace pas votre antivirus.</p>
</main></body></html>"""


class ApiIndisponible(Exception):
    pass


def analyser_par_api(nom: str, contenu: bytes) -> dict:
    """Envoie un fichier à l'API ; renvoie sa réponse JSON (ou {"erreur", "code"})."""
    limite = uuid.uuid4().hex
    nom = nom.replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")
    corps = (f'--{limite}\r\nContent-Disposition: form-data; name="fichier"; filename="{nom}"\r\n'
             "Content-Type: application/octet-stream\r\n\r\n").encode() + contenu + f"\r\n--{limite}--\r\n".encode()
    url = os.environ.get("CVAULT_API_URL", "http://127.0.0.1:5000").rstrip("/") + "/api/v1/analyse"
    req = urllib.request.Request(url, data=corps, method="POST", headers={
        "Content-Type": f"multipart/form-data; boundary={limite}", "X-API-Key": cle_api()})
    try:
        with urllib.request.urlopen(req, timeout=90) as rep:
            return json.loads(rep.read())
    except urllib.error.HTTPError as e:
        if e.code == 413:
            return {"code": 413}
        raise ApiIndisponible(f"réponse HTTP {e.code}") from e
    except (OSError, ValueError) as e:
        raise ApiIndisponible(str(e)) from e


def nom_affiche(nom: str) -> str:
    """Nom lisible : les caractères invisibles ou d'inversion (RTLO) sont remplacés par « � »."""
    return "".join("�" if unicodedata.category(c) in ("Cc", "Cf") else c for c in nom)[:150]


def presenter(nom: str, rep: dict) -> dict:
    """Traduit la réponse de l'API pour un utilisateur non technicien."""
    action = rep["action"]
    detections = rep.get("detections", [])
    titre, conseil = REPONSES[action]
    if rep.get("analyse_incomplete") and not detections:
        titre, conseil = INCOMPLET
    raisons = []
    if action != "accepter":
        retenues = {e["id"] for e in rep.get("explication", []) if e.get("retenue")}
        for d in sorted(detections, key=lambda d: -d["score"]):
            texte = RAISONS.get(d["id"], "Il correspond à une règle de détection connue.")
            if d["id"] in retenues and texte not in raisons:
                raisons.append(texte)
    return {"classe": action, "titre": titre, "conseil": conseil, "fichier": nom_affiche(nom), "raisons": raisons[:4],
            "isole": bool(rep.get("quarantaine")),
            "details": {"verdict": rep["verdict"], "score": rep["score"], "sha256": rep["sha256"],
                        "detections": detections, "avertissements": rep.get("avertissements", [])}}


def creer_page() -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_ENVOI

    def rendre(resultats=(), code=200):
        return render_template_string(PAGE, resultats=resultats, max_fichiers=MAX_FICHIERS), code

    def erreur(titre, conseil, nom=""):
        return {"classe": "erreur", "titre": titre, "conseil": conseil, "fichier": nom_affiche(nom)}

    @app.after_request
    def entetes(rep):
        rep.headers["Content-Security-Policy"] = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                                                  "base-uri 'none'; frame-ancestors 'none'")
        rep.headers["X-Content-Type-Options"] = "nosniff"
        rep.headers["Referrer-Policy"] = "no-referrer"
        rep.headers["Cache-Control"] = "no-store"
        return rep

    @app.errorhandler(413)
    def trop_gros(_):
        return rendre([erreur("Envoi trop volumineux", "Envoyez moins de fichiers à la fois (100 Mo au total).")], 413)

    @app.get("/")
    def accueil():
        return rendre()

    @app.post("/")
    def verifier():
        if request.headers.get("Sec-Fetch-Site") in ("cross-site", "same-site"):    # envoi déclenché par un autre site
            return rendre([erreur("Envoi refusé", "Utilisez le formulaire de cette page.")], 403)
        fichiers = [f for f in request.files.getlist("fichiers") if f.filename]
        if not fichiers:
            return rendre([erreur("Aucun fichier", "Choisissez au moins un fichier.")], 400)
        if len(fichiers) > MAX_FICHIERS:
            return rendre([erreur("Trop de fichiers", f"Envoyez {MAX_FICHIERS} fichiers maximum à la fois.")], 400)
        resultats = []
        for f in fichiers:
            try:
                rep = analyser_par_api(f.filename, f.read())
            except ApiIndisponible as e:
                app.logger.warning("API CVault indisponible : %s", e)
                resultats.append(erreur("Vérification impossible pour le moment",
                                        "Le fichier n'a pas été vérifié : ne l'ouvrez pas et réessayez dans une minute.", f.filename))
                continue
            if rep.get("code") == 413:
                resultats.append(erreur("Fichier trop volumineux", "Ce fichier n'a pas été vérifié (20 Mo maximum).", f.filename))
            else:
                resultats.append(presenter(f.filename, rep))
        ordre = {"refuser": 0, "revue": 1, "erreur": 2, "accepter": 3}        # le plus grave en premier
        return rendre(sorted(resultats, key=lambda r: ordre[r["classe"]]))

    return app


def servir_page(hote: str = "127.0.0.1", port: int = 8002) -> None:
    from waitress import serve
    print(f"Page « Vérifier un fichier » sur http://{hote}:{port}/  (Ctrl+C pour arrêter)")
    serve(creer_page(), host=hote, port=port)


if __name__ == "__main__":
    charger_env(Path(".env"))
    servir_page(os.environ.get("PAGE_HOTE", "127.0.0.1"))
