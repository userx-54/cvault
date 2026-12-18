"""Exemple d'intégration : page de dépôt de CV d'une plateforme de recrutement (démonstration).

C'est l'application du DÉVELOPPEUR (notre utilisateur principal). « RecruteHub » est une
plateforme fictive. Elle ne contient aucune logique de détection : avant d'enregistrer un CV,
elle l'envoie à l'API CVault et applique l'action renvoyée :
    accepter -> le CV est enregistré dans depots/acceptes/
    revue    -> le CV est mis de côté dans depots/en_revue/ (vérification humaine)
    refuser  -> le CV est refusé (l'API l'a déjà isolé en quarantaine)

Variables d'environnement : CVAULT_API_URL (défaut http://127.0.0.1:5000), CVAULT_API_CLE (sinon le fichier
cles/api.cle partagé avec l'API, dossier réglable par CVAULT_CLES).
Lancement : python examples/depot_cv/app.py   puis   http://127.0.0.1:8000
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from flask import Flask, render_template_string, request

API_URL = os.environ.get("CVAULT_API_URL", "http://127.0.0.1:5000").rstrip("/")


def cle_api() -> str:
    """Clé de l'API : variable CVAULT_API_CLE, sinon le fichier créé par l'API au premier démarrage."""
    if os.environ.get("CVAULT_API_CLE"):
        return os.environ["CVAULT_API_CLE"]
    try:
        return (Path(os.environ.get("CVAULT_CLES", "cles")) / "api.cle").read_text(encoding="utf-8").strip()
    except OSError:
        return ""

DEPOTS = Path(os.environ.get("DEMO_DEPOTS", Path(__file__).resolve().parent / "depots"))
EXTENSIONS_ACCEPTEES = {".pdf", ".doc", ".docx", ".odt", ".txt"}
POSTES = ["Développeur·se backend Python", "Ingénieur·e DevOps", "Analyste cybersécurité", "Candidature spontanée"]

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024


def analyser_par_api(nom: str, contenu: bytes) -> dict:
    """Envoie le fichier à l'API CVault (multipart/form-data) et renvoie sa réponse JSON."""
    limite = uuid.uuid4().hex
    # le nom vient du candidat : neutraliser ce qui casserait l'en-tête multipart
    nom = nom.replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")
    corps = (f"--{limite}\r\nContent-Disposition: form-data; name=\"fichier\"; filename=\"{nom}\"\r\n"
             f"Content-Type: application/octet-stream\r\n\r\n").encode() + contenu + f"\r\n--{limite}--\r\n".encode()
    req = urllib.request.Request(f"{API_URL}/api/v1/analyse", data=corps, method="POST", headers={
        "Content-Type": f"multipart/form-data; boundary={limite}", "X-API-Key": cle_api()})
    try:
        with urllib.request.urlopen(req, timeout=30) as rep:
            return json.loads(rep.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read() or b"{}") | {"erreur_http": e.code}
    except (urllib.error.URLError, OSError) as e:
        return {"erreur": f"API injoignable ({e})"}


PAGE = """<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Déposer votre CV · RecruteHub</title>
<style>
:root{--indigo:#5a67d8;--indigo2:#7f8cf0;--lavande:#eceffd;--bord:#edf0f5;--texte:#2d3748;--titre:#1a202c;--doux:#a0a8b8;--doux2:#718096;
 --vert:#21a36b;--vert-f:#e7f7ef;--orange:#f5a03a;--orange-f:#fff4e5;--rouge:#e5484d;--rouge-f:#fdecec}
*{box-sizing:border-box}
body{margin:0;font-family:"Poppins","Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;color:var(--texte);background:#f7f8fc;font-size:14px;line-height:1.55}
a{color:var(--indigo);text-decoration:none}
svg.i{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
header{background:#fff;border-bottom:1px solid var(--bord)}
.barre{max-width:1120px;margin:auto;height:66px;display:flex;align-items:center;gap:34px;padding:0 24px}
.marque{display:flex;align-items:center;gap:10px;font-weight:700;color:var(--titre);font-size:16px}
.logo{width:30px;height:30px;border-radius:9px;background:linear-gradient(135deg,#5a67d8,#8b5cf6);color:#fff;display:grid;place-items:center;font-size:14px}
nav{display:flex;gap:26px;color:var(--doux2);font-weight:500} nav span.actif{color:var(--indigo)}
.protege{margin-left:auto;display:flex;align-items:center;gap:8px;background:var(--lavande);color:var(--indigo);border-radius:999px;padding:6px 14px;font-size:12.5px;font-weight:600}
.hero{background:linear-gradient(135deg,#5a67d8 0%,#7c6fd8 60%,#8b5cf6 100%);color:#fff}
.hero div{max-width:1120px;margin:auto;padding:38px 24px 92px}
.hero h1{margin:0;font-size:28px;font-weight:600} .hero p{margin:8px 0 0;color:#dfe3ff;max-width:640px}
main{max-width:1120px;margin:-64px auto 40px;padding:0 24px;display:grid;grid-template-columns:1.6fr 1fr;gap:22px;align-items:start}
.carte{background:#fff;border:1px solid var(--bord);border-radius:14px;padding:26px 28px;box-shadow:0 10px 30px rgba(45,55,72,.06)}
h2{font-size:17px;margin:0 0 4px;color:var(--titre);font-weight:600} .sous{color:var(--doux2);font-size:13px;margin:0 0 20px}
.champs{display:grid;grid-template-columns:1fr 1fr;gap:16px}
label.l{display:block;font-size:12.5px;font-weight:500;color:var(--titre);margin-bottom:6px}
input[type=text],input[type=email],select{width:100%;padding:11px 13px;border:1px solid #e2e6ee;border-radius:9px;font:inherit;background:#fff;color:var(--texte)}
input:focus,select:focus{outline:none;border-color:var(--indigo);box-shadow:0 0 0 3px rgba(90,103,216,.15)}
.depot{margin-top:18px;display:block;border:2px dashed #c9cff3;border-radius:12px;background:#fafbff;padding:26px;text-align:center;cursor:pointer;color:var(--doux2)}
.depot:hover{border-color:var(--indigo);background:#f5f6ff}
.depot b{display:block;color:var(--titre);font-weight:600;margin:8px 0 2px}
.depot input{margin-top:12px;font:inherit;color:var(--texte)}
.depot .icone{width:46px;height:46px;border-radius:50%;background:var(--lavande);color:var(--indigo);display:inline-grid;place-items:center}
.depot .icone svg.i{width:22px;height:22px}
button{margin-top:20px;width:100%;padding:13px;border:0;border-radius:10px;background:var(--indigo);color:#fff;font:inherit;font-weight:600;font-size:14.5px;cursor:pointer;box-shadow:0 8px 18px rgba(90,103,216,.28)}
button:hover{background:#4c59c9}
.mention{font-size:12px;color:var(--doux);margin:12px 0 0;text-align:center}
.resultat{display:flex;gap:16px;align-items:flex-start;border-radius:12px;padding:18px 20px;margin-bottom:22px}
.resultat .rond{width:40px;height:40px;border-radius:50%;display:grid;place-items:center;flex:none;color:#fff}
.resultat b{display:block;font-size:15px;color:var(--titre)} .resultat p{margin:3px 0 0;color:var(--doux2)}
.accepter{background:var(--vert-f)} .accepter .rond{background:var(--vert)}
.revue{background:var(--orange-f)} .revue .rond{background:var(--orange)}
.refuser,.erreur{background:var(--rouge-f)} .refuser .rond,.erreur .rond{background:var(--rouge)}
.offre{display:flex;gap:14px;align-items:center;padding-bottom:18px;margin-bottom:18px;border-bottom:1px solid var(--bord)}
.offre .ent{width:46px;height:46px;border-radius:12px;background:#fff4e5;color:#c97a12;display:grid;place-items:center;font-weight:700}
.offre b{display:block;color:var(--titre)} .offre small{color:var(--doux2)}
.etiquettes{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:20px} .etiquettes span{background:#f3f4f8;border-radius:6px;padding:3px 9px;font-size:12px;color:var(--doux2)}
.etapes{counter-reset:e} .etapes div{display:flex;gap:12px;margin:14px 0}
.etapes div:before{counter-increment:e;content:counter(e);width:26px;height:26px;border-radius:50%;background:var(--lavande);color:var(--indigo);display:grid;place-items:center;font-weight:600;font-size:12.5px;flex:none}
.etapes b{display:block;color:var(--titre);font-weight:500;font-size:13.5px} .etapes small{color:var(--doux2);font-size:12.5px}
.cvault{margin-top:18px;padding:14px 16px;border-radius:12px;background:var(--lavande);display:flex;gap:12px;align-items:center;font-size:12.5px;color:var(--indigo)}
.cvault .c{width:30px;height:30px;border-radius:50%;background:var(--indigo);color:#fff;display:grid;place-items:center;font-weight:700;flex:none}
footer{text-align:center;color:var(--doux);font-size:12px;padding:10px 0 30px}
@media(max-width:900px){main{grid-template-columns:1fr}.champs{grid-template-columns:1fr}}
</style></head><body>
<header><div class="barre"><div class="marque"><div class="logo">R</div>RecruteHub</div>
<nav><span>Offres</span><span>Entreprises</span><span class="actif">Déposer un CV</span></nav>
<div class="protege"><svg class="i" viewBox="0 0 24 24"><path d="M12 3l8 3.5v5.5c0 4.6-3.3 8-8 9-4.7-1-8-4.4-8-9V6.5z"/><path d="M9.5 12l1.8 1.8 3.4-3.6"/></svg>Protégé par CVault</div></div></header>
<section class="hero"><div><h1>Rejoignez nos équipes</h1>
<p>Envoyez votre CV en quelques secondes. Chaque fichier est vérifié automatiquement avant d'être transmis à nos recruteurs.</p></div></section>
<main>
<section class="carte">
{% if r %}
 <div class="resultat {{ r.classe }}"><div class="rond">{% if r.classe == 'accepter' %}<svg class="i" viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>{% elif r.classe == 'revue' %}<svg class="i" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/><path d="M12 8v4.5l3 2"/></svg>{% else %}<svg class="i" viewBox="0 0 24 24"><path d="M7 7l10 10M17 7L7 17"/></svg>{% endif %}</div>
 <div><b>{{ r.titre }}</b><p>{{ r.texte }}</p></div></div>

{% endif %}
 <div class="offre"><div class="ent">AC</div><div><b>Candidature - ACME Maroc</b><small>Casablanca · CDI · télétravail partiel</small></div></div>
 <h2>Vos informations</h2><p class="sous">Tous les champs sont obligatoires.</p>
 <form method="post" enctype="multipart/form-data">
  <div class="champs">
   <div><label class="l" for="nom">Nom et prénom</label><input type="text" id="nom" name="nom" placeholder="Sara El Amrani" required></div>
   <div><label class="l" for="email">Adresse e-mail</label><input type="email" id="email" name="email" placeholder="sara@exemple.ma" required></div>
  </div>
  <div style="margin-top:16px"><label class="l" for="poste">Poste visé</label><select id="poste" name="poste">{% for p in postes %}<option>{{ p }}</option>{% endfor %}</select></div>
  <label class="depot" for="cv"><span class="icone"><svg class="i" viewBox="0 0 24 24"><path d="M12 16V5M7.5 9.5L12 5l4.5 4.5"/><path d="M5 15v3a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-3"/></svg></span>
   <b>Choisissez votre CV</b>PDF, Word, ODT ou TXT · 20 Mo maximum<br><input type="file" id="cv" name="cv" accept=".pdf,.doc,.docx,.odt,.txt" required></label>
  <button type="submit">Envoyer ma candidature</button>
 </form>
 <p class="mention">Vos données sont utilisées uniquement pour le recrutement.</p>
</section>
<aside class="carte">
 <h2>Comment vos fichiers sont protégés</h2><p class="sous">Le fichier n'est jamais ouvert ni exécuté.</p>
 <div class="etapes">
  <div><span><b>Vérification avant enregistrement</b><small>Le CV est envoyé à l'API CVault avant d'être stocké.</small></span></div>
  <div><span><b>Analyse statique</b><small>Empreinte SHA-256, 1,19 million de malwares connus, PDF, Office, archives, noms trompeurs.</small></span></div>
  <div><span><b>Décision automatique</b><small>Accepté, vérifié par un recruteur, ou refusé et isolé en quarantaine chiffrée.</small></span></div>
 </div>
 <div class="etiquettes"><span>PDF</span><span>Word</span><span>ODT</span><span>TXT</span></div>
 <div class="cvault"><div class="c">C</div><div><b>CVault</b><br>Démonstration : RecruteHub est une plateforme fictive.</div></div>
</aside>
</main>
<footer>RecruteHub - démonstration d'intégration de l'API CVault</footer>
</body></html>"""

MESSAGES = {
    "accepter": ("Candidature envoyée", "Merci, votre CV a bien été reçu. Un recruteur vous contactera rapidement."),
    "revue": ("Candidature reçue", "Votre CV sera vérifié par notre équipe avant d'être transmis aux recruteurs."),
    "refuser": ("Fichier refusé", "Ce fichier a été refusé pour des raisons de sécurité. Merci d'envoyer un autre fichier."),
}


def rendre(r=None):
    return render_template_string(PAGE, r=r, postes=POSTES)


@app.after_request
def entetes(rep):
    rep.headers["Content-Security-Policy"] = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                                              "frame-ancestors 'none'")
    rep.headers["X-Content-Type-Options"] = "nosniff"
    return rep


@app.get("/")
def accueil():
    return rendre()


@app.post("/")
def depot():
    f = request.files.get("cv")
    candidat = request.form.get("nom", "").strip()[:100]
    poste = request.form.get("poste", "")
    poste = poste if poste in POSTES else POSTES[-1]
    if not f or not f.filename:
        return rendre({"classe": "erreur", "titre": "Aucun fichier", "texte": "Merci de choisir votre CV."})
    nom = re.sub(r"[^A-Za-z0-9._-]", "_", Path(f.filename).name)[:100]
    if Path(nom).suffix.lower() not in EXTENSIONS_ACCEPTEES:
        return rendre({"classe": "erreur", "titre": "Format non accepté",
                       "texte": "Formats acceptés : PDF, Word (.doc, .docx), ODT ou TXT."})
    contenu = f.read()
    rep = analyser_par_api(f.filename, contenu)          # nom original : il peut contenir des indices
    if "action" not in rep:
        app.logger.warning("API CVault indisponible : %s", rep.get("erreur") or rep.get("erreur_http"))
        return rendre({"classe": "erreur", "titre": "Service momentanément indisponible",
                       "texte": "Merci de réessayer dans quelques minutes."})
    if rep["action"] in ("accepter", "revue"):           # stockage uniquement APRÈS le verdict
        dossier = DEPOTS / ("acceptes" if rep["action"] == "accepter" else "en_revue")
        dossier.mkdir(parents=True, exist_ok=True)
        (dossier / f"{rep['sha256'][:12]}_{nom}").write_bytes(contenu)
    titre, texte = MESSAGES[rep["action"]]
    return rendre({"classe": rep["action"], "titre": titre, "texte": texte})


def servir(hote: str = "127.0.0.1", port: int = 8000) -> None:
    from waitress import serve
    print(f"Démonstration RecruteHub (dépôt de CV) sur http://{hote}:{port} (API CVault : {API_URL})")
    serve(app, host=hote, port=port)


if __name__ == "__main__":
    servir(os.environ.get("DEMO_HOTE", "127.0.0.1"))
