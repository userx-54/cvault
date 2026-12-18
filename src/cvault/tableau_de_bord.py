"""Tableau de bord de l'administrateur.

Interface web pour l'administrateur DevOps / sécurité :
- vue d'ensemble : nombre d'analyses, verdicts, règles et familles de malwares les plus vues,
  état de la quarantaine, base MalwareBazaar, dernière mesure de précision ;
- liste des analyses (journal) ;
- quarantaine : détails, historique, libérer (faux positif) ou supprimer, avec motif obligatoire ;
- contrôle d'intégrité et purge des éléments expirés.

Sécurité :
- connexion par mot de passe, choisi par l'administrateur à la première visite ; seule son empreinte
  scrypt est enregistrée (donnees/admin.json) ; réinitialisation : python -m cvault reinitialiser-admin ;
- session courte (30 min), cookie HttpOnly et SameSite=Strict ;
- jeton anti-CSRF sur chaque action ;
- aucune page ne permet de télécharger un fichier en quarantaine ;
- aucun JavaScript, en-têtes CSP et anti-iframe ;
- écoute sur 127.0.0.1 par défaut (accès depuis la machine de l'administrateur uniquement).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import timedelta
from pathlib import Path

from flask import Flask, abort, redirect, render_template, request, session, url_for
from jinja2 import DictLoader

from . import __version__
from .config import Config
from .historique import Historique
from .quarantine import EN_QUARANTAINE, ErreurQuarantaine, Journal, Quarantaine
from .rules import RegleEmpreinte, charger_regles

STATUTS = ["EN_QUARANTAINE", "LIBERE", "SUPPRIME", "EXPIRE"]
LIBELLES = {"EN_QUARANTAINE": "En quarantaine", "LIBERE": "Libéré", "SUPPRIME": "Supprimé", "EXPIRE": "Expiré"}
LIBELLES_FILTRE = {"EN_QUARANTAINE": "En quarantaine", "LIBERE": "Libérés", "SUPPRIME": "Supprimés", "EXPIRE": "Expirés"}

ICONES = {
    "accueil": '<rect x="4" y="11" width="3.5" height="9" rx="1"/><rect x="10.25" y="6" width="3.5" height="14" rx="1"/><rect x="16.5" y="3" width="3.5" height="17" rx="1"/>',
    "analyses": '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5M10 13h6M10 17h6"/>',
    "quarantaine": '<path d="M12 3l8 3.5v5.5c0 4.6-3.3 8-8 9-4.7-1-8-4.4-8-9V6.5z"/><path d="M9.5 12l1.8 1.8 3.4-3.6"/>',
    "evaluation": '<circle cx="12" cy="12" r="8.5"/><path d="M12 12V3.5M12 12l6 6"/>',
    "aide": '<circle cx="12" cy="12" r="8.5"/><path d="M9.8 9.5a2.3 2.3 0 1 1 3.2 2.1c-.6.3-1 .8-1 1.5v.4M12 16.6v.2"/>',
    "sortie": '<path d="M14 4h5v16h-5M10 8l-4 4 4 4M6 12h10"/>',
    "cloche": '<path d="M6 16V11a6 6 0 1 1 12 0v5l1.5 2h-15z"/><path d="M10 20a2 2 0 0 0 4 0"/>',
    "loupe": '<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>',
    "haut": '<path d="M12 19V5M6 11l6-6 6 6"/>',
    "bas": '<path d="M12 5v14M6 13l6 6 6-6"/>',
}

BASE = """<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block titre %}{% endblock %} · CVault</title>
<style>
:root{color-scheme:dark;
 --fond:#0b0d10;--lateral:#0b0d10;--surface:#111419;--surface2:#161a20;--bord:#1d2229;--bord2:#2a3039;
 --texte:#c4cad3;--titre:#f2f4f7;--doux:#646c78;--doux2:#8a929e;
 --indigo:#d5d9df;--indigo2:#9aa1ab;--indigo3:#2c323b;--lavande:rgba(255,255,255,.05);--gris:#272c34;--nuit:#161a20;
 --rouge:#f26267;--rouge-f:rgba(242,98,103,.12);--orange:#eda84a;--orange-f:rgba(237,168,74,.12);
 --vert:#43c98d;--vert-f:rgba(67,201,141,.11);--cyan:#5cc8db;--violet:#9aa1ab;--rayon:0;
 --mono:"JetBrains Mono","Cascadia Mono",Consolas,ui-monospace,monospace}
*{box-sizing:border-box}
html{background:var(--fond)}
body{margin:0;font-family:Inter,"Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Roboto,sans-serif;background:var(--fond);color:var(--texte);
 font-size:13.5px;line-height:1.5;font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased}
a{color:var(--texte);text-decoration:none} a:hover{color:var(--titre);text-decoration:underline;text-underline-offset:3px}
::selection{background:var(--indigo3)}
:focus-visible{outline:2px solid var(--indigo);outline-offset:2px}
svg.i{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round;flex:none}
/* structure */
.app{display:grid;grid-template-columns:216px 1fr;min-height:100vh}
aside{border-right:1px solid var(--bord);display:flex;flex-direction:column;position:sticky;top:0;height:100vh;padding:0 12px}
.marque{display:flex;align-items:center;gap:10px;height:56px;padding:0 10px;color:var(--titre);font-weight:600;letter-spacing:.14em;font-size:12px;text-transform:uppercase}
.logo{width:10px;height:10px;background:var(--indigo);font-size:0;flex:none}
.section{font-size:11px;color:var(--doux);padding:18px 10px 6px}
nav a{display:flex;align-items:center;gap:10px;padding:7px 10px;border-radius:0;color:var(--doux2);font-weight:500;margin:1px 0}
nav a:hover{color:var(--titre);background:var(--surface)}
nav a.actif{color:var(--titre);background:var(--surface2);box-shadow:inset 2px 0 0 var(--indigo)}
nav a.actif svg{color:var(--indigo)}
.compteur{margin-left:auto;color:var(--doux2);font-size:12px;font-weight:500}
.pied-lateral{margin-top:auto;padding:16px 10px;font-size:11.5px;color:var(--doux);line-height:1.7}
.point{display:inline-block;width:6px;height:6px;border-radius:0;background:var(--vert);margin-right:7px;vertical-align:middle}
.haut{height:56px;display:flex;align-items:center;gap:16px;padding:0 32px;border-bottom:1px solid var(--bord);position:sticky;top:0;background:var(--fond);z-index:2}
.recherche{flex:1;max-width:480px;display:flex;align-items:center;gap:8px;background:var(--surface);border:1px solid var(--bord);border-radius:0;padding:0 10px;color:var(--doux)}
.recherche:focus-within{border-color:var(--bord2)}
.recherche input[type=text]{border:0;background:transparent;padding:8px 2px;width:100%;font:inherit;color:var(--titre);outline:none;box-shadow:none}
.recherche input::placeholder{color:var(--doux)}
.recherche button{background:none;border:0;color:var(--doux);padding:0;box-shadow:none;cursor:pointer;display:grid}
.etat-haut{margin-left:auto;color:var(--doux2);font-size:12px;white-space:nowrap}
main{padding:28px 32px 48px;max-width:1360px}
h1{font-size:20px;margin:0 0 4px;color:var(--titre);font-weight:600;letter-spacing:-.02em}
h2{font-size:13px;margin:0;color:var(--titre);font-weight:500}
.sous{color:var(--doux);font-size:12.5px;margin-top:2px}
.entete{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin-bottom:22px;flex-wrap:wrap}
.entete h1{margin:0}
/* boutons */
.bouton,button{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border-radius:0;border:1px solid var(--bord2);background:var(--surface);color:var(--texte);font:inherit;font-size:12.5px;font-weight:500;cursor:pointer;white-space:nowrap}
.bouton:hover,button:hover{color:var(--titre);border-color:#3a414c;background:var(--surface2)}
button.plein{background:var(--titre);border-color:var(--titre);color:#0b0d10}
button.plein:hover{background:#fff;color:#0b0d10}
button.danger{background:var(--rouge-f);border-color:rgba(242,98,103,.35);color:#ff9a9e}
button.danger:hover{background:rgba(242,98,103,.2);color:#ffc2c4}
/* vue d'ensemble */
.stats{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid var(--bord);border-bottom:0;margin:24px 0 0}
.stats>div{padding:18px 24px} .stats>div+div{border-left:1px solid var(--bord)}
.stats small{display:block;color:var(--doux2);font-size:12px}
.stats b{display:block;font-size:26px;font-weight:600;color:var(--titre);letter-spacing:-.02em;margin-top:4px;line-height:1.2}
.stats .evol{margin-top:4px}
.feuille{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:1px;background:var(--bord);border:1px solid var(--bord)}
.panneau{background:var(--fond);padding:22px 24px;min-width:0}
.panneau.large{grid-column:span 2}
.tete{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;margin-bottom:4px}
.tete .bouton{border:0;background:none;padding:0;font-size:12px;color:var(--doux2)} .tete .bouton:hover{background:none;color:var(--titre)}
.evol{font-size:12px;color:var(--doux);display:flex;align-items:center;gap:4px;flex-wrap:wrap}
.evol>span{display:inline-flex;align-items:center;white-space:nowrap}
.evol .monte{color:var(--vert);font-weight:500} .evol .descend{color:var(--rouge);font-weight:500}
.evol svg.i{width:13px;height:13px;stroke-width:2.2}
.legende{display:flex;gap:18px;color:var(--doux2);font-size:12px;margin-top:14px}
.legende span{display:inline-flex;align-items:center;gap:7px}
.rond{width:7px;height:7px;border-radius:0;display:inline-block}
.histo{position:relative;height:170px;margin-top:20px;display:flex;align-items:flex-end;gap:4%;padding:0 4px;
 background:repeating-linear-gradient(to top,var(--bord) 0,var(--bord) 1px,transparent 1px,transparent 42.5px)}
.groupe{flex:1;display:flex;align-items:flex-end;justify-content:center;gap:4px;height:100%}
.groupe span{width:12px;border-radius:0;min-height:2px}
.b1{background:var(--indigo)} .b2{background:var(--gris)}
.axe{display:flex;gap:4%;padding:8px 4px 0;color:var(--doux);font-size:11px} .axe span{flex:1;text-align:center}
.repartition{display:flex;height:8px;border-radius:0;overflow:hidden;gap:2px;margin:22px 0 18px;background:var(--gris)}
.repartition span{display:block;height:100%}
.lignes>div{display:flex;align-items:center;gap:10px;padding:9px 0;border-top:1px solid var(--bord)}
.lignes>div:first-child{border-top:0}
.lignes .lib{flex:1;min-width:0;color:var(--texte)} .lignes .lib small{display:block;color:var(--doux);font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lignes .nb{color:var(--titre);font-weight:500} .lignes .pc{color:var(--doux);width:44px;text-align:right}
.metrique{padding:12px 0;border-top:1px solid var(--bord)} .metrique:first-of-type{border-top:0}
.metrique div{display:flex;justify-content:space-between;align-items:baseline}
.metrique b{font-size:20px;font-weight:600;color:var(--titre);letter-spacing:-.02em}
.metrique small{color:var(--doux);font-size:11.5px}
.fine{height:4px;border-radius:0;background:var(--gris);margin-top:8px;overflow:hidden} .fine span{display:block;height:100%;border-radius:0;background:var(--indigo)}
.regle{display:grid;grid-template-columns:minmax(0,1fr) 90px 36px;gap:12px;align-items:center;padding:9px 0;border-top:1px solid var(--bord)}
.regle:first-child{border-top:0}
.regle .lib small{display:block;color:var(--doux);font-size:11.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.regle .nb{text-align:right;color:var(--titre)}
.courbe{width:100%;height:150px;margin-top:18px;display:block}
.activite{width:100%;margin-top:8px} .activite td{padding:11px 10px 11px 0;border-bottom:1px solid var(--bord);vertical-align:middle;background:transparent!important}
.activite tr:last-child td{border-bottom:0}
.activite .f b{font-weight:500;color:var(--titre);display:block;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.activite .f small{color:var(--doux);font-size:11.5px}
.activite .score{display:inline-block;width:28px;text-align:right;color:var(--titre);font-weight:500}
.etat div{display:flex;align-items:flex-start;gap:12px;padding:10px 0;border-top:1px solid var(--bord);font-size:12.5px}
.etat div:first-child{border-top:0} .etat b{font-weight:500;color:var(--titre);display:block} .etat small{color:var(--doux)}
.etat i{width:6px;height:6px;margin-top:7px;flex:none;background:var(--vert)}
.etat i.off{background:var(--bord2)} .etat i.alerte{background:var(--orange)} .etat i.ko{background:var(--rouge)}
/* pages de liste et fiches */
.mini{display:grid;grid-template-columns:repeat(4,1fr);margin:0 0 18px;border:1px solid var(--bord)}
.mini>div{padding:14px 18px} .mini>div+div{border-left:1px solid var(--bord)}
.mini small{color:var(--doux2);font-size:12px;display:block} .mini b{font-size:20px;font-weight:600;color:var(--titre);letter-spacing:-.02em}
.carte{background:var(--fond);border:1px solid var(--bord);border-radius:0;padding:20px}
.carte h2{margin-bottom:14px}
.deux{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px} .trois{display:grid;grid-template-columns:2fr 1fr;gap:16px;margin-bottom:16px}
.tableau{border:1px solid var(--bord);overflow:hidden;background:var(--fond)}
table{border-collapse:collapse;width:100%} th,td{padding:11px 16px;text-align:left;vertical-align:top}
th{color:var(--doux);font-size:11.5px;font-weight:500;border-bottom:1px solid var(--bord)}
td{border-bottom:1px solid var(--bord)} tr:last-child td{border-bottom:0} tbody tr:hover td{background:var(--surface2)}
.carte table th{padding:8px 0} .carte table td{padding:8px 0}
.v{display:inline-flex;align-items:center;gap:7px;padding:0;font-size:12px;font-weight:500;white-space:nowrap;background:none!important}
.v:before{content:"";width:6px;height:6px;background:currentColor}
.MALVEILLANT,.ALTERE,.MANQUANT{background:var(--rouge-f);color:#ff8f93} .SUSPECT,.EN_QUARANTAINE{background:var(--orange-f);color:#f3bb6a}
.SAIN,.LIBERE,.INTACT{background:var(--vert-f);color:#5fd8a0} .ERREUR,.SUPPRIME,.EXPIRE{background:var(--gris);color:var(--doux2)}
.c-MALVEILLANT{background:var(--rouge)} .c-SUSPECT{background:var(--orange)} .c-SAIN{background:var(--vert)} .c-ERREUR{background:var(--doux)}
.puce{display:inline-block;background:none;border:1px solid var(--bord2);color:var(--doux2);border-radius:0;padding:0 6px;font-family:var(--mono);font-size:11px;margin:1px 3px 1px 0;line-height:1.6}
.mono{font-family:var(--mono);font-size:12px} td.mono{white-space:nowrap;color:var(--doux2)} .petit{color:var(--doux);font-size:12px}
.lien-ligne{color:var(--titre);font-weight:500} .lien-ligne:hover{color:var(--indigo)}
.onglets{display:flex;gap:0;flex-wrap:wrap;border-bottom:1px solid var(--bord)}
.onglets a{padding:8px 14px;color:var(--doux2);font-size:12.5px;font-weight:500;margin-bottom:-1px;border-bottom:1px solid transparent}
.onglets a:hover{color:var(--titre)} .onglets a.actif{color:var(--titre);border-bottom-color:var(--titre)}
.onglets a small{color:var(--doux);margin-left:6px;font-size:11px} .onglets a.actif small{color:var(--doux2)}
.barre-outils{display:flex;justify-content:space-between;align-items:flex-end;gap:10px;flex-wrap:wrap;margin-bottom:16px}
.pagination{display:flex;justify-content:space-between;align-items:center;margin-top:14px;color:var(--doux);font-size:12.5px}
.pagination a,.pagination span.desactive{padding:5px 11px;border:1px solid var(--bord);border-radius:0;margin-left:6px} .pagination span.desactive{color:var(--doux)}
.gros-verdict{display:flex;align-items:center;gap:18px} .gros-verdict .score{font-size:40px;font-weight:600;color:var(--titre);line-height:1;letter-spacing:-.03em}
.jauge{height:6px;border-radius:0;background:var(--gris);overflow:hidden;margin-top:14px} .jauge span{display:block;height:100%;border-radius:0}
.liste{margin-top:6px}
.liste div{display:flex;align-items:center;gap:12px;padding:10px 0;border-top:1px solid var(--bord)}
.liste div:first-child{border-top:0}
.liste .nom{flex:1;min-width:0} .liste .nom b{display:block;font-weight:500;color:var(--titre);font-size:13px}
.liste .nom small{color:var(--doux);font-size:11.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:block}
.barres>div{display:grid;grid-template-columns:200px 1fr 60px;gap:12px;align-items:center;margin:10px 0}
.barres>div>b{text-align:right;font-weight:500;color:var(--titre)}
.piste{background:var(--gris);height:5px;border-radius:0;overflow:hidden} .piste span{display:block;height:100%;border-radius:0;background:var(--indigo)}
.piste span.c-ok{background:var(--vert)} .piste span.c-m{background:var(--rouge)}
input[type=text],input[type=password]{width:100%;padding:9px 12px;border:1px solid var(--bord2);border-radius:0;font:inherit;background:var(--fond);color:var(--titre)}
input[type=text]:focus,input[type=password]:focus{outline:none;border-color:var(--indigo);box-shadow:0 0 0 3px var(--lavande)}
input[type=checkbox]{accent-color:var(--indigo)}
form.inline{display:inline} .champ{margin:10px 0} label{display:flex;align-items:center;gap:8px}
.action{padding:16px;border:1px solid var(--bord);margin-bottom:12px} .action p{margin:0 0 10px}
.action.rouge{border-color:rgba(242,98,103,.25)}
.msg{padding:11px 14px;border-radius:0;margin-bottom:20px;font-weight:500;border:1px solid}
.ok-msg{background:var(--vert-f);color:#7de2b4;border-color:rgba(67,201,141,.25)} .err-msg{background:var(--rouge-f);color:#ffa3a6;border-color:rgba(242,98,103,.25)}
.fiche th{width:130px;color:var(--doux);border:0;padding:7px 18px 7px 0;white-space:nowrap;font-size:12.5px}
.fiche td{border:0;padding:7px 0} .fiche td.mono{white-space:normal;word-break:break-all;color:var(--texte)}
.vide{color:var(--doux);text-align:center;padding:28px}
.nowrap td,.nowrap th{white-space:nowrap}
.graduation{position:relative;height:18px;margin-top:6px} .graduation span{position:absolute;top:0;white-space:nowrap}
.graduation span[style*="30%"],.graduation span[style*="70%"]{transform:translateX(-1px);padding-left:6px;border-left:1px solid var(--bord2)}
.jauge{position:relative} .jauge:before,.jauge:after{content:"";position:absolute;top:0;bottom:0;width:2px;background:var(--fond);z-index:1} .jauge:before{left:30%} .jauge:after{left:70%}
.chrono{border-left:1px solid var(--bord2);margin-left:4px;padding-left:18px}
.chrono>div{position:relative;padding-bottom:14px} .chrono>div:before{content:"";position:absolute;left:-22px;top:7px;width:7px;height:7px;background:var(--indigo)}
.surligne td{background:var(--lavande);color:var(--titre)}
.connexion{min-height:100vh;display:grid;place-items:center}
.connexion .carte{width:380px;padding:32px;background:var(--fond)}
@media(max-width:1100px){.feuille,.deux,.trois{grid-template-columns:1fr}.panneau.large{grid-column:auto}.stats,.mini{grid-template-columns:1fr 1fr}.stats>div:nth-child(3),.mini>div:nth-child(3){border-left:0}}
@media(max-width:760px){.app{grid-template-columns:1fr}aside{display:none}.haut,main{padding-left:16px;padding-right:16px}}
</style></head><body>
{% if session.get('admin') %}{% set ep = request.endpoint %}
<div class="app"><aside>
 <div class="marque"><div class="logo">C</div>CVault</div>
 <nav>
  <a href="{{ url_for('accueil') }}" class="{{ 'actif' if ep == 'accueil' }}"><svg class="i" viewBox="0 0 24 24">{{ icones.accueil|safe }}</svg>Tableau de bord</a>
  <a href="{{ url_for('analyses') }}" class="{{ 'actif' if ep in ('analyses', 'detail_analyse') }}"><svg class="i" viewBox="0 0 24 24">{{ icones.analyses|safe }}</svg>Analyses</a>
  <a href="{{ url_for('liste_quarantaine') }}" class="{{ 'actif' if ep in ('liste_quarantaine', 'detail_quarantaine', 'liberer', 'supprimer', 'verifier', 'purger') }}"><svg class="i" viewBox="0 0 24 24">{{ icones.quarantaine|safe }}</svg>Quarantaine{% if en_attente %}<span class="compteur">{{ en_attente }}</span>{% endif %}</a>
  <a href="{{ url_for('evaluation') }}" class="{{ 'actif' if ep == 'evaluation' }}"><svg class="i" viewBox="0 0 24 24">{{ icones.evaluation|safe }}</svg>Précision</a>
 </nav>
 <div class="section">Compte</div>
 <nav><a href="{{ url_for('deconnexion') }}"><svg class="i" viewBox="0 0 24 24">{{ icones.sortie|safe }}</svg>Déconnexion</a></nav>
 <div class="pied-lateral">Version {{ version }}</div>
</aside>
<div>
 <div class="haut">
  <form class="recherche" method="get" action="{{ url_for('analyses') }}"><button aria-label="Rechercher"><svg class="i" viewBox="0 0 24 24">{{ icones.loupe|safe }}</svg></button><input type="text" name="q" value="{{ request.args.get('q', '') }}" placeholder="Rechercher un fichier ou une empreinte SHA-256"></form>
  <div class="etat-haut"><span class="point"></span>Moteur actif</div>
 </div>
 <main>{% if message %}<div class="msg {{ 'err-msg' if erreur else 'ok-msg' }}">{{ message }}</div>{% endif %}
 {% block contenu %}{% endblock %}</main>
</div></div>
{% else %}{% block public %}{% endblock %}{% endif %}
</body></html>"""

CONNEXION = """{% extends "base.html" %}{% block titre %}Connexion{% endblock %}{% block public %}
<div class="connexion"><div class="carte">
 <div class="marque" style="height:auto;padding:0;margin-bottom:28px"><div class="logo">C</div>CVault</div>
 {% if creation %}<h1>Bienvenue</h1><p class="sous" style="margin:4px 0 20px">Première utilisation : choisissez le mot de passe de l'administrateur (8 caractères minimum).</p>
 {% else %}<h1>Connexion</h1><p class="sous" style="margin:4px 0 20px">Espace administrateur</p>{% endif %}
 {% if message %}<div class="msg {{ 'err-msg' if erreur else 'ok-msg' }}">{{ message }}</div>{% endif %}
 <form method="post"><input type="hidden" name="csrf" value="{{ csrf }}">
 {% if creation %}
 <div class="champ"><input type="password" name="mdp" placeholder="Nouveau mot de passe" minlength="8" autofocus autocomplete="new-password" required></div>
 <div class="champ"><input type="password" name="mdp2" placeholder="Confirmer le mot de passe" minlength="8" autocomplete="new-password" required></div>
 <button class="plein" style="width:100%;justify-content:center;padding:9px">Créer et se connecter</button></form>
 {% else %}
 <div class="champ"><input type="password" name="mdp" placeholder="Mot de passe" autofocus autocomplete="current-password" required></div>
 <button class="plein" style="width:100%;justify-content:center;padding:9px">Se connecter</button></form>
 <p class="petit" style="margin:18px 0 0">Mot de passe oublié : <span class="mono">docker compose run --rm cvault reinitialiser-admin</span></p>
 {% endif %}
</div></div>
{% endblock %}{% block contenu %}<div class="carte"><p>Vous êtes déjà connecté. <a href="{{ url_for('accueil') }}">Aller au tableau de bord</a></p></div>{% endblock %}"""

ACCUEIL = """{% extends "base.html" %}{% block titre %}Tableau de bord{% endblock %}{% block contenu %}
<h1>Tableau de bord</h1><div class="sous">7 derniers jours, du {{ sem.du }} au {{ sem.au }}</div>
{% macro evolution(x, inverse=False) %}{% if x is not none %}{% set bon = (x <= 0) if inverse else (x >= 0) %}<span class="{{ 'monte' if bon else 'descend' }}"><svg class="i" viewBox="0 0 24 24">{{ (icones.haut if x >= 0 else icones.bas)|safe }}</svg>{{ ('%.1f' % (x|abs)).replace('.', ',') }} %</span> vs semaine précédente{% else %}première semaine de mesure{% endif %}{% endmacro %}
<div class="stats">
 <div><small>Fichiers analysés</small><b>{{ sem.total }}</b><div class="evol">{{ evolution(sem.evol_total) }}</div></div>
 <div><small>Fichiers signalés</small><b>{{ sem.signales }}</b><div class="evol">{{ evolution(sem.evol_signales, True) }}</div></div>
 <div><small>En quarantaine</small><b>{{ q_statuts.get('EN_QUARANTAINE', 0) }}</b><div class="evol">{{ q_statuts.get('LIBERE', 0) }} libéré(s) · {{ q_statuts.get('SUPPRIME', 0) }} supprimé(s)</div></div>
 <div><small>Temps d'analyse moyen</small><b>{{ ("%.2f" % st.duree_moyenne_ms).replace(".", ",") }} ms</b><div class="evol">{{ st.dernieres_24h }} fichier(s) ces dernières 24 h</div></div>
</div>
<div class="feuille">
 <div class="panneau large">
  <div class="tete"><div><h2>Fichiers analysés</h2></div><a class="bouton" href="{{ url_for('analyses') }}">Journal →</a></div>
  <div class="histo">{% for j in sem.jours %}<div class="groupe" title="{{ j.libelle }} : {{ j.n }} (semaine précédente : {{ j.p }})">
   <span class="b2" style="height:{{ (100 * j.p / sem.max)|round(1) }}%"></span><span class="b1" style="height:{{ (100 * j.n / sem.max)|round(1) }}%"></span></div>{% endfor %}</div>
  <div class="axe">{% for j in sem.jours %}<span>{{ j.libelle }}</span>{% endfor %}</div>
  <div class="legende"><span><i class="rond b1"></i>Cette semaine</span><span><i class="rond b2"></i>Semaine précédente</span></div>
 </div>
 <div class="panneau">
  <div class="tete"><div><h2>Verdicts</h2></div><a class="bouton" href="{{ url_for('analyses', verdict='MALVEILLANT') }}">Refus →</a></div>
  {% set t = sem.total or 1 %}
  <div class="repartition">{% for v in ['MALVEILLANT', 'SUSPECT', 'SAIN', 'ERREUR'] %}{% if sem.verdicts.get(v) %}<span class="c-{{ v }}" style="width:{{ (100 * sem.verdicts[v] / t)|round(1) }}%" title="{{ v|capitalize }} : {{ sem.verdicts[v] }}"></span>{% endif %}{% endfor %}</div>
  <div class="lignes">{% for v, txt, aide in [('MALVEILLANT', 'Malveillant', '≥ 70, refusé'), ('SUSPECT', 'Suspect', '30 à 69, revue'), ('SAIN', 'Sain', '< 30, accepté')] %}
   <div><i class="rond c-{{ v }}"></i><span class="lib">{{ txt }}<small>{{ aide }}</small></span><span class="nb">{{ sem.verdicts[v] }}</span><span class="pc">{{ (100 * sem.verdicts[v] / t)|round|int }} %</span></div>{% endfor %}
   {% if sem.verdicts.ERREUR %}<div><i class="rond c-ERREUR"></i><span class="lib">Erreur<small>fichier illisible ou trop gros</small></span><span class="nb">{{ sem.verdicts.ERREUR }}</span><span class="pc">{{ (100 * sem.verdicts.ERREUR / t)|round|int }} %</span></div>{% endif %}</div>
 </div>
 <div class="panneau">
  <div class="tete"><div><h2>Précision du moteur</h2><div class="sous">{% if ev %}Mesure du {{ ev.date[:10] }} · {{ ev.corpus.total }} fichiers{% else %}Aucune mesure : docker compose run --rm cvault evaluer{% endif %}</div></div>{% if ev %}<a class="bouton" href="{{ url_for('evaluation') }}">Détail →</a>{% endif %}</div>
  {% if ev %}{% for titre, val, aide in [('Détection', ev.nouveau.signale.rappel, 'fichiers piégés signalés'), ('Précision', ev.nouveau.signale.precision, 'alertes justifiées'), ('Sains acceptés', 1 - ev.nouveau.signale.taux_fausses_alertes, 'fichiers sains non signalés')] %}
  <div class="metrique"><div><span>{{ titre }}</span><b>{{ pct0(val) }}</b></div><div class="fine"><span style="width:{{ (100 * val)|round(1) }}%"></span></div></div>{% endfor %}{% endif %}
 </div>
 <div class="panneau">
  <div class="tete"><div><h2>Règles les plus déclenchées</h2></div></div>
  {% set haut = st.top_regles[0][1] if st.top_regles else 1 %}
  <div style="margin-top:10px">{% for r, n in st.top_regles[:5] %}
   <div class="regle"><span class="lib"><span class="puce">{{ r }}</span><small>{{ noms_regles.get(r, '') }}</small></span><div class="fine" style="margin:0"><span style="width:{{ (100 * n / haut)|round(1) }}%"></span></div><span class="nb">{{ n }}</span></div>
  {% else %}<p class="petit">Aucune détection pour l'instant.</p>{% endfor %}</div>
  {% if st.top_familles %}<div class="sous" style="margin-top:10px">Familles reconnues : {% for f, n in st.top_familles[:3] %}<span class="puce">{{ f }} · {{ n }}</span>{% endfor %}</div>{% endif %}
 </div>
 <div class="panneau">
  <div class="tete"><div><h2>Fichiers signalés</h2></div><a class="bouton" href="{{ url_for('liste_quarantaine') }}">Quarantaine →</a></div>
  <svg class="courbe" viewBox="0 0 300 120" preserveAspectRatio="none">
   {% for y in [12, 45, 78, 111] %}<line x1="0" y1="{{ y }}" x2="300" y2="{{ y }}" stroke="#1d2229" stroke-width="1"/>{% endfor %}
   <polyline points="{{ sem.ligne_p }}" fill="none" stroke="#3a414c" stroke-width="1.6" stroke-dasharray="4 4" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
   <polyline points="{{ sem.ligne_n }}" fill="none" stroke="#d5d9df" stroke-width="2" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
  </svg>
  <div class="axe" style="gap:0">{% for j in sem.jours %}<span>{{ j.court }}</span>{% endfor %}</div>
  <div class="legende"><span><i class="rond b1"></i>Cette semaine</span><span><i class="rond b2"></i>Semaine précédente</span></div>
 </div>
 <div class="panneau large">
  <div class="tete"><div><h2>Activité récente</h2></div><a class="bouton" href="{{ url_for('analyses') }}">Tout voir →</a></div>
  <table class="activite">{% for a in recentes %}
   <tr><td><div class="f"><a class="lien-ligne" href="{{ url_for('detail_analyse', id_=a.id) }}"><b>{{ a.fichier }}</b></a><small>{{ depuis(a.date) }} · {{ a.source }}</small></div></td>
   {% set ru = a.regles|unique|list %}<td>{% for r in ru[:3] %}<span class="puce">{{ r }}</span>{% endfor %}{% if ru|length > 3 %}<span class="petit">+{{ ru|length - 3 }}</span>{% endif %}</td>
   <td style="text-align:right;white-space:nowrap"><span class="v {{ a.verdict }}">{{ a.verdict|capitalize }}</span> <span class="score">{{ a.score }}</span></td></tr>
  {% else %}<tr><td class="petit">Aucune analyse pour l'instant.</td></tr>{% endfor %}</table>
 </div>
 <div class="panneau">
  <div class="tete"><div><h2>État du système</h2></div></div>
  <div class="etat" style="margin-top:8px">
   <div><i></i><span><b>Analyseurs actifs</b><small>{{ systeme.analyseurs|join(' · ') }}</small></span></div>
   <div><i class="{{ '' if systeme.yara else 'off' }}"></i><span><b>Règles YARA</b><small>{{ "{:,}".format(systeme.yara).replace(",", " ") ~ ' règle(s) compilée(s)' if systeme.yara else 'aucune règle chargée' }}</small></span></div>
   <div><i class="{{ '' if systeme.clamav else 'off' }}"></i><span><b>Antivirus ClamAV</b><small>{{ 'configuré : ' ~ systeme.clamav if systeme.clamav else 'non configuré (option)' }}</small></span></div>
   <div><i class="{{ '' if empreintes > 10 else 'alerte' }}"></i><span><b>Malwares connus</b><small>{{ "{:,}".format(empreintes).replace(",", " ") }} empreintes · {{ base_info }}</small></span></div>
   <div><i class="{{ 'off' if not controle else ('' if controle.ok else 'ko') }}"></i><span><b>Intégrité de la quarantaine</b><small>{% if controle %}{{ controle.intacts }}/{{ controle.total }} intact(s) · {{ depuis(controle.date) }}{% else %}pas encore contrôlée depuis le démarrage{% endif %}</small></span></div>
   <div><i></i><span><b>Règles de décision</b><small>suspect ≥ {{ systeme.seuils[0] }} · malveillant ≥ {{ systeme.seuils[1] }} · rétention {{ systeme.retention }} jours</small></span></div>
   {% for w in systeme.avertissements %}<div><i class="alerte"></i><span><b>Avertissement</b><small>{{ w }}</small></span></div>{% endfor %}
  </div>
 </div>
</div>
{% endblock %}"""

ANALYSES = """{% extends "base.html" %}{% block titre %}Analyses{% endblock %}{% block contenu %}
<div class="entete"><div><h1>Analyses</h1><div class="sous">{% if recherche %}Résultats pour « {{ recherche }} » · {% endif %}{{ total }} analyse(s) · métadonnées uniquement, jamais le contenu</div></div></div>
<div class="barre-outils"><div class="onglets">
 <a href="{{ url_for('analyses', q=recherche) }}" class="{{ 'actif' if not filtre }}">Toutes<small>{{ comptes.values()|sum }}</small></a>
 {% for v in ['MALVEILLANT','SUSPECT','SAIN','ERREUR'] %}<a href="{{ url_for('analyses', verdict=v, q=recherche) }}" class="{{ 'actif' if filtre == v }}">{{ v|capitalize }}<small>{{ comptes.get(v, 0) }}</small></a>{% endfor %}</div>
 {% if recherche %}<a class="bouton" href="{{ url_for('analyses', verdict=filtre) }}">Effacer la recherche</a>{% endif %}</div>
<div class="tableau"><table><thead><tr><th>Date (UTC)</th><th>Canal</th><th>Fichier</th><th>Verdict</th><th>Score</th><th>Règles</th><th>Quarantaine</th></tr></thead><tbody>
{% for a in lignes %}<tr><td class="mono">{{ a.date[:16].replace('T', ' ') }}</td><td><span class="puce">{{ a.source }}</span></td>
<td><a class="lien-ligne" href="{{ url_for('detail_analyse', id_=a.id) }}">{{ a.fichier }}</a><div class="petit"><span class="mono">{{ a.sha256[:16] }}…</span> · {{ a.type_reel or 'type inconnu' }}</div></td>
<td><span class="v {{ a.verdict }}">{{ a.verdict|capitalize }}</span></td><td><b style="font-weight:600">{{ a.score }}</b>{% if a.decisif %}<div class="petit">décisif</div>{% endif %}</td>
<td>{% for r in a.regles|unique %}<span class="puce">{{ r }}</span>{% endfor %}{% if a.familles %}<div class="petit">{{ a.familles|join(', ') }}</div>{% endif %}</td>
<td>{% if a.quarantaine %}<a class="mono" href="{{ url_for('detail_quarantaine', id_=a.quarantaine) }}">{{ a.quarantaine }}</a>{% else %}<span class="petit">-</span>{% endif %}</td></tr>
{% else %}<tr><td colspan=7 class="vide">Aucune analyse.</td></tr>{% endfor %}</tbody></table></div>
<div class="pagination"><span>Page {{ page_n }} sur {{ pages }} · {{ par_page }} par page</span><span>
{% if page_n > 1 %}<a href="{{ url_for('analyses', verdict=filtre, q=recherche, page=page_n - 1) }}">← Précédente</a>{% else %}<span class="desactive">← Précédente</span>{% endif %}
{% if page_n < pages %}<a href="{{ url_for('analyses', verdict=filtre, q=recherche, page=page_n + 1) }}">Suivante →</a>{% else %}<span class="desactive">Suivante →</span>{% endif %}</span></div>
{% endblock %}"""

ERREUR_PAGE = """{% extends "base.html" %}{% block titre %}Erreur {{ code }}{% endblock %}{% block contenu %}
<div class="carte" style="max-width:560px"><h2>Page introuvable ou action refusée</h2>
<p class="petit">Vérifier l'adresse, ou revenir au <a href="{{ url_for('accueil') }}">tableau de bord</a>.</p></div>
{% endblock %}"""

ANALYSE = """{% extends "base.html" %}{% block titre %}{{ a.fichier }}{% endblock %}{% block contenu %}
<div class="entete"><div><div class="petit"><a href="{{ url_for('analyses') }}">Analyses</a> / n° {{ a.id }}</div>
<h1 style="margin-top:4px">{{ a.fichier }}</h1><div class="sous">Analysé {{ depuis(a.date) }} ({{ a.date[:19].replace('T', ' ') }} UTC) · canal {{ a.source }}</div></div>
{% if a.quarantaine %}<a class="bouton" href="{{ url_for('detail_quarantaine', id_=a.quarantaine) }}">Voir en quarantaine</a>{% endif %}</div>
<div class="deux"><div class="carte"><h2>Verdict</h2>
 <div class="gros-verdict"><div class="score">{{ a.score }}<span class="petit" style="font-size:14px"> / 100</span></div><div><span class="v {{ a.verdict }}">{{ a.verdict|capitalize }}</span>{% if a.decisif %}<div class="petit" style="margin-top:4px">signature certaine : verdict décisif</div>{% endif %}</div></div>
 <div class="jauge"><span style="width:{{ a.score }}%;background:{{ 'var(--rouge)' if a.score >= 70 else ('var(--orange)' if a.score >= 30 else 'var(--vert)') }}"></span></div>
 <div class="graduation petit"><span style="left:0">0</span><span style="left:30%">30 · suspect</span><span style="left:70%">70 · malveillant</span><span style="right:0">100</span></div>
 <table class="fiche" style="margin-top:16px"><tr><th>SHA-256</th><td class="mono">{{ a.sha256 }}</td></tr><tr><th>Type réel</th><td>{{ a.type_reel or 'inconnu' }}</td></tr>
 <tr><th>Taille</th><td>{{ a.taille }} octets</td></tr><tr><th>Durée</th><td>{{ ("%.2f" % (a.duree_ms or 0)).replace(".", ",") }} ms</td></tr>
 <tr><th>Quarantaine</th><td>{% if a.quarantaine %}<a class="mono" href="{{ url_for('detail_quarantaine', id_=a.quarantaine) }}">{{ a.quarantaine }}</a>{% else %}non isolé{% endif %}</td></tr></table></div>
<div class="carte"><h2>Règles déclenchées</h2>
 <div class="liste" style="margin-top:0">{% for r in a.regles|unique %}<div><span class="nom"><b class="mono">{{ r }}</b><small>{{ noms_regles.get(r, '') }}</small></span></div>
 {% else %}<p class="petit">Aucune règle déclenchée : fichier sain.</p>{% endfor %}</div>
 {% if a.familles %}<p style="margin:12px 0 0">Famille(s) de malware : {% for f in a.familles %}<span class="puce">{{ f }}</span>{% endfor %}</p>{% endif %}
 <p class="petit" style="margin:14px 0 0">Le détail de chaque détection (gravité, confiance, explication) est conservé dans le détail de quarantaine.</p></div></div>
<div class="carte"><h2>Le même fichier ailleurs</h2><p class="sous" style="margin:-8px 0 12px">Autres analyses avec la même empreinte SHA-256 (même contenu, nom éventuellement différent)</p>
{% if autres %}<table><tr><th>Date</th><th>Canal</th><th>Nom</th><th>Verdict</th></tr>{% for o in autres %}<tr><td class="mono">{{ o.date[:16].replace('T', ' ') }}</td><td><span class="puce">{{ o.source }}</span></td><td><a href="{{ url_for('detail_analyse', id_=o.id) }}">{{ o.fichier }}</a></td><td><span class="v {{ o.verdict }}">{{ o.verdict|capitalize }}</span> {{ o.score }}</td></tr>{% endfor %}</table>
{% else %}<p class="petit" style="margin:0">Première fois que ce contenu est reçu.</p>{% endif %}</div>
{% endblock %}"""

QUARANTAINE = """{% extends "base.html" %}{% block titre %}Quarantaine{% endblock %}{% block contenu %}
<div class="entete"><div><h1>Quarantaine</h1><div class="sous">Copies chiffrées AES-256-GCM · aucune ne peut être téléchargée depuis cette interface</div></div>
<div><form class="inline" method="post" action="{{ url_for('verifier') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><button>Contrôler l'intégrité</button></form>
<form class="inline" method="post" action="{{ url_for('purger') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><button>Purger les expirés</button></form></div></div>
<div class="mini">
 <div><small>En quarantaine</small><b>{{ resume.en_quarantaine }}</b></div>
 <div><small>Malveillants / suspects</small><b>{{ resume.malveillants }}</b> <span class="petit">/ {{ resume.suspects }}</span></div>
 <div><small>Occurrences cumulées</small><b>{{ resume.occurrences }}</b> <span class="petit">envois bloqués</span></div>
 <div><small>Prochaine expiration</small><b>{{ resume.expiration or '-' }}</b></div>
</div>
{% if controle %}<div class="carte" style="margin-bottom:18px"><h2>Contrôle d'intégrité (déchiffrement + empreinte)</h2>
{% for c in controle %}<div style="margin:6px 0"><span class="v {{ c.etat }}">{{ c.etat }}</span> <span class="mono">{{ c.id }}</span> {{ c.nom }}</div>{% else %}<span class="petit">Rien à contrôler.</span>{% endfor %}</div>{% endif %}
<div class="barre-outils"><div class="onglets">{% for s in statuts %}<a href="{{ url_for('liste_quarantaine', statut=s) }}" class="{{ 'actif' if filtre == s }}">{{ libelles_filtre[s] }}</a>{% endfor %}
<a href="{{ url_for('liste_quarantaine', statut='tous') }}" class="{{ 'actif' if filtre == 'tous' }}">Tous</a></div><span class="petit">{{ elements|length }} élément(s)</span></div>
<div class="tableau"><table><thead><tr><th>Fichier</th><th>Verdict</th><th>Canal</th><th>Occ.</th><th>Entrée</th><th>Expiration</th><th>Statut</th></tr></thead><tbody>
{% for e in elements %}<tr><td><a href="{{ url_for('detail_quarantaine', id_=e.id) }}"><b style="font-weight:500">{{ e.nom }}</b></a><div class="petit mono">{{ e.id }}</div></td>
<td><span class="v {{ e.verdict }}">{{ e.verdict|capitalize }}</span> <b style="font-weight:600">{{ e.score }}</b></td><td><span class="puce">{{ e.source }}</span></td><td>{{ e.occurrences }}</td>
<td class="mono">{{ e.date_entree[:16].replace('T', ' ') }}</td><td class="mono">{{ e.date_expiration[:10] }}</td><td><span class="v {{ e.statut }}">{{ libelles[e.statut] }}</span></td></tr>
{% else %}<tr><td colspan=7 class="vide">Aucun élément.</td></tr>{% endfor %}</tbody></table></div>
{% endblock %}"""

DETAIL = """{% extends "base.html" %}{% block titre %}{{ e.nom }}{% endblock %}{% block contenu %}
<div class="entete"><div><div class="petit"><a href="{{ url_for('liste_quarantaine') }}">Quarantaine</a> / {{ e.id }}</div>
<h1 style="margin-top:4px">{{ e.nom }}</h1></div><div style="display:flex;gap:20px"><span class="v {{ e.verdict }}">{{ e.verdict|capitalize }} · {{ e.score }}</span><span class="v {{ e.statut }}">{{ libelles[e.statut] }}</span></div></div>
<div class="deux"><div class="carte"><h2>Élément</h2><table class="fiche">
<tr><th>SHA-256</th><td class="mono">{{ e.sha256 }}</td></tr><tr><th>Taille</th><td>{{ e.taille }} octets</td></tr>
<tr><th>Canal</th><td><span class="puce">{{ e.source }}</span> <span class="petit">{{ e.origine }}</span></td></tr><tr><th>Occurrences</th><td>{{ e.occurrences }}</td></tr>
<tr><th>Entrée</th><td class="mono">{{ e.date_entree[:19].replace('T', ' ') }}</td></tr><tr><th>Expiration</th><td class="mono">{{ e.date_expiration[:19].replace('T', ' ') }}</td></tr></table></div>
<div class="carte"><h2>Actions</h2>{% if e.statut == 'EN_QUARANTAINE' %}
<form class="action" method="post" action="{{ url_for('liberer', id_=e.id) }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<p><b style="font-weight:600">Libérer</b> - faux positif : le fichier est déchiffré, vérifié puis copié dans <span class="puce">liberes/</span>.</p>
<input type="text" name="motif" placeholder="Motif (obligatoire)" required>
<div class="champ"><label><input type="checkbox" name="liste_blanche" value="1"> Ajouter à la liste blanche (ne plus le bloquer)</label></div><button class="plein">Libérer</button></form>
<form class="action rouge" method="post" action="{{ url_for('supprimer', id_=e.id) }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<p><b style="font-weight:600">Supprimer</b> - attaque confirmée : la copie chiffrée est effacée, l'historique est conservé.</p>
<input type="text" name="motif" placeholder="Motif (obligatoire)" required><div class="champ"></div><button class="danger">Supprimer</button></form>
{% else %}<p class="petit">Aucune action possible : l'élément n'est plus en quarantaine.</p>{% endif %}</div></div>
<div class="trois"><div class="tableau"><table><thead><tr><th>Règle</th><th>Gravité</th><th>Confiance</th><th>Détail</th></tr></thead><tbody>
{% for d in e.detections %}<tr><td style="min-width:180px"><span class="puce">{{ d.id }}</span><div class="petit">{{ d.nom or "" }}</div></td><td><b style="font-weight:600">{{ d.score }}</b></td><td>{{ d.confiance }}</td><td>{{ d.detail or "" }}</td></tr>{% endfor %}</tbody></table></div>
<div class="carte"><h2>Historique</h2><div class="chrono">{% for a in e.historique %}<div><b style="font-weight:600">{{ a.action.replace('_', ' ')|capitalize }}</b>
<div class="petit">{{ a.date[:19].replace('T', ' ') }} · {{ a.acteur }}</div><div>{{ a.motif }}</div></div>{% endfor %}</div></div></div>
{% endblock %}"""

EVALUATION = """{% extends "base.html" %}{% block titre %}Précision{% endblock %}{% block contenu %}
<div class="entete"><div><h1>Précision du moteur</h1>
<div class="sous">{% if ev %}Mesure du {{ ev.date[:10] }} sur {{ ev.corpus.total }} fichiers ({{ ev.corpus.pieges }} piégés, {{ ev.corpus.sains }} sains) · seuils SUSPECT ≥ {{ ev.seuils.suspect }}, MALVEILLANT ≥ {{ ev.seuils.malveillant }}{% else %}Aucune mesure{% endif %}</div></div></div>
{% if not ev %}<div class="carte"><p>Lancer <span class="puce">docker compose run --rm cvault evaluer</span> pour mesurer la précision.</p></div>{% else %}
<div class="mini" style="margin:0 0 22px">
{% for titre, val, anc in [("Taux de détection", ev.nouveau.signale.rappel, ev.ancien.signale.rappel),
  ("Fausses alertes", ev.nouveau.signale.taux_fausses_alertes, ev.ancien.signale.taux_fausses_alertes),
  ("Précision", ev.nouveau.signale.precision, ev.ancien.signale.precision),
  ("Fichiers sains refusés", ev.nouveau.bloque.taux_fausses_alertes, ev.ancien.bloque.taux_fausses_alertes)] %}
 <div><small>{{ titre }}</small><b style="font-size:22px">{{ pct(val) }}</b><div class="petit">ancien calcul : {{ pct(anc) }}</div></div>{% endfor %}
</div>
<div class="deux"><div class="carte"><h2>Matrice de confusion (niveau « signalé »)</h2>{% set m = ev.nouveau.signale %}
<table><tr><th></th><th>Signalé</th><th>Non signalé</th></tr>
<tr><td><b style="font-weight:500">Fichier piégé</b></td><td><span class="v SAIN">VP {{ m.VP }}</span></td><td><span class="v {{ 'MALVEILLANT' if m.FN else 'ERREUR' }}">FN {{ m.FN }}</span></td></tr>
<tr><td><b style="font-weight:500">Fichier sain</b></td><td><span class="v {{ 'SUSPECT' if m.FP else 'ERREUR' }}">FP {{ m.FP }}</span></td><td><span class="v SAIN">VN {{ m.VN }}</span></td></tr></table>
<h2 style="margin:22px 0 10px">Erreurs restantes</h2>{% for x in ev.erreurs %}<div style="margin:10px 0"><span class="puce">{{ x.fichier }}</span> attendu {{ x.attendu }} → <span class="v {{ x.verdict }}">{{ x.verdict|capitalize }} {{ x.score }}</span>
<div class="petit">{{ x.description }}</div></div>{% else %}<p class="petit">Aucune.</p>{% endfor %}</div>
<div class="tableau"><table class="nowrap"><thead><tr><th>Seuil</th><th>Détection</th><th>Fausses alertes</th><th>Ancien · détection</th><th>Ancien · alertes</th></tr></thead><tbody>
{% for b in ev.balayage %}<tr class="{{ 'surligne' if b.seuil in (ev.seuils.suspect, ev.seuils.malveillant) }}"><td>{{ b.seuil }}{% if b.seuil == ev.seuils.suspect %} <span class="petit">suspect</span>{% elif b.seuil == ev.seuils.malveillant %} <span class="petit">malveillant</span>{% endif %}</td>
<td>{{ pct(b.nouveau.rappel) }}</td><td>{{ pct(b.nouveau.taux_fausses_alertes) }}</td><td class="petit">{{ pct(b.ancien.rappel) }}</td><td class="petit">{{ pct(b.ancien.taux_fausses_alertes) }}</td></tr>{% endfor %}</tbody></table></div></div>
<div class="carte"><h2>Par catégorie</h2><div class="barres">{% for c in ev.categories %}
<div><span>{{ c.categorie }} <span class="petit">({{ c.etiquette }})</span></span>
<div class="piste"><span class="{{ 'c-ok' if c.etiquette == 'piégé' else ('c-m' if c.signales else 'c-ok') }}" style="width:{{ (100 * (c.signales if c.etiquette == 'piégé' else (c.total - c.signales)) / c.total)|round(1) }}%"></span></div>
<b>{{ c.signales }}/{{ c.total }}</b></div>{% endfor %}</div>
<p class="petit" style="margin:10px 0 0">Barre verte = bon résultat : fichiers piégés signalés, fichiers sains non signalés. Le chiffre indique les fichiers signalés.</p></div>
{% endif %}{% endblock %}"""


JOURS = ["lun.", "mar.", "mer.", "jeu.", "ven.", "sam.", "dim."]


def jours_recents(par_jour: list[dict], n: int = 7) -> list[dict]:
    """Les n derniers jours, y compris ceux sans analyse (pour un graphique sans trou)."""
    from datetime import datetime, timedelta, timezone
    connus = {j["jour"]: j for j in par_jour}
    out = []
    for k in range(n - 1, -1, -1):
        d = datetime.now(timezone.utc).date() - timedelta(days=k)
        j = connus.get(d.isoformat(), {})
        m, s, t = j.get("malveillant") or 0, j.get("suspect") or 0, j.get("total") or 0
        out.append({"libelle": f"{JOURS[d.weekday()]} {d.day:02d}", "total": t, "malveillant": m, "suspect": s,
                    "sain": max(0, t - m - s)})
    return out


COULEURS = [("#eceffd", "#5a67d8"), ("#fff1dc", "#c97a12"), ("#e2f6fa", "#1b93a9"), ("#f1ecfd", "#7c6fd8"),
            ("#fdecec", "#c4282d")]


def semaine(par_jour: dict[str, dict]) -> dict:
    """Les 7 derniers jours comparés aux 7 jours précédents (histogramme, anneau et courbe)."""
    from datetime import datetime, timedelta, timezone
    aujourd_hui = datetime.now(timezone.utc).date()
    jours, verdicts = [], {"MALVEILLANT": 0, "SUSPECT": 0, "SAIN": 0, "ERREUR": 0}
    signales = signales_p = 0
    for k in range(6, -1, -1):
        d, dp = aujourd_hui - timedelta(days=k), aujourd_hui - timedelta(days=k + 7)
        cur, prev = par_jour.get(d.isoformat(), {}), par_jour.get(dp.isoformat(), {})
        for v, n in cur.items():
            verdicts[v] = verdicts.get(v, 0) + n
        s_cur = cur.get("MALVEILLANT", 0) + cur.get("SUSPECT", 0)
        s_prev = prev.get("MALVEILLANT", 0) + prev.get("SUSPECT", 0)
        signales, signales_p = signales + s_cur, signales_p + s_prev
        jours.append({"libelle": f"{JOURS[d.weekday()]} {d.day:02d}", "court": f"{d.day:02d}",
                      "n": sum(cur.values()), "p": sum(prev.values()), "s": s_cur, "sp": s_prev})
    total, total_p = sum(j["n"] for j in jours), sum(j["p"] for j in jours)
    evol = lambda a, b: None if not b else round(100 * (a - b) / b, 1)

    def ligne(cle: str) -> str:
        m = max([max(j["s"], j["sp"]) for j in jours] + [1])
        return " ".join(f"{round(i * 300 / 6, 1)},{round(112 - 100 * j[cle] / m, 1)}" for i, j in enumerate(jours))

    return {"jours": jours, "total": total, "verdicts": verdicts, "signales": signales,
            "evol_total": evol(total, total_p), "evol_signales": evol(signales, signales_p),
            "max": max([max(j["n"], j["p"]) for j in jours] + [1]),
            "du": (aujourd_hui - timedelta(days=6)).strftime("%d/%m"), "au": aujourd_hui.strftime("%d/%m"),
            "ligne_n": ligne("s"), "ligne_p": ligne("sp")}


def depuis(date_iso: str) -> str:
    """« il y a 5 min », « il y a 3 h », « il y a 2 j » (dates UTC du journal)."""
    from datetime import datetime, timezone
    try:
        d = datetime.fromisoformat(date_iso)
    except (TypeError, ValueError):
        return date_iso or ""
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    s = max(0, int((datetime.now(timezone.utc) - d).total_seconds()))
    if s < 60:
        return "à l'instant"
    if s < 3600:
        return f"il y a {s // 60} min"
    if s < 86400:
        return f"il y a {s // 3600} h"
    return f"il y a {s // 86400} j"


def etat_systeme(config: Config) -> dict:
    """Analyseurs réellement chargés (calculé une fois au démarrage du tableau de bord)."""
    try:
        from .analyseurs import construire_analyseurs
        analyseurs, avertissements = construire_analyseurs(config)
    except Exception as e:                       # le tableau de bord doit démarrer même si un module manque
        analyseurs, avertissements = [], [f"analyseurs non chargés ({e})"]
    yara = 0
    for a in analyseurs:
        if a.nom == "yara":
            try:
                yara = sum(1 for _ in a.regles)
            except Exception:
                yara = 1
    return {"analyseurs": [a.nom for a in analyseurs if a.nom not in ("yara", "clamav")] or ["aucun"],
            "yara": yara, "clamav": config.clamav, "avertissements": avertissements,
            "seuils": (config.seuil_suspect, config.seuil_malveillant),
            "retention": config.quarantaine_retention_jours}


MDP_MIN = 8
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}       # paramètres recommandés pour une connexion interactive


def _empreinte(mdp: str, sel: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(mdp.encode("utf-8"), salt=sel, n=n, r=r, p=p, dklen=32)


def definir_mot_de_passe(fichier: Path, mdp: str) -> None:
    """Enregistre l'empreinte scrypt du mot de passe (jamais le mot de passe). Échoue si un mot de passe existe."""
    if len(mdp) < MDP_MIN:
        raise ValueError(f"au moins {MDP_MIN} caractères")
    from datetime import datetime, timezone
    sel = secrets.token_bytes(16)
    donnees = {"algo": "scrypt", **SCRYPT, "sel": sel.hex(), "empreinte": _empreinte(mdp, sel, **SCRYPT).hex(),
               "cree_le": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    fichier = Path(fichier)
    fichier.parent.mkdir(parents=True, exist_ok=True)
    with open(fichier, "x", encoding="utf-8") as f:       # « x » : jamais d'écrasement
        json.dump(donnees, f)
    try:
        os.chmod(fichier, 0o600)
    except OSError:
        pass


def _lire_mdp(fichier: Path) -> dict | None:
    try:
        d = json.loads(Path(fichier).read_text(encoding="utf-8"))
        return d if d.get("algo") == "scrypt" else None
    except (OSError, ValueError, AttributeError):
        return None


def verifier_mot_de_passe(fichier: Path, mdp: str) -> str | None:
    """Retourne la version du mot de passe (pour la session) s'il est correct, sinon None."""
    d = _lire_mdp(fichier)
    if not d:
        return None
    try:
        calcul = _empreinte(mdp, bytes.fromhex(d["sel"]), d["n"], d["r"], d["p"])
        ok = hmac.compare_digest(calcul, bytes.fromhex(d["empreinte"]))
    except (KeyError, ValueError, TypeError):
        return None
    return d["empreinte"][:16] if ok else None


def version_mot_de_passe(fichier: Path) -> str | None:
    d = _lire_mdp(fichier)
    return d["empreinte"][:16] if d and "empreinte" in d else None


def reinitialiser_mot_de_passe(fichier: Path) -> bool:
    """Supprime le mot de passe : la prochaine visite en demande un nouveau ; les sessions ouvertes sont fermées."""
    try:
        Path(fichier).unlink()
        return True
    except FileNotFoundError:
        return False


def pct0(x: float) -> str:
    return f"{round(x * 100)} %"


def pct(x: float) -> str:
    return f"{x * 100:.1f} %".replace(".", ",")


def creer_tableau(config: Config, dossier_quarantaine: Path, dossier_logs: Path, dossier_liberes: Path,
                  fichier_mdp: Path = Path("donnees") / "admin.json") -> Flask:
    fichier_mdp = Path(fichier_mdp)
    dossier_logs = Path(dossier_logs)
    journal = Journal(dossier_logs / "administration.log")
    quarantaine = Quarantaine(dossier_quarantaine, Journal(dossier_logs / "quarantaine.log"),
                              config.quarantaine_niveau, config.quarantaine_retention_jours)
    historique = Historique(dossier_logs / "analyses.db")
    systeme = etat_systeme(config)
    dernier_controle: dict = {}

    app = Flask(__name__)
    app.jinja_loader = DictLoader({"base.html": BASE, "connexion.html": CONNEXION, "accueil.html": ACCUEIL,
                                   "analyse.html": ANALYSE, "erreur.html": ERREUR_PAGE,
                                   "analyses.html": ANALYSES, "quarantaine.html": QUARANTAINE,
                                   "detail.html": DETAIL, "evaluation.html": EVALUATION})
    app.secret_key = secrets.token_bytes(32)          # nouvelle clé à chaque démarrage : sessions non rejouables
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      PERMANENT_SESSION_LIFETIME=timedelta(minutes=30), MAX_CONTENT_LENGTH=16 * 1024)
    echecs: dict[str, list[float]] = {}

    def page(modele: str, **ctx):
        return render_template(modele, version=__version__, csrf=jeton(), pct=pct, pct0=pct0, icones=ICONES,
                               depuis=depuis, couleurs=COULEURS,
                               libelles=LIBELLES, libelles_filtre=LIBELLES_FILTRE, **ctx)

    def jeton() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    def acteur() -> str:
        return f"admin-web ({request.remote_addr})"

    @app.context_processor
    def compteurs():
        if not session.get("admin"):
            return {}
        return {"en_attente": len(quarantaine.lister(EN_QUARANTAINE))}

    @app.after_request
    def entetes(rep):
        rep.headers["Content-Security-Policy"] = ("default-src 'none'; style-src 'unsafe-inline'; "
                                                  "form-action 'self'; frame-ancestors 'none'")
        rep.headers["X-Frame-Options"] = "DENY"
        rep.headers["X-Content-Type-Options"] = "nosniff"
        rep.headers["Referrer-Policy"] = "no-referrer"
        rep.headers["Cache-Control"] = "no-store"
        return rep

    @app.before_request
    def controles():
        if session.get("admin") and session.get("mdp") != version_mot_de_passe(fichier_mdp):
            session.clear()                           # mot de passe réinitialisé ou changé : reconnexion
        if request.endpoint in ("connexion", "static"):
            pass
        elif not session.get("admin"):
            return redirect(url_for("connexion"))
        if request.method == "POST":
            envoye = request.form.get("csrf", "")
            if not envoye or not hmac.compare_digest(envoye, session.get("csrf", "")):
                abort(400, "jeton anti-CSRF invalide")

    @app.route("/connexion", methods=["GET", "POST"])
    def connexion():
        creation = not fichier_mdp.is_file()          # première visite : l'administrateur choisit son mot de passe
        if request.method == "GET":
            return page("connexion.html", creation=creation)
        ip = request.remote_addr or "?"
        recents = [t for t in echecs.get(ip, []) if time.time() - t < 300]
        if len(recents) >= 5:                         # 5 essais ratés en 5 minutes : blocage temporaire
            journal.ecrire("CONNEXION_BLOQUEE", ip=ip)
            return page("connexion.html", creation=creation, message="Trop d'essais. Réessayer dans 5 minutes.",
                        erreur=True), 429
        mdp = request.form.get("mdp", "")[:200]
        if creation:
            if len(mdp) < MDP_MIN:
                return page("connexion.html", creation=True, erreur=True,
                            message=f"Le mot de passe doit contenir au moins {MDP_MIN} caractères."), 400
            if mdp != request.form.get("mdp2", "")[:200]:
                return page("connexion.html", creation=True, erreur=True,
                            message="Les deux mots de passe sont différents."), 400
            try:
                definir_mot_de_passe(fichier_mdp, mdp)
            except FileExistsError:                   # créé entre-temps depuis un autre onglet
                return page("connexion.html", message="Un mot de passe existe déjà : connectez-vous.", erreur=True), 409
            journal.ecrire("MOT_DE_PASSE_CREE", ip=ip)
            version = version_mot_de_passe(fichier_mdp)
        else:
            version = verifier_mot_de_passe(fichier_mdp, mdp)
            if not version:
                echecs[ip] = recents + [time.time()]
                journal.ecrire("CONNEXION_REFUSEE", ip=ip)
                return page("connexion.html", message="Mot de passe incorrect.", erreur=True), 401
        session.clear()
        session.permanent = True
        session["admin"] = True
        session["mdp"] = version
        echecs.pop(ip, None)
        journal.ecrire("CONNEXION", ip=ip)
        return redirect(url_for("accueil"))

    @app.get("/deconnexion")
    def deconnexion():
        session.clear()
        return redirect(url_for("connexion"))

    def derniere_evaluation():
        f = dossier_logs / "derniere_evaluation.json"
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def info_empreintes():
        try:
            regles = [r for r in charger_regles(config.regles) if isinstance(r, RegleEmpreinte)]
        except Exception:
            return 0, "règles illisibles"
        total = sum(r.nombre for r in regles)
        bases = [b for r in regles for b in r.bases]
        if not bases:
            return total, "base MalwareBazaar non importée"
        return total, "MalwareBazaar, mise à jour le " + bases[0].meta.get("mise_a_jour", "?")[:10]

    def noms_regles() -> dict:
        noms = {}
        try:
            noms = {r.id: r.nom for r in charger_regles(config.regles)}
        except Exception:
            pass
        for e in quarantaine.lister(None):
            for d in e["detections"]:
                noms.setdefault(d["id"], d.get("nom") or "")
        return noms

    @app.get("/")
    def accueil():
        st = historique.statistiques()
        q_statuts = {}
        for e in quarantaine.lister(None):
            q_statuts[e["statut"]] = q_statuts.get(e["statut"], 0) + 1
        empreintes, base_info = info_empreintes()
        noms = noms_regles()
        return page("accueil.html", st=st, q_statuts=q_statuts, empreintes=empreintes, base_info=base_info,
                    sem=semaine(historique.par_jour(14)), noms_regles=noms, ev=derniere_evaluation(),
                    recentes=historique.dernieres(6), systeme=systeme, controle=dernier_controle or None)

    @app.get("/analyses")
    def analyses():
        verdict = request.args.get("verdict")
        verdict = verdict if verdict in ("MALVEILLANT", "SUSPECT", "SAIN", "ERREUR") else None
        recherche = (request.args.get("q") or "").strip()[:100] or None
        par_page = 50
        total = historique.compter(verdict, recherche)
        pages = max(1, -(-total // par_page))
        try:
            n = min(max(1, int(request.args.get("page", 1))), pages)
        except ValueError:
            n = 1
        return page("analyses.html", lignes=historique.dernieres(par_page, verdict, recherche, (n - 1) * par_page),
                    filtre=verdict, recherche=recherche, total=total, comptes=historique.comptes_verdicts(recherche),
                    page_n=n, pages=pages, par_page=par_page)

    @app.get("/analyses/<int:id_>")
    def detail_analyse(id_: int):
        a = historique.par_id(id_)
        if a is None:
            abort(404)
        return page("analyse.html", a=a, autres=historique.meme_empreinte(a["sha256"], id_),
                    noms_regles=noms_regles())

    @app.get("/quarantaine")
    def liste_quarantaine(controle=None, message=None, erreur=False):
        demande = request.args.get("statut", EN_QUARANTAINE)
        filtre = demande if demande in STATUTS or demande == "tous" else EN_QUARANTAINE
        actifs = quarantaine.lister(EN_QUARANTAINE)
        resume = {"en_quarantaine": len(actifs),
                  "malveillants": sum(e["verdict"] == "MALVEILLANT" for e in actifs),
                  "suspects": sum(e["verdict"] == "SUSPECT" for e in actifs),
                  "occurrences": sum(e["occurrences"] for e in actifs),
                  "expiration": min((e["date_expiration"][:10] for e in actifs), default=None)}
        return page("quarantaine.html", elements=quarantaine.lister(None if filtre == "tous" else filtre),
                    statuts=STATUTS, filtre=filtre, controle=controle, message=message, erreur=erreur, resume=resume)

    def element(id_: str) -> dict:
        try:
            return quarantaine.details(id_)
        except ErreurQuarantaine:
            abort(404)

    @app.get("/quarantaine/<id_>")
    def detail_quarantaine(id_: str, message=None, erreur=False):
        return page("detail.html", e=element(id_), message=message, erreur=erreur)

    @app.post("/quarantaine/<id_>/liberer")
    def liberer(id_: str):
        element(id_)
        try:
            cible = quarantaine.liberer(id_, dossier_liberes, request.form.get("motif", ""), acteur(),
                                        config.liste_blanche if request.form.get("liste_blanche") else None)
        except ErreurQuarantaine as e:
            return detail_quarantaine(id_, f"Impossible de libérer : {e}", True), 400
        journal.ecrire("LIBERATION_WEB", id=id_, ip=request.remote_addr)
        return detail_quarantaine(id_, f"Fichier libéré après vérification : liberes/{cible.name}")

    @app.post("/quarantaine/<id_>/supprimer")
    def supprimer(id_: str):
        element(id_)
        try:
            quarantaine.supprimer(id_, request.form.get("motif", ""), acteur())
        except ErreurQuarantaine as e:
            return detail_quarantaine(id_, f"Impossible de supprimer : {e}", True), 400
        journal.ecrire("SUPPRESSION_WEB", id=id_, ip=request.remote_addr)
        return detail_quarantaine(id_, "Copie chiffrée supprimée ; l'historique est conservé.")

    @app.post("/quarantaine/verifier")
    def verifier():
        rapport = quarantaine.verifier()
        ko = [r for r in rapport if r["etat"] != "INTACT"]
        from datetime import datetime, timezone
        dernier_controle.update(date=datetime.now(timezone.utc).isoformat(timespec="seconds"), total=len(rapport),
                                intacts=len(rapport) - len(ko), ok=not ko)
        return liste_quarantaine(rapport, f"{len(rapport) - len(ko)}/{len(rapport)} élément(s) intact(s)"
                                 + (f", {len(ko)} problème(s) !" if ko else "."), bool(ko))

    @app.post("/quarantaine/purger")
    def purger():
        expires = quarantaine.purger()
        return liste_quarantaine(None, f"{len(expires)} élément(s) expiré(s) purgé(s).")

    @app.get("/evaluation")
    def evaluation():
        return page("evaluation.html", ev=derniere_evaluation())

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    def erreur_http(e):
        return page("connexion.html" if not session.get("admin") else "erreur.html", code=e.code,
                    message=f"Erreur {e.code} : {e.description}", erreur=True), e.code

    return app
