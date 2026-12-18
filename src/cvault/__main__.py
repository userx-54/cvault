"""CVault - analyse statique des fichiers reçus.

Utilisation avec Docker (aucune installation de Python nécessaire) :
  docker compose up -d                  démarrer CVault (API, page de vérification, tableau de bord, site de démo)
  docker compose up -d admin            démarrer seulement le tableau de bord (et l'API)
  docker compose run --rm cvault status voir ce qui tourne
  docker compose down                   tout arrêter
  docker compose run --rm cvault COMMANDE [options]

Commandes :
  status             état des services (en marche ou arrêtés), version, empreintes, quarantaine
  scan [CHEMIN ...]  analyse des fichiers ou dossiers (récursif) ; par défaut samples/
  demo               crée 12 « CV » piégés inoffensifs dans demo/ et les analyse
  run                jeu de test : crée 5 fichiers de test inertes et les analyse
  generate           crée seulement les 5 fichiers de test dans samples/
  hash               calcule les SHA-256 de samples/ et écrit reports/hashes.json
  evaluer            mesure le taux de détection et de fausses alertes [--sains DOSSIER]
  quarantaine ACTION lister | details ID | liberer ID --motif "..." [--ajouter-liste-blanche]
                     | supprimer ID --motif "..." | purger | verifier
  verifier           contrôle l'intégrité de la quarantaine (raccourci de « quarantaine verifier »)
  chercher SHA256    indique si une empreinte est celle d'un malware connu (et sa famille)
  reinitialiser-admin  supprime le mot de passe du tableau de bord (un nouveau est demandé ensuite)
  update             mode local : --yara (règles YARA-Forge) ; --malwarebazaar FICHIER (import d'empreintes) ;
                     avec Docker, règles et empreintes sont dans l'image : « docker compose pull »
  test               tests automatiques (avec Docker : docker compose run --rm tests)
  preuve             rapport de vérification : jeu de test + quarantaine + tests, dans reports/preuves/ (Docker : docker compose run --rm tests preuve)
  version            affiche la version

Services (lancés par Docker Compose) :
  api                API d'analyse pour les développeurs (POST /api/v1/analyse)
  page               page « Vérifier un fichier » pour tous les utilisateurs
  tableau-de-bord    tableau de bord de l'administrateur
  site-demo          site de démonstration RecruteHub (dépôt de CV)

Options de scan :
  --format table|json     affichage lisible ou JSON (pour un script ou une application)
  --sortie FICHIER        écrit aussi le rapport JSON dans ce fichier
  --echec-si suspect|malveillant
                          code de retour 2 si un fichier atteint ce niveau (intégration continue)
  --sans-quarantaine      n'isole aucun fichier (simple consultation)

Codes de retour : 0 = OK, 1 = erreur de configuration ou de règles, 2 = seuil --echec-si atteint,
                  3 = erreur de quarantaine, 4 = élément de quarantaine altéré ou manquant
"""

from __future__ import annotations

import argparse
import os
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .historique import Historique
from .config import ConfigInvalide, charger_config, charger_env
from .hashing import hash_directory
from .quarantine import ErreurQuarantaine, Journal, Quarantaine
from .report import ecrire_csv
from .rules import RegleInvalide
from .samples import generate
from .scanner import ERREUR, MALVEILLANT, SAIN, SUSPECT, MoteurDetection, Resultat

ROOT = Path.cwd()
NIVEAUX = {"suspect": (SUSPECT, MALVEILLANT), "malveillant": (MALVEILLANT,)}


def _setup_logging(logs: Path) -> logging.Logger:
    """Journal dans logs/cvault.log ; si le dossier n'est pas accessible en écriture (conteneur en lecture
    seule sans volume de journaux, comme la page ou le site de démonstration), journal sur la console."""
    logger = logging.getLogger("cvault")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        try:
            logs.mkdir(parents=True, exist_ok=True)
            handler = logging.FileHandler(logs / "cvault.log", encoding="utf-8")
        except OSError:
            handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        logger.addHandler(handler)
    return logger


def rapport(resultats: list[Resultat], moteur: MoteurDetection) -> dict:
    compte = {v: sum(r.verdict == v for r in resultats) for v in (SAIN, SUSPECT, MALVEILLANT, ERREUR)}
    return {"outil": "cvault", "version": __version__,
            "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "regles": [r.id for r in moteur.regles],
            "seuils": {"suspect": moteur.config.seuil_suspect, "malveillant": moteur.config.seuil_malveillant},
            "resume": {"total": len(resultats), **{k.lower(): v for k, v in compte.items()}},
            "resultats": [r.to_dict() for r in resultats]}


def tableau(resultats: list[Resultat]) -> str:
    largeur = max([20] + [min(len(r.fichier), 50) for r in resultats])
    lignes = [f"{'FICHIER':<{largeur}}  {'VERDICT':<11} {'SCORE':>5}  RÈGLES / DÉTAIL", "-" * (largeur + 60)]
    ordre = {MALVEILLANT: 0, SUSPECT: 1, ERREUR: 2, SAIN: 3}
    for r in sorted(resultats, key=lambda r: (ordre[r.verdict], -r.score, r.fichier)):
        info = ", ".join(r.regles) or ("-" if not r.erreur else r.erreur)
        lignes.append(f"{r.fichier[:50]:<{largeur}}  {r.verdict:<11} {r.score:>5}  {info}")
        if r.decisif:
            lignes.append(f"{'':<{largeur}}  {'':<11} {'':>5}    -> signature certaine : verdict décisif")
        if r.liste_blanche:
            lignes.append(f"{'':<{largeur}}  {'':<11} {'':>5}    -> fichier en liste blanche : indices ignorés")
        # r.explication suit l'ordre de r.detections : une ligne d'explication par détection
        retenues = [c["retenue"] for c in r.explication] or [True] * len(r.detections)
        for d, retenue in zip(r.detections, retenues):
            marque = "" if retenue else "  [non comptée]"
            lignes.append(f"{'':<{largeur}}  {'':<11} {'':>5}    {d.id} [{d.confiance}, p={d.probabilite:.2f}] "
                          f"{d.nom} : {d.detail}{marque}")
        for a in r.avertissements:
            lignes.append(f"{'':<{largeur}}  {'':<11} {'':>5}    ! {a}")
    return "\n".join(lignes)


def quarantaine(args, cfg) -> Quarantaine:
    return Quarantaine(args.quarantine, Journal(args.logs / "quarantaine.log"), cfg.quarantaine_niveau,
                       cfg.quarantaine_retention_jours)


def cmd_quarantaine(args, action: str, cible: str | None) -> int:
    cfg = charger_config(args.config)
    q = quarantaine(args, cfg)
    if action == "lister":
        elements = q.lister(None if args.tous else "EN_QUARANTAINE")
        print(f"{'ID':<17} {'STATUT':<15} {'VERDICT':<11} {'SCORE':>5} {'OCC.':>4}  {'ENTRÉE':<26} NOM")
        for e in elements:
            print(f"{e['id']:<17} {e['statut']:<15} {e['verdict']:<11} {e['score']:>5} {e['occurrences']:>4}  "
                  f"{e['date_entree']:<26} {e['nom']}")
        print(f"\n{len(elements)} élément(s).")
        return 0
    if action == "verifier":
        rapport_q = q.verifier()
        for c in rapport_q:
            print(f"{c['etat']:<9} {c['id']}  {c['nom']}")
        ok = sum(c["etat"] == "INTACT" for c in rapport_q)
        print(f"{ok}/{len(rapport_q)} élément(s) intact(s).")
        return 0 if ok == len(rapport_q) else 4
    if action == "purger":
        expires = q.purger()
        print(f"{len(expires)} élément(s) expiré(s) supprimé(s) (conservation : {cfg.quarantaine_retention_jours} jours).")
        return 0
    if not cible:
        raise ErreurQuarantaine(f"préciser l'identifiant : quarantaine {action} ID")
    if action == "details":
        print(json.dumps(q.details(cible), indent=2, ensure_ascii=False))
    elif action == "liberer":
        dest = q.liberer(cible, args.destination, args.motif or "", acteur=args.acteur,
                         liste_blanche=cfg.liste_blanche if args.ajouter_liste_blanche else None)
        print(f"Fichier libéré (intégrité vérifiée) : {dest}")
    elif action == "supprimer":
        q.supprimer(cible, args.motif or "", acteur=args.acteur)
        print(f"Élément {cible} supprimé définitivement.")
    else:
        raise ErreurQuarantaine(f"action inconnue : {action}")
    return 0


def cmd_evaluer(args) -> int:
    """Mesure du taux de détection et du taux de fausses alertes sur un corpus étiqueté."""
    from .evaluation import enregistrer, evaluer_moteur, pct
    cfg = charger_config(args.config)
    if args.regles:
        cfg.regles = args.regles
    if args.sains and not args.sains.is_dir():
        print(f"Dossier introuvable : {args.sains}", file=sys.stderr)
        return 1
    res = evaluer_moteur(MoteurDetection.depuis_config(cfg), ROOT, args.sains)
    md, js = enregistrer(res, args.reports, args.logs)
    c, n, a = res["corpus"], res["nouveau"], res["ancien"]
    print(f"Corpus : {c['total']} fichiers ({c['pieges']} piégés, {c['sains']} sains)"
          + (f", dont le dossier {c['dossier_fourni']}" if c["dossier_fourni"] else ""))
    print(f"\n{'':32}{'NOUVEAU CALCUL':>16}{'ANCIEN (somme)':>16}")
    for titre, niv, cle in (("Taux de détection (signalé)", "signale", "rappel"),
                            ("Fausses alertes (signalé)", "signale", "taux_fausses_alertes"),
                            ("Précision (signalé)", "signale", "precision"),
                            ("Taux de détection (bloqué)", "bloque", "rappel"),
                            ("Fausses alertes (bloqué)", "bloque", "taux_fausses_alertes")):
        print(f"{titre:32}{pct(n[niv][cle]):>16}{pct(a[niv][cle]):>16}")
    m = n["signale"]
    print(f"\nMatrice (signalé) : VP={m['VP']}  FN={m['FN']}  FP={m['FP']}  VN={m['VN']}")
    print("Erreurs restantes :" if res["erreurs"] else "Aucune erreur.")
    for e in res["erreurs"]:
        print(f"  - {e['fichier']} : attendu {e['attendu']}, {e['verdict']} {e['score']} ({e['description']})")
    p = res["performance"]
    print(f"Temps moyen par fichier : {p['moyenne_ms']} ms (max {p['max_ms']} ms)")
    print(f"Rapport : {md} ; données : {js}")
    return 0


def cmd_chercher(args) -> int:
    """Consultation d'une empreinte (ex. reçue d'un collègue ou d'un rapport d'incident)."""
    from .rules import RegleEmpreinte, charger_regles
    cfg = charger_config(args.config)
    regles = [r for r in charger_regles(args.regles or cfg.regles) if isinstance(r, RegleEmpreinte)]
    if not args.chemins:
        print("Usage : python -m cvault chercher SHA256 [SHA256 ...]", file=sys.stderr)
        return 1
    connu = False
    for h in args.chemins:
        h = h.strip().lower()
        detail = next((d for r in regles for d in [r.verifier(b"", h, "")] if d), None)
        connu |= bool(detail)
        print(f"{h}  {'CONNU     ' + detail if detail else 'inconnu'}")
    return 2 if connu else 0


def cmd_update(args) -> int:
    from .mise_a_jour import importer_malwarebazaar, telecharger_yara_forge
    cfg = charger_config(args.config)
    if not (args.yara or args.malwarebazaar):
        print("Préciser --yara et/ou --malwarebazaar FICHIER", file=sys.stderr)
        return 1
    if args.yara:
        f, n = telecharger_yara_forge(Path(cfg.yara_dossier))
        print(f"Règles YARA-Forge installées : {f} ({n} règles compilées avec succès)")
    if args.malwarebazaar:
        stats = importer_malwarebazaar(args.malwarebazaar, Path(cfg.regles).parent / "listes" / "malwarebazaar.db")
        print(f"MalwareBazaar : {stats['lues']} empreintes lues, {stats['nouvelles']} nouvelles ; "
              f"la base contient {stats['empreintes']} empreintes -> {stats['destination']}")
    return 0


def cmd_scan(args, log, chemins: list[Path]) -> int:
    cfg = charger_config(args.config)
    if args.regles:
        cfg.regles = args.regles
    moteur = MoteurDetection.depuis_config(cfg)
    resultats = moteur.analyser_chemins(chemins)
    rep = rapport(resultats, moteur)
    for r in resultats:
        log.info("verdict: %s %s score=%s regles=%s sha256=%s %s", r.fichier, r.verdict, r.score,
                 ",".join(r.regles) or "-", r.sha256, r.erreur)
    copies, ids = [], {}
    if not args.sans_quarantaine:
        q = quarantaine(args, cfg)
        for r in resultats:
            if r.chemin:
                i = q.isoler(r, source="scan", acteur="systeme")
                if i:
                    copies.append(i)
                    ids[r.sha256] = i
    # journal des analyses (tableau de bord) : métadonnées seulement, jamais le contenu
    Historique(args.logs / "analyses.db").enregistrer_tous(resultats, args.commande, ids)
    ecrire_csv(resultats, args.reports / "classement.csv")
    if args.sortie:
        args.sortie.parent.mkdir(parents=True, exist_ok=True)
        args.sortie.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.format == "json":
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(f"Règles : {', '.join(f'{r.id} (score {r.score})' for r in moteur.regles)}")
        for r in moteur.regles:
            if getattr(r, "bases", None):
                print(f"Empreintes de malwares connus ({r.id}) : {r.nombre:,}".replace(",", " ")
                      + " (liste locale + base MalwareBazaar)")
        print(f"Seuils : SUSPECT >= {cfg.seuil_suspect}, MALVEILLANT >= {cfg.seuil_malveillant}\n")
        print(tableau(resultats))
        s = rep["resume"]
        print(f"\n{s['total']} fichier(s) : {s['malveillant']} malveillant(s), {s['suspect']} suspect(s), "
              f"{s['sain']} sain(s), {s['erreur']} erreur(s).")
        for a in moteur.avertissements:
            print(f"  Avertissement : {a}")
        deja = set()
        for c in copies:
            if c in deja:
                print(f"  même contenu déjà isolé : {c} (une seule copie, compteur d'occurrences +1)")
            else:
                print(f"  isolé en quarantaine (chiffré) : {c}")
            deja.add(c)
        print(f"Classement : {args.reports / 'classement.csv'}" + (f" ; rapport JSON : {args.sortie}" if args.sortie else ""))

    if args.echec_si and any(r.verdict in NIVEAUX[args.echec_si] for r in resultats):
        return 2
    return 0


COMMANDES = ["status", "scan", "demo", "run", "generate", "hash", "evaluer", "quarantaine", "verifier", "chercher",
             "reinitialiser-admin", "update", "test", "preuve", "version",
             "api", "page", "tableau-de-bord", "site-demo"]


def cmd_test() -> int:
    """Lance les tests dans ce même processus (aucun programme n'est démarré).

    Les tests sont dans l'image de test et dans le dossier du projet, pas dans l'image d'exécution.
    """
    try:
        import pytest
    except ImportError:
        pytest = None
    if pytest is None or not (ROOT / "tests").is_dir():
        print("Les tests ne sont pas dans cette image (image d'exécution allégée).\n"
              "Lancer : docker compose run --rm tests", file=sys.stderr)
        return 1
    return int(pytest.main(["-q", "-p", "no:cacheprovider", str(ROOT / "tests")]))


def cmd_preuve(args) -> int:
    """Rapport de vérification horodaté : jeu de test, quarantaine, intégrité et tests, un fichier par poste."""
    import contextlib
    import io
    import platform
    poste = os.environ.get("CVAULT_POSTE") or platform.node() or "poste"
    maintenant = datetime.now()
    dossier = args.reports / "preuves"
    dossier.mkdir(parents=True, exist_ok=True)
    fichier = dossier / f"preuve_{poste}_{maintenant:%Y%m%d-%H%M%S}.txt"
    communs = ["--samples", str(args.samples), "--reports", str(args.reports), "--logs", str(args.logs),
               "--quarantine", str(args.quarantine), "--config", str(args.config)]
    etapes = [["run"], ["quarantaine", "lister"], ["quarantaine", "verifier"], ["test"]]
    codes, texte = [], [f"Poste : {poste}   Date : {maintenant.isoformat(timespec='seconds')}   CVault {__version__}\n"]
    for etape in etapes:
        tampon = io.StringIO()
        with contextlib.redirect_stdout(tampon), contextlib.redirect_stderr(tampon):
            try:
                code = main(etape + communs) if etape != ["test"] else cmd_test()
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else 1
        codes.append(code)
        texte.append(f"\n$ cvault {' '.join(etape)}   (code de retour {code})\n{tampon.getvalue()}")
    fichier.write_text("".join(texte), encoding="utf-8")
    print("".join(texte))
    resultat = "RÉUSSIE" if all(c == 0 for c in codes) else "ÉCHEC (voir le détail ci-dessus)"
    print(f"Preuve {resultat} : {fichier}")
    return 0 if all(c == 0 for c in codes) else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="cvault", usage="cvault COMMANDE [options]   (aide : cvault --help)",
                                description=__doc__.split("Options de scan")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("commande", metavar="COMMANDE", choices=COMMANDES, help="voir la liste ci-dessus")
    p.add_argument("chemins", nargs="*", help="fichiers ou dossiers (scan) ; action et identifiant (quarantaine)")
    p.add_argument("--samples", type=Path, default=ROOT / "samples")
    p.add_argument("--sains", type=Path, help="evaluer : dossier réel de fichiers sains à ajouter au corpus")
    p.add_argument("--demo", type=Path, default=ROOT / "demo", help="dossier des fichiers de démonstration")
    p.add_argument("--reports", type=Path, default=ROOT / "reports")
    p.add_argument("--logs", type=Path, default=ROOT / "logs")
    p.add_argument("--config", type=Path, default=ROOT / "config.toml")
    p.add_argument("--regles", type=Path, help="remplace le fichier de règles de la configuration")
    p.add_argument("--format", choices=["table", "json"], default="table")
    p.add_argument("--sortie", type=Path, help="écrit le rapport JSON dans ce fichier")
    p.add_argument("--echec-si", choices=["suspect", "malveillant"])
    p.add_argument("--quarantine", type=Path, default=ROOT / "quarantine")
    p.add_argument("--sans-quarantaine", action="store_true")
    p.add_argument("--hote", default="127.0.0.1", help="adresse d'écoute de l'API")
    p.add_argument("--port", type=int, default=None, help="api : 5000 par défaut ; tableau-de-bord : 8001")
    p.add_argument("--motif", help="raison d'une libération ou d'une suppression (obligatoire)")
    p.add_argument("--destination", type=Path, default=ROOT / "liberes")
    p.add_argument("--ajouter-liste-blanche", action="store_true")
    p.add_argument("--acteur", default=os.environ.get("USERNAME") or os.environ.get("USER") or "admin")
    p.add_argument("--tous", action="store_true", help="quarantaine lister : inclure libérés, supprimés, expirés")
    p.add_argument("--yara", action="store_true", help="update : télécharger les règles YARA-Forge")
    p.add_argument("--malwarebazaar", type=Path, help="update : importer un export MalwareBazaar (csv/txt/zip)")
    args = p.parse_args(argv)
    charger_env(ROOT / ".env")     # mode local : clés du fichier .env s'il existe
    if args.commande == "version":
        print(f"CVault {__version__}")
        return 0
    if args.commande == "status":
        from .statut import afficher, etat
        print(afficher(etat(ROOT)))
        return 0
    if args.commande == "test":
        return cmd_test()
    if args.commande == "preuve":
        return cmd_preuve(args)
    args.acteur = (args.acteur or "").strip() or "admin"
    log = _setup_logging(args.logs)
    sortie_info = sys.stderr if args.format == "json" else sys.stdout
    try:
        if args.commande in ("generate", "run"):
            fichiers = generate(args.samples)
            print(f"{len(fichiers)} fichiers de test générés dans {args.samples}/\n", file=sortie_info)
        if args.commande == "hash":
            res = hash_directory(args.samples)
            args.reports.mkdir(parents=True, exist_ok=True)
            (args.reports / "hashes.json").write_text(json.dumps(
                {"version": __version__, "fichiers": res}, indent=2, ensure_ascii=False), encoding="utf-8")
            for r in res:
                print(f"{r['fichier']:<22} {r['taille']:>7}  {r['sha256']}")
        if args.commande == "run":
            args.sortie = args.sortie or args.reports / "verdicts.json"
            return cmd_scan(args, log, [args.samples])
        if args.commande == "demo":
            from .demo import generer_demo
            fichiers = generer_demo(args.demo)
            print(f"{len(fichiers)} fichiers de démonstration créés dans {args.demo}/", file=sortie_info)
            for chemin, attendu, explication in fichiers:
                print(f"  {chemin.name.replace(chr(0x202e), '<RTLO>'):<30} attendu {attendu:<12} {explication}",
                      file=sortie_info)
            print(file=sortie_info)
            args.sortie = args.sortie or args.reports / "demo.json"
            return cmd_scan(args, log, [args.demo])
        if args.commande == "scan":
            return cmd_scan(args, log, [Path(c) for c in args.chemins] or [args.samples])
        if args.commande == "verifier":
            return cmd_quarantaine(args, "verifier", None)
        if args.commande == "quarantaine":
            action = args.chemins[0] if args.chemins else "lister"
            return cmd_quarantaine(args, action, args.chemins[1] if len(args.chemins) > 1 else None)
        if args.commande == "evaluer":
            return cmd_evaluer(args)
        if args.commande == "chercher":
            return cmd_chercher(args)
        if args.commande == "update":
            return cmd_update(args)
        if args.commande == "api":
            from .api import creer_app, servir       # Flask n'est chargé que pour cette commande
            cfg = charger_config(args.config)
            if args.regles:
                cfg.regles = args.regles
            args.port = args.port or 5000
            app = creer_app(cfg, args.quarantine, args.logs)
            print(f"API CVault {__version__} sur http://{args.hote}:{args.port}/api/v1/  (Ctrl+C pour arrêter)")
            servir(app, args.hote, args.port)
        if args.commande == "page":
            from .page_analyse import servir_page
            servir_page(args.hote, args.port or 8002)
            return 0
        if args.commande == "site-demo":
            import importlib.util
            spec = importlib.util.spec_from_file_location("depot_cv", ROOT / "examples" / "depot_cv" / "app.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            module.servir(args.hote, args.port or 8000)
            return 0
        if args.commande == "reinitialiser-admin":
            from .tableau_de_bord import reinitialiser_mot_de_passe
            fait = reinitialiser_mot_de_passe(ROOT / "donnees" / "admin.json")
            print("Mot de passe administrateur supprimé : le tableau de bord en demandera un nouveau." if fait
                  else "Aucun mot de passe n'était défini : le tableau de bord en demandera un à la première visite.")
            return 0
        if args.commande == "tableau-de-bord":
            from .api import servir
            from .tableau_de_bord import creer_tableau
            cfg = charger_config(args.config)
            if args.regles:
                cfg.regles = args.regles
            app = creer_tableau(cfg, args.quarantine, args.logs, args.destination, ROOT / "donnees" / "admin.json")
            args.port = args.port or 8001
            print(f"Tableau de bord CVault {__version__} sur http://{args.hote}:{args.port}/  (Ctrl+C pour arrêter)")
            servir(app, args.hote, args.port)
            return 0
    except (RegleInvalide, ConfigInvalide) as e:
        print(f"Erreur de configuration : {e}", file=sys.stderr)
        return 1
    except ErreurQuarantaine as e:
        print(f"Quarantaine : {e}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
