"""Mesure de la précision du moteur sur un corpus étiqueté.

Indicateurs calculés (au niveau « signalé » = SUSPECT ou MALVEILLANT, et au niveau
« bloqué » = MALVEILLANT seulement) :

- rappel (taux de détection)  = VP / (VP + FN)   : part des fichiers piégés trouvés
- taux de fausses alertes     = FP / (FP + VN)   : part des fichiers sains signalés à tort
- précision                   = VP / (VP + FP)   : quand l'outil alerte, a-t-il raison ?
- F1                          = moyenne harmonique de la précision et du rappel

On compare aussi l'ancien calcul du score (somme plafonnée à 100) au nouveau
(noisy-OR) sur EXACTEMENT les mêmes détections, et on fait varier les seuils
pour justifier les valeurs choisies (30 et 70).
"""

from __future__ import annotations

import glob
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .corpus import PIEGE, SAIN, Echantillon, corpus_pieges, corpus_sains
from .scanner import MALVEILLANT, SUSPECT


@dataclass
class Ligne:
    echantillon: Echantillon
    score: int
    verdict: str
    score_ancien: int
    regles: list[str]
    duree_ms: float


def fichiers_reels_sains(racine: Path, dossier_sain: Path | None = None, limite_octets: int = 20 * 1024 * 1024):
    """Fichiers réels supposés sains : code du projet, programme Windows de setuptools, dossier fourni.

    Générateur : les fichiers sont lus un par un (un gros dossier ne remplit pas la mémoire).
    """
    for p in sorted((racine / "src").rglob("*.py")):
        yield Echantillon(p.name, p.read_bytes(), SAIN, "reel", "code source du projet")
    try:
        import setuptools
        for e in sorted(glob.glob(os.path.join(os.path.dirname(setuptools.__file__), "cli-64.exe"))):
            yield Echantillon(Path(e).name, Path(e).read_bytes(), SAIN, "reel", "programme Windows légitime")
    except ImportError:
        pass
    if dossier_sain:
        for dossier, _, fichiers in os.walk(dossier_sain):
            for f in sorted(fichiers):
                p = Path(dossier) / f
                try:
                    if p.is_file() and not p.is_symlink() and p.stat().st_size <= limite_octets:
                        contenu = p.read_bytes()
                    else:
                        continue
                except OSError:
                    continue
                yield Echantillon(f, contenu, SAIN, "dossier_fourni", str(p.relative_to(dossier_sain)))


def score_ancien(detections) -> int:
    """Ancienne formule : somme des scores, plafonnée à 100."""
    return min(100, sum(d.score for d in detections))


def matrice(lignes: list[Ligne], seuil: int, ancien: bool = False) -> dict:
    vp = fn = fp = vn = 0
    for l in lignes:
        alerte = (l.score_ancien if ancien else l.score) >= seuil
        if l.echantillon.etiquette == PIEGE:
            vp, fn = vp + alerte, fn + (not alerte)
        else:
            fp, vn = fp + alerte, vn + (not alerte)
    rappel = vp / (vp + fn) if vp + fn else 0.0
    precision = vp / (vp + fp) if vp + fp else 0.0
    return {"seuil": seuil, "VP": vp, "FN": fn, "FP": fp, "VN": vn,
            "rappel": round(rappel, 4), "taux_fausses_alertes": round(fp / (fp + vn) if fp + vn else 0.0, 4),
            "precision": round(precision, 4),
            "f1": round(2 * precision * rappel / (precision + rappel) if precision + rappel else 0.0, 4),
            "exactitude": round((vp + vn) / max(1, vp + vn + fp + fn), 4)}


def evaluer_moteur(moteur, racine: Path, dossier_sain: Path | None = None) -> dict:
    from itertools import chain
    echantillons = chain(corpus_pieges(), corpus_sains(),
                         fichiers_reels_sains(racine, dossier_sain, moteur.config.taille_max))
    lignes = []
    for e in echantillons:
        r = moteur.analyser_contenu(e.contenu, e.nom)
        e.contenu = b""                                   # on ne garde que le résultat
        lignes.append(Ligne(e, r.score, r.verdict, 100 if r.decisif else score_ancien(r.detections),
                            r.regles, r.duree_ms))
    s, m = moteur.config.seuil_suspect, moteur.config.seuil_malveillant
    categories = {}
    for l in lignes:
        c = categories.setdefault((l.echantillon.etiquette, l.echantillon.categorie), {"total": 0, "signales": 0})
        c["total"] += 1
        c["signales"] += l.verdict in (SUSPECT, MALVEILLANT)
    erreurs = [{"fichier": l.echantillon.nom.replace("‮", "<RTLO>"), "attendu": "piégé" if l.echantillon.etiquette else "sain",
                "verdict": l.verdict, "score": l.score, "regles": l.regles, "description": l.echantillon.description}
               for l in lignes if (l.verdict in (SUSPECT, MALVEILLANT)) != bool(l.echantillon.etiquette)]
    durees = sorted(l.duree_ms for l in lignes)
    return {
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "corpus": {"total": len(lignes), "pieges": sum(l.echantillon.etiquette == PIEGE for l in lignes),
                   "sains": sum(l.echantillon.etiquette == SAIN for l in lignes),
                   "dossier_fourni": str(dossier_sain) if dossier_sain else None},
        "seuils": {"suspect": s, "malveillant": m},
        "nouveau": {"signale": matrice(lignes, s), "bloque": matrice(lignes, m)},
        "ancien": {"signale": matrice(lignes, s, ancien=True), "bloque": matrice(lignes, m, ancien=True)},
        "balayage": [{"seuil": t, "nouveau": matrice(lignes, t), "ancien": matrice(lignes, t, ancien=True)}
                     for t in range(10, 100, 10)],
        "categories": [{"etiquette": "piégé" if e else "sain", "categorie": c, **v}
                       for (e, c), v in sorted(categories.items(), key=lambda x: (-x[0][0], x[0][1]))],
        "erreurs": erreurs,
        "performance": {"moyenne_ms": round(sum(durees) / len(durees), 2), "mediane_ms": durees[len(durees) // 2],
                        "max_ms": durees[-1]},
    }


def pct(x: float) -> str:
    return f"{x * 100:.1f} %".replace(".", ",")


def rapport_markdown(res: dict) -> str:
    n, a = res["nouveau"], res["ancien"]
    c = res["corpus"]
    l = ["# Évaluation de la précision - CVault", "",
         f"Date : {res['date'][:10]} - Corpus : {c['total']} fichiers ({c['pieges']} piégés, {c['sains']} sains)"
         + (f" - dossier réel ajouté : `{c['dossier_fourni']}`" if c["dossier_fourni"] else ""), "",
         f"Seuils : SUSPECT >= {res['seuils']['suspect']}, MALVEILLANT >= {res['seuils']['malveillant']}", "",
         "## Résultat", "",
         "| Indicateur | Nouveau calcul | Ancien calcul (somme) |", "|---|---|---|"]
    for titre, cle in (("Taux de détection (signalé)", "rappel"), ("Fausses alertes (signalé)", "taux_fausses_alertes"),
                       ("Précision (signalé)", "precision"), ("F1 (signalé)", "f1")):
        l.append(f"| {titre} | **{pct(n['signale'][cle])}** | {pct(a['signale'][cle])} |")
    for titre, cle in (("Taux de détection (bloqué)", "rappel"), ("Fausses alertes (bloqué)", "taux_fausses_alertes")):
        l.append(f"| {titre} | **{pct(n['bloque'][cle])}** | {pct(a['bloque'][cle])} |")
    s = n["signale"]
    l += ["", "## Matrice de confusion (niveau signalé, nouveau calcul)", "",
          "| | Signalé | Non signalé |", "|---|---|---|",
          f"| Fichier piégé | VP = {s['VP']} | FN = {s['FN']} |",
          f"| Fichier sain | FP = {s['FP']} | VN = {s['VN']} |", "",
          "## Par catégorie", "", "| Étiquette | Catégorie | Fichiers | Signalés |", "|---|---|---|---|"]
    l += [f"| {x['etiquette']} | {x['categorie']} | {x['total']} | {x['signales']} |" for x in res["categories"]]
    l += ["", "## Choix des seuils (balayage)", "",
          "| Seuil | Détection (nouveau) | Fausses alertes (nouveau) | Détection (ancien) | Fausses alertes (ancien) |",
          "|---|---|---|---|---|"]
    l += [f"| {b['seuil']} | {pct(b['nouveau']['rappel'])} | {pct(b['nouveau']['taux_fausses_alertes'])} | "
          f"{pct(b['ancien']['rappel'])} | {pct(b['ancien']['taux_fausses_alertes'])} |" for b in res["balayage"]]
    l += ["", "## Erreurs restantes (à expliquer)", ""]
    l += [f"- `{e['fichier']}` : attendu {e['attendu']}, verdict {e['verdict']} ({e['score']}) - {e['description']}"
          f" - règles {', '.join(e['regles']) or 'aucune'}" for e in res["erreurs"]] or ["Aucune."]
    p = res["performance"]
    l += ["", "## Performance", "",
          f"Temps d'analyse par fichier : moyenne {p['moyenne_ms']} ms, médiane {p['mediane_ms']} ms, maximum {p['max_ms']} ms.",
          "", "## Limites", "",
          "- Les fichiers piégés sont fabriqués par nous (on ne manipule pas de vrais malwares) : ils reproduisent la forme",
          "  des attaques, mais un vrai attaquant peut faire mieux. Les vrais malwares connus sont couverts par la base",
          "  MalwareBazaar (empreintes) et par ClamAV.",
          "- Ajouter un dossier réel de fichiers sains (`evaluer --sains DOSSIER`) rend la mesure des fausses alertes plus solide.", ""]
    return "\n".join(l)


def enregistrer(res: dict, dossier_rapports: Path, dossier_logs: Path) -> tuple[Path, Path]:
    dossier_rapports.mkdir(parents=True, exist_ok=True)
    dossier_logs.mkdir(parents=True, exist_ok=True)
    md, js = dossier_rapports / "evaluation.md", dossier_rapports / "evaluation.json"
    md.write_text(rapport_markdown(res), encoding="utf-8")
    texte = json.dumps(res, indent=2, ensure_ascii=False)
    js.write_text(texte, encoding="utf-8")
    (dossier_logs / "derniere_evaluation.json").write_text(texte, encoding="utf-8")   # lue par le tableau de bord
    return md, js
