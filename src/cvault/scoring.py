"""Calcul du score de risque d'un fichier.

Logique (expliquée dans le README) :

1. Signatures certaines : une détection de catégorie « signature » et de confiance
   « certaine » (empreinte connue, ClamAV) est DÉCISIVE : score 100, verdict
   MALVEILLANT, sans calcul. Une certitude ne se « dilue » pas avec d'autres indices.

2. Indices : toutes les autres détections sont des indices. Chacun a une gravité
   (0-100) et une confiance (forte / moyenne / faible). Sa probabilité vaut :
        p = gravité / 100 x poids(confiance)

3. Une seule voix par famille : plusieurs détections de la même famille (par exemple
   plusieurs mots-clés suspects d'une même macro) décrivent le même problème. On
   garde la plus forte, pour ne pas compter deux fois la même chose.

4. Combinaison par « OU probabiliste » (noisy-OR) : probabilité qu'au moins un des
   indices soit vrai, en les supposant indépendants :
        score = 100 x (1 - (1 - p1) x (1 - p2) x ... x (1 - pn))
   Propriétés : le score ne dépasse jamais 100 ; chaque indice en plus augmente le
   score, mais de moins en moins ; plusieurs indices faibles ne valent pas un indice grave.

Liste blanche : un fichier connu comme sain voit ses INDICES annulés (score 0), mais
jamais une signature certaine (un fichier malveillant connu ne peut pas être blanchi).
"""

from __future__ import annotations

from dataclasses import dataclass, field

POIDS_CONFIANCE = {"certaine": 1.0, "forte": 0.9, "moyenne": 0.6, "faible": 0.3}
CATEGORIES = ("signature", "heuristique", "anomalie")


@dataclass
class Detection:
    id: str
    nom: str
    score: int                      # gravité si l'indice est vrai (0-100)
    detail: str
    confiance: str = "forte"        # certaine / forte / moyenne / faible
    categorie: str = "heuristique"  # signature / heuristique / anomalie
    famille: str = ""               # détections d'une même famille = un seul indice

    def __post_init__(self):
        if self.confiance not in POIDS_CONFIANCE:
            raise ValueError(f"{self.id} : confiance inconnue '{self.confiance}'")
        if self.categorie not in CATEGORIES:
            raise ValueError(f"{self.id} : catégorie inconnue '{self.categorie}'")
        self.famille = self.famille or self.id

    @property
    def probabilite(self) -> float:
        return round(self.score / 100 * POIDS_CONFIANCE[self.confiance], 4)

    @property
    def decisive(self) -> bool:
        return self.categorie == "signature" and self.confiance == "certaine"


@dataclass
class Evaluation:
    score: int
    decisif: bool = False
    liste_blanche: bool = False
    contributions: list[dict] = field(default_factory=list)


def evaluer(detections: list[Detection], liste_blanche: bool = False) -> Evaluation:
    """Calcule le score et l'explication (contribution de chaque détection)."""
    decisives = [d for d in detections if d.decisive]
    if decisives:
        contrib = [{"id": d.id, "famille": d.famille, "probabilite": 1.0 if d.decisive else d.probabilite,
                    "retenue": d.decisive, "raison": "signature certaine" if d.decisive else "ignorée (signature certaine)"}
                   for d in detections]
        return Evaluation(100, decisif=True, contributions=contrib)

    if liste_blanche:
        contrib = [{"id": d.id, "famille": d.famille, "probabilite": d.probabilite, "retenue": False,
                    "raison": "fichier en liste blanche"} for d in detections]
        return Evaluation(0, liste_blanche=True, contributions=contrib)

    meilleure: dict[str, Detection] = {}
    for d in detections:                                  # une seule voix par famille
        if d.famille not in meilleure or d.probabilite > meilleure[d.famille].probabilite:
            meilleure[d.famille] = d

    reste = 1.0
    for d in meilleure.values():
        reste *= 1 - d.probabilite
    score = round(100 * (1 - reste))

    contrib = [{"id": d.id, "famille": d.famille, "probabilite": d.probabilite,
                "retenue": meilleure[d.famille] is d,
                "raison": "indice retenu" if meilleure[d.famille] is d else "même famille qu'un indice plus fort"}
               for d in detections]
    return Evaluation(score, contributions=contrib)
