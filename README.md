# CVault

**Analyse statique des fichiers reçus, sans jamais les exécuter.**

CVault protège une application qui reçoit des fichiers de n'importe qui (CV déposés sur un site de recrutement,
pièces jointes, documents envoyés par des clients...). Chaque fichier est analysé avant d'être enregistré ou ouvert :

| Verdict | Score | Action |
|---|---|---|
| **SAIN** | 0 à 29 | accepté |
| **SUSPECT** | 30 à 69 | mis de côté pour une vérification humaine |
| **MALVEILLANT** | 70 à 100 | refusé ; une copie chiffrée est mise en quarantaine |

Le fichier n'est jamais ouvert ni exécuté : CVault lit ses octets et les compare à des signatures connues
(1,19 million d'empreintes de malwares réels, règles YARA, ClamAV en option) et à des techniques d'attaque
(PDF piégés, macros Office, exécutables déguisés, noms trompeurs, archives dangereuses).

## Installation

Seul **[Docker](https://www.docker.com/products/docker-desktop/)** est nécessaire (Docker Desktop sous Windows et
macOS, Docker Engine sous Linux). L'image publiée contient tout : moteur, règles YARA, base d'empreintes. Les clés
sont créées automatiquement au premier démarrage.

Linux / macOS :

```
mkdir cvault && cd cvault
for f in compose.yaml compose.clamav.yaml cvault; do curl -fsSLO https://raw.githubusercontent.com/userx-54/cvault/main/$f; done
chmod +x cvault
./cvault start
```

Windows (PowerShell) :

```
mkdir cvault; cd cvault
foreach ($f in "compose.yaml","compose.clamav.yaml","cvault.cmd") { Invoke-WebRequest https://raw.githubusercontent.com/userx-54/cvault/main/$f -OutFile $f }
.\cvault start
```

| Page | Adresse | Pour qui |
|---|---|---|
| Vérifier un fichier | http://127.0.0.1:8002 | tout utilisateur |
| Tableau de bord | http://127.0.0.1:8001 | administrateur (mot de passe choisi à la première visite) |
| Site de démonstration (dépôt de CV) | http://127.0.0.1:8000 | exemple d'intégration dans une application |

Pour taper `cvault` depuis n'importe quel dossier, ajouter le dossier `cvault` au `PATH`. Sinon, l'appeler par
son chemin (`./cvault` sous Linux et macOS, `.\cvault` dans PowerShell).

## Commandes

`cvault` est un petit raccourci (`cvault` sous Linux et macOS, `cvault.cmd` sous Windows) : il traduit chaque
commande en `docker compose` et tout s'exécute dans les conteneurs. Aide complète : `cvault help`.

| Action | Commande courte | Équivalent Docker Compose |
|---|---|---|
| Tout démarrer | `cvault start` | `docker compose up -d` |
| Démarrer un seul service | `cvault start admin` (`page`, `demo`, `api`) | `docker compose up -d admin` |
| **Voir ce qui tourne** | `cvault status` | `docker compose run --rm cvault status` |
| Ouvrir une page | `cvault open` · `cvault open admin` · `cvault open demo` | |
| Tout arrêter | `cvault stop` | `docker compose down` |
| **Mettre à jour** | `cvault update` | `docker compose pull` puis `docker compose up -d` |
| Analyser un dossier ou un fichier | `cvault scan C:\Users\moi\Documents` | `docker compose run --rm -v "CHEMIN:/analyse:ro" cvault scan /analyse` |
| Démonstration (12 fichiers piégés inoffensifs, créés dans `demo/`) | `cvault demo` | `docker compose run --rm cvault demo` |
| Jeu de test (5 fichiers inertes) | `cvault run` | `docker compose run --rm cvault run` |
| Mesurer la précision | `cvault evaluer` | `docker compose run --rm cvault evaluer` |
| Quarantaine | `cvault quarantaine lister` (`details ID`, `liberer ID --motif "..."`, `supprimer ID --motif "..."`, `purger`) | `docker compose run --rm cvault quarantaine ...` |
| Contrôle d'intégrité de la quarantaine | `cvault verifier` | `docker compose run --rm cvault verifier` |
| Chercher une empreinte | `cvault chercher SHA256` | `docker compose run --rm cvault chercher SHA256` |
| Mot de passe administrateur oublié | `cvault reinitialiser-admin` | `docker compose run --rm cvault reinitialiser-admin` |
| Journaux | `cvault logs` · `cvault logs api` | `docker compose logs -f` |
| Avec l'antivirus ClamAV | `cvault clamav` | `docker compose -f compose.yaml -f compose.clamav.yaml up -d` |
| Tests automatiques | `cvault test` | `docker compose run --rm tests` |
| Rapport de vérification (dans `reports/preuves/`) | `cvault preuve` | `docker compose run --rm tests preuve` |
| Effacer toutes les données (quarantaine, journaux, mot de passe) | | `docker compose down -v` |

Le dossier analysé est monté en **lecture seule** : CVault ne peut ni le modifier ni exécuter son contenu.

## Intégrer CVault dans une application

L'application envoie chaque fichier reçu à l'API **avant** de l'enregistrer, puis applique l'action renvoyée.
L'API n'est accessible que depuis le réseau interne de Docker ; l'exemple complet est dans
[`examples/depot_cv/app.py`](examples/depot_cv/app.py) (site de démonstration RecruteHub, port 8000).

```
POST /api/v1/analyse        (formulaire multipart, champ « fichier », en-tête X-API-Key)
GET  /api/v1/sante          état du service, règles et analyseurs chargés
```

```json
{
  "fichier": "cv.pdf", "sha256": "…", "type_reel": "pdf",
  "score": 89, "verdict": "MALVEILLANT", "action": "refuser", "decisif": false,
  "analyse_incomplete": false,
  "detections": [
    {"id": "PDF-06", "nom": "Chaîne d'attaque PDF", "score": 90, "confiance": "forte",
     "famille": "pdf-chaine", "detail": "action automatique à l'ouverture + JavaScript ou lancement de programme"}
  ],
  "quarantaine": "4bec2a33f6a8226e"
}
```

- `action` vaut `accepter`, `revue` ou `refuser`.
- Si un analyseur est en panne (ClamAV injoignable) ou si une partie du fichier est illisible,
  `analyse_incomplete` vaut `true` et un fichier sans détection part en `revue` : une panne ne fait jamais
  passer un fichier pour sain.
- Envoyer le **nom d'origine** du fichier : l'API y cherche les noms trompeurs, puis le nettoie elle-même.
- La clé d'API est créée au premier démarrage dans le volume `cles` (fichier `api.cle`), partagé avec les
  services qui appellent l'API.

## Comment CVault décide

1. **Une signature certaine décide seule** : empreinte d'un malware connu (MalwareBazaar) ou détection ClamAV
   → score 100, MALVEILLANT.
2. **Chaque indice devient une probabilité** : `p = gravité / 100 × poids de la confiance`
   (forte 0,9 · moyenne 0,6 · faible 0,3).
3. **Une seule voix par famille** : deux indices qui décrivent le même problème ne comptent qu'une fois.
4. **Combinaison par « OU probabiliste » (noisy-OR)** : `score = 100 × (1 − (1 − p1) × … × (1 − pn))`.
5. Les fichiers libérés par l'administrateur (faux positifs) peuvent être ajoutés à une **liste blanche**,
   prise en compte immédiatement. Une signature certaine n'est jamais annulée.

Exemple : un PDF qui lance du JavaScript à l'ouverture → `1 − 0,88 × 0,64 × 0,19 = 0,89` → **89, MALVEILLANT**.

Toutes les règles, leurs valeurs, le choix des seuils et les références (MITRE ATT&CK, PDFiD, olevba, CVSS,
NIST...) : [`docs/score_et_references.md`](docs/score_et_references.md).

### Analyseurs

| Analyseur | Ce qu'il détecte |
|---|---|
| Type de fichier | contenu différent de l'extension, double extension (`cv.pdf.exe`), caractère d'inversion RTLO, contenu chiffré |
| PDF | JavaScript, action automatique, lancement de programme, fichier intégré, mots-clés masqués (y compris dans les flux compressés) |
| Office | macros VBA extraites avec **oletools** : lancement automatique, instructions dangereuses, obfuscation |
| Exécutables | en-tête lu avec **pefile** : packer, injection de code, téléchargement, espionnage du clavier |
| Archives ZIP | chaque fichier analysé en mémoire (sans extraction), bombe ZIP, chemin piégé (« zip slip »), archive chiffrée |
| Empreintes | base **MalwareBazaar** (abuse.ch) : 1 190 459 malwares réels, avec leur famille |
| YARA | règles du projet et règles publiques **YARA-Forge** (plus de 5 000) |
| ClamAV | antivirus open source, plusieurs millions de signatures (option) |

### Précision mesurée

Sur un corpus étiqueté de 107 fichiers (27 fichiers piégés inoffensifs, 80 fichiers sains dont 4 cas limites) :

| Indicateur | Résultat |
|---|---|
| Fichiers piégés signalés (détection) | **100 %** (27 / 27) |
| Fichiers sains signalés à tort | **2,5 %** (2 / 80, envoyés en revue, jamais refusés) |
| Quand CVault alerte, il a raison | **93,1 %** |
| Fichiers sains refusés | **0 %** |

Analyse d'un fichier courant : 0,05 ms (médiane) ; PDF de 20 Mo : 90 ms ; recherche parmi 1,19 million
d'empreintes : 3 µs. Les fichiers piégés du corpus reproduisent des **techniques** d'attaque : la mesure ne
prouve pas que tous les malwares réels sont détectés (voir [Limites](#limites)).

## Quarantaine

Chaque fichier signalé est copié **chiffré (AES-256-GCM)** : il ne peut être ni ouvert ni exécuté par erreur,
et toute modification est détectée. Un même fichier reçu plusieurs fois n'est stocké qu'une fois.

```
  fichier ── isoler ──► EN_QUARANTAINE ── libérer (motif obligatoire) ──► LIBERE
                                │  └────── supprimer (motif obligatoire) ─► SUPPRIME
                                └───────── purger (après 30 jours) ───────► EXPIRE
```

Libérer déchiffre le fichier, vérifie son empreinte et le dépose dans `liberes/`. Chaque action est
enregistrée (date, auteur, motif).

## Tableau de bord

Analyses de la semaine, verdicts, précision, règles les plus déclenchées, journal des analyses avec recherche,
quarantaine (libérer, supprimer, contrôle d'intégrité, purge), état du système.

- Mot de passe choisi à la première visite, conservé uniquement sous forme d'empreinte **scrypt** salée.
- 5 essais ratés en 5 minutes → blocage ; session de 30 minutes ; jeton anti-CSRF sur chaque action.
- Aucun JavaScript ; en-têtes `Content-Security-Policy`, `X-Frame-Options: DENY`, `no-store`.
- Accessible seulement depuis la machine (127.0.0.1) ; aucun fichier en quarantaine ne peut être téléchargé.

## Sécurité et image Docker

| Principe | Mise en œuvre |
|---|---|
| Rien n'est exécuté | fichiers lus en binaire, archives lues en mémoire ; un test vérifie que le code ne lance aucun programme |
| Image légère | construction en plusieurs étapes : ni compilateur ni tests dans l'image publiée |
| Moindre privilège | utilisateur non root, système de fichiers en lecture seule, aucune capacité Linux, `no-new-privileges` |
| Isolation réseau | l'API est sur un réseau interne sans Internet ; ports ouverts sur 127.0.0.1 seulement |
| Aucun secret dans l'image | clés générées au premier démarrage dans des volumes privés |
| Santé et ressources | contrôle de santé de chaque service, mémoire maximale, journaux limités |
| Traçabilité | image testée par l'intégration continue avant publication, SBOM, attestation de provenance |
| Multi-architecture | `linux/amd64` et `linux/arm64` (Mac Apple Silicon) |

## Développement

```
git clone https://github.com/userx-54/cvault.git && cd cvault
docker compose build            # image d'exécution et image de test, depuis les sources
./cvault test                   # tests automatiques
./cvault start
```

Sans Docker (Python 3.12) : `pip install -r requirements-dev.txt`, puis `python -m pytest` et
`PYTHONPATH=src python -m cvault --help`. La base d'empreintes (`rules/listes/malwarebazaar.db`, 80 Mo) n'est pas
dans Git : la télécharger depuis la release [`sources`](https://github.com/userx-54/cvault/releases/tag/sources).

| Dossier / fichier | Rôle |
|---|---|
| `src/cvault/scanner.py`, `scoring.py` | moteur de détection et calcul du score |
| `src/cvault/analyseurs/` | type de fichier, PDF, Office, exécutables, archives, YARA, ClamAV |
| `src/cvault/rules.py`, `base_empreintes.py`, `rules/` | règles de signatures et base d'empreintes |
| `src/cvault/quarantine.py` | quarantaine chiffrée et cycle de vie |
| `src/cvault/api.py` | API pour les applications |
| `src/cvault/page_analyse.py` | page « Vérifier un fichier » |
| `src/cvault/tableau_de_bord.py` | tableau de bord de l'administrateur |
| `src/cvault/historique.py` | journal des analyses |
| `src/cvault/corpus.py`, `evaluation.py` | corpus étiqueté et mesure de la précision |
| `src/cvault/statut.py`, `__main__.py` | outil en ligne de commande `cvault` |
| `examples/depot_cv/` | exemple d'intégration (site de dépôt de CV) |
| `Dockerfile`, `compose.yaml`, `compose.clamav.yaml` | image et déploiement |
| `cvault`, `cvault.cmd` | commandes courtes (Linux / macOS, Windows) |
| `.github/workflows/ci.yml` | tests, précision, image testée avec Docker Compose puis publiée |
| `config.toml` | seuils, analyseurs, durée de conservation de la quarantaine |

## Publier une nouvelle version

À chaque `push` sur `main`, l'intégration continue lance les tests, mesure la précision, construit l'image,
la démarre avec Docker Compose, vérifie qu'un fichier piégé est refusé et qu'un fichier sain est accepté, puis
publie `ghcr.io/userx-54/cvault:latest`. Les règles YARA-Forge sont téléchargées à chaque construction.

1. Modifier le code, ajouter une ligne dans [`CHANGELOG.md`](CHANGELOG.md) et changer `__version__` dans
   `src/cvault/__init__.py`.
2. `git commit` puis `git push` : l'image `latest` est mise à jour.
3. Pour une version numérotée : `git tag v1.1.0 && git push --tags` → images `1.1.0`, `1.1` et `latest`.
4. Les utilisateurs font `cvault update` (ou fixent une version avec `CVAULT_VERSION=1.1.0` dans un fichier `.env`).

**Mettre à jour la base d'empreintes** : télécharger un export sur https://bazaar.abuse.ch/export/,
l'importer (`PYTHONPATH=src python -m cvault update --malwarebazaar recent.csv`), remplacer le fichier dans la
release : `gh release upload sources rules/listes/malwarebazaar.db --clobber`, puis relancer l'intégration
continue (`gh workflow run ci.yml`).

Dependabot propose chaque semaine les mises à jour de l'image de base, des dépendances Python et des actions.

## Limites

- Analyse statique : un code très obfusqué ou une attaque nouvelle peuvent passer. Une seule modification
  d'octet change l'empreinte d'un malware connu.
- La précision est mesurée sur des fichiers piégés fabriqués (aucun vrai malware n'est manipulé) : elle porte
  sur les techniques d'attaque. Les malwares réels connus sont couverts par les empreintes et ClamAV.
- Archives : ZIP uniquement (pas RAR ni 7z).
- Un seul compte administrateur.
- CVault aide à trier les fichiers ; il ne remplace pas un antivirus.
