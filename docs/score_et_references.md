# Comment CVault décide : le score, les seuils et les références

Ce document explique comment CVault classe un fichier en **SAIN**, **SUSPECT** ou **MALVEILLANT**, d'où viennent
les valeurs utilisées, et ce qui est mesuré ou choisi par nous. Le code correspondant est dans
`src/cvault/scoring.py` (calcul), `src/cvault/analyseurs/` (détections) et `rules/signatures.json` (règles).

## 1. En une phrase

CVault cherche des **indices** dans le fichier sans jamais l'exécuter. Chaque indice a une **probabilité**
d'indiquer une attaque. On combine ces probabilités en un **score de 0 à 100**, puis on compare ce score à deux
**seuils fixés par la mesure** : 30 et 70.

## 2. Les trois verdicts

| Score | Verdict | Action de l'API | Ce qui se passe |
|---|---|---|---|
| 0 à 29 | **SAIN** | `accepter` | le fichier est accepté ; rien n'est écrit sur le disque |
| 30 à 69 | **SUSPECT** | `revue` | un humain décide ; une copie chiffrée est mise en quarantaine |
| 70 à 100 | **MALVEILLANT** | `refuser` | le fichier est refusé ; une copie chiffrée est mise en quarantaine |
| (signature certaine) | **MALVEILLANT** | `refuser` | score 100 d'office, sans calcul |

Cas particulier : si une partie de l'analyse a échoué (ClamAV injoignable, archive abîmée, macro illisible),
un fichier sans détection n'est **pas** accepté : il part en `revue` (`analyse_incomplete: true`). Une panne
ne doit jamais faire passer un fichier pour sain.

SAIN veut dire « aucune menace trouvée », pas « garanti sans danger » : l'analyse statique a des limites (§ 8).

## 3. Le calcul, étape par étape

### Étape 1 : une signature certaine décide seule

Si l'empreinte SHA-256 du fichier est celle d'un malware connu (liste du projet ou base MalwareBazaar,
1 190 459 empreintes) ou si l'antivirus ClamAV le reconnaît, il n'y a pas de doute : **score 100,
MALVEILLANT**. Deux fichiers qui ont la même empreinte SHA-256 sont identiques, octet pour octet.

### Étape 2 : chaque indice devient une probabilité

Chaque détection a deux valeurs :

- la **gravité** (1 à 100) : à quel point c'est grave *si l'indice dit vrai* ;
- la **confiance** : à quel point cet indice est fiable, c'est-à-dire rare dans les fichiers sains.

```
p = gravité / 100 × poids(confiance)

poids :  certaine = 1,0   forte = 0,9   moyenne = 0,6   faible = 0,3
```

Exemple : « macro lancée automatiquement » (gravité 50, confiance moyenne) donne p = 0,50 × 0,6 = **0,30**.

### Étape 3 : une seule voix par famille

Plusieurs indices qui décrivent **le même problème** ne doivent pas compter plusieurs fois. Exemple : un PDF qui
contient `/JavaScript` et `/JS` n'a qu'un seul problème (« il contient du JavaScript »). Les détections sont
regroupées par **famille** (`pdf-script`, `pe-packer`, `nom`...) et on ne garde que la plus forte de chaque
famille. Dans les rapports, les autres sont marquées « non comptée ».

### Étape 4 : combinaison par « OU probabiliste » (noisy-OR)

On calcule la probabilité qu'**au moins un** des indices retenus soit vrai :

```
score = 100 × (1 − (1 − p1) × (1 − p2) × … × (1 − pn))
```

Pourquoi cette formule plutôt qu'une simple somme :

| Propriété | Somme (ancien calcul) | Noisy-OR (calcul actuel) |
|---|---|---|
| Le score reste entre 0 et 100 | non : il faut le plafonner | oui, naturellement |
| Un indice de plus augmente le score | oui, toujours du même montant | oui, mais de moins en moins |
| Dix indices faibles valent un indice grave | oui (10 × 40 = 400 → 100) | non : un indice faible seul reste faible |

C'est le modèle **noisy-OR** des réseaux bayésiens (Pearl, 1988), utilisé par exemple en aide au diagnostic
médical (QMR-DT) : plusieurs causes possibles, chacune capable seule de produire l'effet. Il suppose les indices
**indépendants** ; c'est pour s'en rapprocher que l'étape 3 fusionne les indices d'une même famille.

### Étape 5 : les combinaisons connues d'attaque

Certaines combinaisons sont beaucoup plus graves que chaque élément seul. Elles ont leur propre détection, de
confiance forte, qui s'ajoute aux autres :

- `PDF-06` : action automatique à l'ouverture **et** JavaScript ou lancement de programme ;
- `OFF-06` : macro lancée automatiquement **et** instructions dangereuses (Shell, PowerShell...).

### Étape 6 : la liste blanche

Quand l'administrateur libère un faux positif, il peut l'ajouter à la liste blanche (`donnees/liste_blanche.txt`).
Les **indices** de ce fichier sont alors ignorés (score 0). Une **signature certaine n'est jamais annulée** : on ne
peut pas « blanchir » un malware connu.

### Exemple complet : `03_cv_piege.pdf` (fichier de démonstration)

| Détection | Gravité | Confiance | p | Retenue ? |
|---|---|---|---|---|
| PDF-02 Action automatique à l'ouverture | 40 | faible | 0,12 | oui (famille `pdf-auto`) |
| PDF-01 JavaScript intégré (`/JavaScript`) | 60 | moyenne | 0,36 | oui (famille `pdf-script`) |
| PDF-01 JavaScript intégré (`/JS`) | 60 | moyenne | 0,36 | non : même famille |
| PDF-06 Chaîne d'attaque PDF | 90 | forte | 0,81 | oui (famille `pdf-chaine`) |

```
score = 100 × (1 − 0,88 × 0,64 × 0,19) = 100 × (1 − 0,107) = 89   →  89 ≥ 70 : MALVEILLANT
```

Avec l'ancienne somme : 40 + 60 + 60 + 90 = 250, plafonné à 100. Le résultat était le même ici, mais la somme
mettait aussi à 100 un fichier qui accumulait des indices faibles et sans gravité.

## 4. D'où viennent les valeurs ?

Il faut distinguer ce qui vient de références publiques, ce qui est **notre choix** et ce qui est **mesuré**.

| Élément | Origine |
|---|---|
| **Quels indices chercher** | Références publiques : outils d'analyse reconnus (PDFiD, olevba, pefile), techniques d'attaque répertoriées par MITRE ATT&CK, failles répertoriées par MITRE CWE (§ 5 et § 7). |
| **Gravité de chaque indice** | Notre choix, guidé par la conséquence de la technique : un programme qui s'injecte dans un autre processus (85) est plus grave qu'un PDF qui contient un fichier joint (40). |
| **Confiance de chaque indice** | Notre choix, guidé par la fréquence de l'indice dans les fichiers **sains** : un formulaire PDF légitime peut contenir du JavaScript (moyenne), un CV n'a aucune raison d'avoir une double extension `.pdf.exe` (forte). |
| **Poids des confiances (0,9 / 0,6 / 0,3)** | Notre choix : échelle simple en trois niveaux ; 1,0 est réservé aux signatures certaines. Leur effet est **mesuré** au § 6. |
| **Seuils 30 et 70** | **Mesurés** sur le corpus étiqueté (§ 6). |
| **Signatures certaines** | Bases publiques : MalwareBazaar (abuse.ch) et ClamAV. |

Une seule valeur a été changée après la mesure : `ARC-03` (archive protégée par mot de passe) est passée de
confiance moyenne / gravité 40 à **forte / 50**. Sans ce changement, `protege.zip` passait SAIN (détection
96,3 %). Une archive chiffrée empêche toute analyse, et c'est une technique connue pour échapper aux
antivirus (ATT&CK T1027.013).

## 5. Toutes les règles

`p` = probabilité si la détection est la seule de sa famille. Une détection seule dépasse 30 (SUSPECT) si
p ≥ 0,30, et 70 (MALVEILLANT) si p ≥ 0,70.

### Signatures (identification d'un fichier ou d'un motif connu)

| Règle | Ce qu'elle détecte | Gravité | Confiance | p | Référence |
|---|---|---|---|---|---|
| SIG-01 | empreinte SHA-256 d'un malware connu | 100 | certaine | décisive | MalwareBazaar, liste du projet |
| CLAM-01 | signature de l'antivirus ClamAV (optionnel) | 100 | certaine | décisive | ClamAV |
| SIG-02 | motif malveillant connu (marqueur de test) | 80 | forte | 0,72 | marqueur de test du projet |
| SIG-03 | commande d'attaque connue : `powershell -enc`, `cmd.exe /c`, `certutil -urlcache`, `mshta http`... | 60 | moyenne | 0,36 | ATT&CK T1059.001, T1059.003, T1105, T1197, T1218.005/.010/.011 |
| YARA:… | règle YARA (projet ou YARA-Forge) | métadonnée `score` (70 par défaut) | forte ≥ 80, moyenne ≥ 60, sinon faible | selon la règle | YARA, YARA-Forge |

YARA est une signature mais jamais « certaine » : une règle écrite à la main peut se tromper.

### Nom et type du fichier

| Règle | Ce qu'elle détecte | Gravité | Confiance | p | Référence |
|---|---|---|---|---|---|
| EXT-01 | le contenu réel est un programme ou un script, mais l'extension dit autre chose | 85 | forte | 0,77 | ATT&CK T1036.008 |
| EXT-01 | le contenu réel ne correspond pas à l'extension (autre type) | 50 | moyenne | 0,30 | ATT&CK T1036.008 |
| NOM-01 | double extension (`cv.pdf.exe`) | 70 | forte | 0,63 | ATT&CK T1036.007 |
| NOM-02 | caractère d'inversion RTLO (U+202E) dans le nom | 80 | forte | 0,72 | ATT&CK T1036.002 |
| ENT-01 | contenu très aléatoire (entropie ≥ 7,8 bits/octet) sans format reconnu | 60 | faible | 0,18 | Lyda et Hamrock (2007) ; ATT&CK T1027 |

### PDF (mots-clés de l'outil PDFiD)

| Règle | Ce qu'elle détecte | Gravité | Confiance | p | Référence |
|---|---|---|---|---|---|
| PDF-01 | JavaScript (`/JavaScript`, `/JS`) | 60 | moyenne | 0,36 | PDFiD ; ATT&CK T1059.007 |
| PDF-02 | action automatique à l'ouverture (`/OpenAction`, `/AA`) | 40 | faible | 0,12 | PDFiD |
| PDF-03 | lancement d'un programme (`/Launch`) | 85 | forte | 0,77 | PDFiD ; ATT&CK T1204.002 |
| PDF-04 | fichier intégré (`/EmbeddedFile`) | 40 | faible | 0,12 | PDFiD ; ATT&CK T1027.009 |
| PDF-05 | Flash ou formulaire XFA (`/RichMedia`, `/XFA`) | 50 | faible | 0,15 | PDFiD |
| PDF-06 | combinaison : action automatique + JavaScript ou lancement | 90 | forte | 0,81 | corrélation (§ 3, étape 5) |
| PDF-07 | mot-clé masqué (`/J#61vaScript`) | 70 | forte | 0,63 | PDFiD (noms « obfusqués ») ; ATT&CK T1027 |

Faible confiance pour PDF-02 et PDF-04 : beaucoup de PDF sains ouvrent une page précise ou contiennent une pièce
jointe. C'est leur **combinaison** avec du JavaScript qui est caractéristique d'une attaque.

### Documents Office (macros extraites par olevba)

| Règle | Ce qu'elle détecte | Gravité | Confiance | p | Référence |
|---|---|---|---|---|---|
| OFF-01 | le document contient une macro VBA | 30 | moyenne | 0,18 | olevba ; ATT&CK T1059.005 |
| OFF-02 | macro lancée automatiquement (`AutoOpen`, `Document_Open`...) | 50 | moyenne | 0,30 | olevba (catégorie AutoExec) ; ATT&CK T1204.002 |
| OFF-03 | instructions dangereuses (`Shell`, `CreateObject`, PowerShell...) | 60 | moyenne | 0,36 | olevba (catégorie Suspicious) |
| OFF-04 | adresse réseau ou nom de fichier dans la macro | 40 | faible | 0,12 | olevba (catégorie IOC) ; ATT&CK T1105 |
| OFF-05 | chaînes encodées (hexadécimal, Base64...) | 50 | moyenne | 0,30 | olevba ; ATT&CK T1027 |
| OFF-06 | combinaison : lancement automatique + instructions dangereuses | 90 | forte | 0,81 | corrélation (§ 3, étape 5) |

### Programmes Windows (en-tête lu par pefile)

| Règle | Ce qu'elle détecte | Gravité | Confiance | p | Référence |
|---|---|---|---|---|---|
| PE-01 | c'est un programme (inhabituel dans un dépôt de CV) | 30 | moyenne | 0,18 | ATT&CK T1204.002 |
| PE-02 | aucune signature Authenticode | 30 | faible | 0,09 | les éditeurs légitimes signent généralement leurs programmes |
| PE-03 | sections d'un « packer » (UPX, MPRESS, Themida...) | 60 | moyenne | 0,36 | ATT&CK T1027.002 |
| PE-04 | section de plus de 1 Ko avec une entropie > 7,2 | 40 | faible | 0,12 | Lyda et Hamrock (2007) ; ATT&CK T1027.002 |
| PE-05 | `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` | 85 | forte | 0,77 | ATT&CK T1055 |
| PE-06 | fonctions de téléchargement (`URLDownloadToFile`...) | 50 | moyenne | 0,30 | ATT&CK T1105 |
| PE-07 | espionnage du clavier (`SetWindowsHookEx` + `GetAsyncKeyState`) | 70 | moyenne | 0,42 | ATT&CK T1056.001 |
| PE-08 | en-tête de programme invalide | 40 | faible | 0,12 | anomalie de format |

Un programme normal non signé obtient PE-01 + PE-02 : 100 × (1 − 0,82 × 0,91) = **25**, donc SAIN. Le format
seul ne suffit pas à rendre un fichier suspect.

### Archives ZIP (contenu analysé en mémoire, sans extraction)

| Règle | Ce qu'elle détecte | Gravité | Confiance | p | Référence |
|---|---|---|---|---|---|
| ARC-01 | « bombe ZIP » : taux de compression > 100:1, fichier > 25 Mo, total > 100 Mo, > 1 000 fichiers ou plus de 3 niveaux | 75 | forte | 0,68 | CWE-409 ; Fifield (2019) |
| ARC-02 | chemin piégé (`../`, chemin absolu) : « Zip Slip » | 75 | forte | 0,68 | CWE-22 ; Snyk (2018) |
| ARC-03 | fichier protégé par mot de passe | 50 | forte | 0,45 | ATT&CK T1027.013 |

Chaque fichier de l'archive est analysé comme un fichier à part entière ; ses détections remontent dans le
résultat de l'archive.

## 6. Ce qui est mesuré : seuils et sensibilité

### Le corpus

107 fichiers étiquetés à la main : **27 piégés** (inoffensifs, fabriqués par nous : PDF piégés, fichiers déguisés,
noms trompeurs, archives dangereuses, signatures connues, commandes d'attaque) et **80 sains** (CV, lettres,
photos, documents Office, archives, code du projet, un vrai programme Windows et 4 cas limites volontairement
difficiles). Commande : `docker compose run --rm cvault evaluer` (rapport : `reports/evaluation.md`).

### Le choix des seuils

| Seuil | Détection | Fausses alertes |
|---|---|---|
| 20 | 100,0 % | 3,8 % |
| **30 (SUSPECT)** | **100,0 %** | **2,5 %** |
| 40 | 92,6 % | 0,0 % |
| 50 | 88,9 % | 0,0 % |
| **70 (MALVEILLANT)** | **70,4 %** | **0,0 %** |

- **30** est le seuil **le plus haut qui garde 100 % de détection**. À 40, on rate deux fichiers piégés.
- **70** est le seuil de **refus automatique**. Le fichier sain le plus « suspect » du corpus obtient 36 : à 70,
  il reste une marge de 34 points avant de refuser un vrai CV. Il faut, par exemple, une seule détection forte de
  gravité ≥ 78, ou plusieurs indices indépendants. Entre 30 et 70, c'est un humain qui décide.

### Sensibilité aux poids des confiances (mesure du 18/12/2026)

| Poids forte / moyenne / faible | Détection | Fausses alertes | Piégés refusés automatiquement | Sains refusés |
|---|---|---|---|---|
| **0,9 / 0,6 / 0,3 (retenu)** | **100 %** | **2,5 %** | **70,4 %** | **0 %** |
| 0,9 / 0,7 / 0,3 ou 0,9 / 0,5 / 0,3 | 100 % | 2,5 % | 70,4 % | 0 % |
| 0,9 / 0,6 / 0,4 ou 0,9 / 0,6 / 0,2 | 100 % | 2,5 % | 70,4 % | 0 % |
| 0,8 / 0,6 / 0,3 | 100 % | 2,5 % | 55,6 % | 0 % |
| 1,0 / 0,6 / 0,3 | 100 % | 2,5 % | 88,9 % | 0 % |
| 1,0 / 0,7 / 0,4 | 100 % | 3,8 % | 88,9 % | 0 % |
| 1,0 / 1,0 / 1,0 (confiance ignorée) | 100 % | 6,2 % | 88,9 % | 0 % |

Lecture :
- les résultats **ne dépendent pas d'un réglage fin** : changer les poids de ±0,1 ne change ni la détection ni
  les fausses alertes ;
- **ignorer la confiance multiplie les fausses alertes par 2,5** : c'est ce qui justifie de l'utiliser ;
- le poids « forte » règle seulement la part de fichiers piégés **refusés automatiquement** plutôt qu'envoyés
  en revue. Avec 1,0, une seule détection heuristique (sans signature) suffirait à refuser un fichier. Nous
  gardons 0,9 : un indice, même fort, n'est pas une certitude ; la certitude (1,0) est réservée aux signatures.

### Et les normes ? Comparaison avec les échelles existantes

**Il n'existe pas de norme qui fixe les seuils SAIN / SUSPECT / MALVEILLANT d'un analyseur de fichiers** :
chaque outil fixe les siens. Des échelles voisines existent pour d'autres usages. Nous les avons appliquées à
notre corpus (mesure du 18/12/2026) :

| Échelle | Usage d'origine | Seuils correspondants | Détection | Fausses alertes | Piégés refusés automatiquement |
|---|---|---|---|---|---|
| **CVault (mesuré)** | analyse de fichiers | **30 / 70** | **100 %** (27/27) | **2,5 %** | **70,4 %** |
| CVSS v3.x (FIRST, NVD) | gravité d'une **vulnérabilité** | 40 / 70 (Medium / High, sur 100) | 92,6 % (25/27) | 0,0 % | 70,4 % |
| NIST SP 800-30 Rev. 1, Table I-3 | niveau de **risque** d'une organisation | 21 / 80 (Moderate / High) | 100 % (27/27) | 3,8 % | 55,6 % |
| THOR (Nextron) | score des règles YARA de ce scanner | 40 ou 60 / 80 (Notice ou Warning / Alert) | 88,9 à 92,6 % | 0,0 % | 55,6 % |

Lecture :
- **CVSS et THOR** feraient rater les deux fichiers qui contiennent une commande d'attaque (score 36), et THOR à
  60 raterait aussi l'archive protégée par mot de passe (score 45).
- **NIST** garde 100 % de détection, mais fait plus de fausses alertes et refuse moins de fichiers piégés
  automatiquement. NIST précise d'ailleurs que les valeurs semi-quantitatives n'ont pas de sens hors du
  contexte de l'évaluation où elles sont définies.

**Notre choix : des seuils mesurés, fixés par une méthode reconnue, et un seuil de refus aligné sur CVSS.**
- **30** applique le **critère de Neyman-Pearson** (Neyman et Pearson, 1933), la méthode classique pour régler
  un détecteur : on fixe le taux de détection exigé (100 % des attaques du corpus), puis on prend le seuil qui
  fait le moins de fausses alertes.
- **70** correspond au niveau **« High » de CVSS (7,0 sur 10)** : CVault refuse automatiquement à partir du même
  niveau que celui où CVSS juge une vulnérabilité grave. En dessous, un humain décide.
- Pourquoi pas le seuil 40 (« Medium ») de CVSS pour SUSPECT ? Parce que la mesure montre qu'il rate deux attaques.

Les règles YARA-Forge utilisées par CVault portent déjà un score sur l'échelle de THOR. Dans CVault, une règle
de score ≥ 80 (« Alert » pour THOR) devient un indice de confiance forte : les deux échelles concordent.

## 7. Références

**Méthode de calcul**
- J. Pearl, *Probabilistic Reasoning in Intelligent Systems*, Morgan Kaufmann, 1988 : modèle noisy-OR.
- M. Shwe et al., « Probabilistic diagnosis using a reformulation of the INTERNIST-1/QMR knowledge base »,
  *Methods of Information in Medicine*, 1991 : exemple d'utilisation du noisy-OR (diagnostic médical).
- Apache SpamAssassin (https://spamassassin.apache.org) : exemple connu de score **additif** comparé à un seuil,
  la méthode de notre ancien calcul.

**Outils d'analyse et sources de signatures**
- D. Stevens, PDFiD (https://blog.didierstevens.com/programs/pdf-tools/) : mots-clés PDF à risque.
- P. Lagadec, oletools / olevba (https://github.com/decalage2/oletools) : extraction et classement des macros.
- E. Carrera, pefile (https://github.com/erocarrera/pefile) : lecture des programmes Windows.
- YARA (https://virustotal.github.io/yara/) et YARA-Forge (https://github.com/YARAHQ/yara-forge).
- MalwareBazaar, abuse.ch (https://bazaar.abuse.ch) : empreintes de malwares réels.
- ClamAV (https://www.clamav.net) : antivirus open source.
- EICAR (https://www.eicar.org) : fichier de test antivirus standard.

**Techniques d'attaque et failles**
- MITRE ATT&CK (https://attack.mitre.org) : T1566.001 (pièce jointe piégée, le scénario du CV), T1204.002
  (fichier malveillant ouvert par l'utilisateur), T1036.002 / .007 / .008 (déguisement : RTLO, double extension,
  faux type), T1027 / .002 / .009 / .013 (masquage, packers, contenu intégré, fichiers chiffrés), T1055
  (injection), T1056.001 (enregistrement du clavier), T1059.001 / .003 / .005 / .007 (PowerShell, cmd, VBA,
  JavaScript), T1105 (téléchargement d'outils), T1197 (BITS), T1218.005 / .010 / .011 (mshta, regsvr32, rundll32).
- MITRE CWE (https://cwe.mitre.org) : CWE-22 (traversée de chemin), CWE-409 (données très compressées).
- R. Lyda, J. Hamrock, « Using Entropy Analysis to Find Encrypted and Packed Malware », *IEEE Security &
  Privacy*, 5(2), 2007 : l'entropie comme indice de contenu chiffré ou compressé.
- D. Fifield, « A better zip bomb », USENIX WOOT 2019 (https://www.bamsoftware.com/hacks/zipbomb/).
- Snyk, « Zip Slip Vulnerability », 2018 (https://github.com/snyk/zip-slip-vulnerability).

**Seuils et échelles de comparaison**
- J. Neyman, E. S. Pearson, « On the Problem of the Most Efficient Tests of Statistical Hypotheses »,
  *Philosophical Transactions of the Royal Society A*, 231, 1933 : critère de Neyman-Pearson.
- FIRST, *Common Vulnerability Scoring System v3.1 : Specification Document*, section 5 « Qualitative Severity
  Rating Scale » (https://www.first.org/cvss/) ; barème repris par le NVD (https://nvd.nist.gov/vuln-metrics/cvss).
- NIST, *SP 800-30 Rev. 1, Guide for Conducting Risk Assessments*, 2012, Table I-3
  (https://csrc.nist.gov/pubs/sp/800/30/r1/final).
- Nextron Systems, manuel de THOR, niveaux de score (https://thor-manual.nextron-systems.com/en/latest/usage/other-topics.html).

**Mesure de la précision**
- Taux de détection (rappel) = VP / (VP + FN) ; taux de fausses alertes = FP / (FP + VN) ;
  précision = VP / (VP + FP). Ce sont les indicateurs standard de l'évaluation d'un classifieur.

## 8. Limites (à dire honnêtement)

- **Le corpus piégé est fabriqué par nous**, pour ne jamais manipuler de vrais malwares : les
  100 % de détection montrent que CVault reconnaît ces **techniques**, pas qu'il détecte tous les malwares réels.
  Les malwares réels connus sont couverts par les empreintes (correspondance exacte) et par ClamAV.
- **Les gravités et les confiances sont des choix d'experts**, pas des probabilités calculées sur des millions de
  fichiers. La mesure de sensibilité (§ 6) montre que le résultat n'en dépend pas finement.
- **Hypothèse d'indépendance** du noisy-OR : elle est approchée (une voix par famille), pas garantie.
- **Analyse statique** : un code très obfusqué ou une attaque nouvelle peuvent passer. Une seule modification
  d'octet change l'empreinte SHA-256 d'un malware connu.
- **Archives** : ZIP seulement (pas RAR ni 7z).
