# Historique des versions

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ; numérotation : [SemVer](https://semver.org/lang/fr/).

## [1.0.0] - 2026-12-18

Première version publiée.

- Analyse statique : empreintes MalwareBazaar, règles de signatures, YARA, ClamAV en option, analyseurs PDF,
  Office, exécutables, archives et type de fichier.
- Score probabiliste (noisy-OR) avec gravité, confiance et une voix par famille ; seuils mesurés (30 et 70).
- Quarantaine chiffrée AES-256-GCM avec cycle de vie, historique et contrôle d'intégrité.
- API pour les applications, page « Vérifier un fichier », tableau de bord de l'administrateur.
- Outil en ligne de commande `cvault` et installation avec Docker Compose ; raccourcis `cvault` (Linux, macOS)
  et `cvault.cmd` (Windows) ; image multi-architecture.
