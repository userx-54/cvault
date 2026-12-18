"""CVault - analyse statique des fichiers reçus : hachage, règles de signatures, quarantaine chiffrée.

Principe de sécurité : aucun fichier analysé n'est jamais exécuté.
Les fichiers sont uniquement lus en mode binaire ("rb").
"""

__version__ = "1.0.0"
