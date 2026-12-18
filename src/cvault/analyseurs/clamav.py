"""ClamAV comme moteur supplémentaire (plus de 8 millions de signatures, mises à jour
plusieurs fois par jour par son service freshclam).

On ne lance aucun programme : on dialogue avec le service clamd par le réseau
(commande INSTREAM) en lui envoyant les octets. clamd tourne dans son propre conteneur.

CLAM-01  signature ClamAV trouvée (signature certaine -> verdict MALVEILLANT)

Adresse : "tcp://hote:3310" ou "unix:///chemin/clamd.sock"
(config.toml : clamav = "...", ou variable d'environnement CVAULT_CLAMAV).
"""

from __future__ import annotations

import socket
import struct

from ..scoring import Detection
from . import Analyseur

TAILLE_BLOC = 64 * 1024


class ClamAVInjoignable(ConnectionError):
    pass


class AnalyseurClamAV(Analyseur):
    nom = "clamav"

    def __init__(self, adresse: str, delai: float = 30.0):
        self.adresse, self.delai = adresse, delai

    def _connexion(self) -> socket.socket:
        if self.adresse.startswith("unix://"):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cible = self.adresse[len("unix://"):]
        elif self.adresse.startswith("tcp://"):
            hote, _, port = self.adresse[len("tcp://"):].rpartition(":")
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            cible = (hote, int(port))
        else:
            raise ValueError(f"adresse ClamAV invalide : {self.adresse}")
        s.settimeout(self.delai)
        try:
            s.connect(cible)
        except OSError as e:
            s.close()
            raise ClamAVInjoignable(f"ClamAV injoignable ({self.adresse}) : {e}") from e
        return s

    def analyser_octets(self, contenu: bytes) -> str:
        """Envoie le contenu à clamd et renvoie sa réponse brute (ex. 'stream: OK')."""
        with self._connexion() as s:
            s.sendall(b"zINSTREAM\0")
            for i in range(0, len(contenu), TAILLE_BLOC):
                bloc = contenu[i:i + TAILLE_BLOC]
                s.sendall(struct.pack("!L", len(bloc)) + bloc)
            s.sendall(struct.pack("!L", 0))
            reponse = b""
            while not reponse.endswith(b"\0"):
                morceau = s.recv(4096)
                if not morceau:
                    break
                reponse += morceau
        return reponse.rstrip(b"\0").decode("utf-8", "replace").strip()

    def detecter(self, contenu, empreinte, nom, moteur, profondeur):
        if profondeur > 0:          # clamd analyse lui-même le contenu des archives
            return []
        reponse = self.analyser_octets(contenu)
        if reponse.endswith("FOUND"):
            signature = reponse.removeprefix("stream:").removesuffix("FOUND").strip()
            return [Detection("CLAM-01", "Signature ClamAV", 100, signature, "certaine", "signature", "clamav")]
        if reponse.endswith("ERROR"):
            raise RuntimeError(f"ClamAV : {reponse}")
        return []
