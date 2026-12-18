"""Identification du type réel d'un fichier par ses premiers octets (« nombres magiques »).

Utilisé par la règle d'extension trompeuse (SIG-04) : un fichier nommé photo.jpg
dont les premiers octets sont ceux d'un PDF ou d'un exécutable est suspect.
Seuls les premiers octets sont lus ; rien n'est interprété ni exécuté.
"""

from __future__ import annotations

from pathlib import PurePath

# (octets de début, famille, description)
SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"MZ", "executable", "exécutable Windows (PE)"),
    (b"\x7fELF", "executable", "exécutable Linux (ELF)"),
    (b"\xcf\xfa\xed\xfe", "executable", "exécutable macOS (Mach-O)"),
    (b"\xfe\xed\xfa\xcf", "executable", "exécutable macOS (Mach-O)"),
    (b"#!", "script", "script (shebang)"),
    (b"%PDF", "pdf", "document PDF"),
    (b"PK\x03\x04", "zip", "archive ZIP (ou document Office / jar / apk)"),
    (b"PK\x05\x06", "zip", "archive ZIP vide"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "document Office ancien / MSI"),
    (b"\x89PNG\r\n\x1a\n", "png", "image PNG"),
    (b"\xff\xd8\xff", "jpeg", "image JPEG"),
    (b"GIF87a", "gif", "image GIF"),
    (b"GIF89a", "gif", "image GIF"),
    (b"Rar!\x1a\x07", "rar", "archive RAR"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "archive 7-Zip"),
    (b"\x1f\x8b", "gzip", "archive GZIP"),
]

# extensions normales pour chaque famille
EXTENSIONS_ATTENDUES: dict[str, set[str]] = {
    "executable": {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".so", ".elf", ".out", ""},
    "script": {".sh", ".py", ".pl", ".rb", ".bash", ""},
    "pdf": {".pdf"},
    "zip": {".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".jar", ".apk", ".epub", ".whl"},
    "ole": {".doc", ".xls", ".ppt", ".msi", ".msg"},
    "png": {".png"},
    "jpeg": {".jpg", ".jpeg", ".jfif"},
    "gif": {".gif"},
    "rar": {".rar"},
    "7z": {".7z"},
    "gzip": {".gz", ".tgz"},
}

# formats déjà compressés : forte entropie normale (exclus de la règle d'entropie)
FAMILLES_COMPRESSEES = {"zip", "png", "jpeg", "gif", "rar", "7z", "gzip", "pdf"}


def identifier(contenu: bytes) -> tuple[str, str] | None:
    """Retourne (famille, description) ou None si le type n'est pas reconnu."""
    for debut, famille, description in SIGNATURES:
        if contenu.startswith(debut):
            return famille, description
    return None


def extension(nom: str) -> str:
    return PurePath(nom).suffix.lower()


def extension_trompeuse(contenu: bytes, nom: str, familles: set[str] | None = None) -> str | None:
    """Retourne une explication si l'extension ne correspond pas au type réel, sinon None."""
    trouve = identifier(contenu)
    if trouve is None:
        return None
    famille, description = trouve
    if familles is not None and famille not in familles:
        return None
    ext = extension(nom)
    if ext in EXTENSIONS_ATTENDUES.get(famille, set()):
        return None
    return f"extension '{ext or '(aucune)'}' mais contenu = {description}"
