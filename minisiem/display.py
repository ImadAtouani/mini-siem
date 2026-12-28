"""Affichage sûr d'un texte venu d'un log."""


def safe(text: str) -> str:
    """Rend visibles les caractères de contrôle.

    Noms d'utilisateurs et URL sont choisis par l'attaquant : une séquence d'échappement ou une
    inversion du sens d'écriture (U+202E) pourrait sinon maquiller le terminal de l'analyste.
    """
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)
