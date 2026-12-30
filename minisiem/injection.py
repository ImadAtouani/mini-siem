"""Injections SQL, XSS et remontées de dossiers dans le texte d'une requête.

Le texte est d'abord ramené à une forme simple (décodage, minuscules, puis commentaires SQL retirés), pour
que « UnIoN/**/SeLeCt » et « %2575nion%20select » soient lus comme « union select ». Les motifs
demandent ensuite une syntaxe d'attaque, pas un simple mot : « select » ou « script » seuls apparaissent
dans des adresses normales.

Toutes les répétitions des motifs sont bornées : le texte vient de l'attaquant, il ne doit pas pouvoir
bloquer l'analyse avec une ligne construite pour cela.
"""

from __future__ import annotations

import re
from functools import lru_cache
from urllib.parse import unquote_plus

SQLI, XSS, TRAVERSAL = "sqli", "xss", "path_traversal"
MAX_DECODING = 5

SQL = re.compile(r"""
    \bunion[ (]{1,5}(?:(?:all|distinct)[ (]{1,5})?select\b
  | ['"`][ )]{0,5}(?:(?:or|and|xor|having)\b|\|\||&&)[ (]{0,5}(?:not\ )?
        (?:['"`][\w.]{0,40}['"`]?|[\w.]{1,40})\ ?(?:=|<|>|!=|like\b|between\b|in\b|is\b|regexp\b)
  | \b(?:or|and|xor)[ (]{1,5}(?:not\ )?(?:\d{1,20}|(['"`])[^'"`]{0,40}\1)\ ?(?:=|<|>|like\b)\ ?['"`(]?\w
  | '[ );]{0,5}(?:--|\#)                                             # admin'--
  | \b(?:order|group)\ by\ \d{1,4}\ ?(?:--|\#|\Z)
  | \b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file|randomblob)\ ?\(
  | \bwaitfor\ delay\b | \binformation_schema\b | \bxp_cmdshell\b | \binto\ (?:out|dump)file\b
  | \(\ ?select\b.{0,200}?\bfrom\b
  | ['");\d]\ ?;\ ?(?:drop|insert|update|delete|alter|create|exec|select|declare|shutdown)\b
""", re.VERBOSE)
SCRIPT = re.compile(r"""
    <\ ?/?(?:script|iframe|svg|img|object|embed|math|details|video|audio|body|marquee|base|meta|style|input)\b
  | \bjavascript\ ?: | \bvbscript\ ?: | \bdata:text/html\b
  | \b(?:alert|prompt|confirm|eval)\ ?[(`] | \bdocument\.(?:cookie|domain|write|location)\b
  | \bstring\.fromcharcode\b
""", re.VERBOSE)
# « " onerror= » : attribut ajouté dans une balise, après un guillemet ou un chevron
HANDLER = re.compile(r"[ \"'/]on[a-z]{3,20} ?=")
FOLDERS = re.compile(r"(?:\.{2,4}[/\\]{1,3}){2}|/etc/(?:passwd|shadow|hosts)\b|\bwin\.ini\b|\bboot\.ini\b"
                     r"|\bphp://|\bfile:///|/proc/self/")


# Sans aucun de ces caractères ou mots, SQL ne peut rien trouver : évite l'essentiel du travail
SQL_HINT = re.compile(r"['\"`;( ]|information_schema|xp_cmdshell")
CACHED_LENGTH = 1000   # un texte plus long n'est pas mis en cache, pour borner la mémoire


def find_injections(*texts: str) -> list[str]:
    """Types d'injection trouvés dans ces textes (chemin, referer, navigateur).

    Chacun est examiné à part : un guillemet dans l'un et un mot dans l'autre ne font pas une attaque.
    """
    found = {kind for text in texts if text
             for kind in (_cached_search(text) if len(text) <= CACHED_LENGTH else _search(text))}
    return [kind for kind in (SQLI, XSS, TRAVERSAL) if kind in found]


def _search(text: str) -> tuple[str, ...]:
    variants = _variants(text)
    found = []
    if any(SQL_HINT.search(variant) and SQL.search(variant) for variant in variants):
        found.append(SQLI)
    if any(_has_script(variant) for variant in variants):
        found.append(XSS)
    if any(FOLDERS.search(variant) for variant in variants):
        found.append(TRAVERSAL)
    return tuple(found)


def _variants(text: str) -> list[str]:
    """Lectures possibles du texte, selon la façon dont les commentaires « /* ... */ » sont compris.

    Le serveur sépare le chemin, les paramètres, leurs noms et leurs valeurs avant de les donner à la
    base : un commentaire ne peut pas aller de l'un à l'autre. Sans cela, « ?a=/*&id=1 union/**/select 1 »
    cacherait l'attaque.
    """
    simple = simplify(text)
    if "/*" not in simple:
        return [simple]
    path, _, query = text.partition("?")
    parameters = [path, *query.split("&")]
    names_and_values = [part for parameter in parameters for part in parameter.partition("=")[::2]]
    separated = ["&".join(_without_comments(simplify(part)) for part in parts)
                 for parts in (parameters, names_and_values)]
    return list(dict.fromkeys(_spaces(form) for form in (simple, _without_comments(simple), *separated)))


_cached_search = lru_cache(maxsize=4096)(_search)   # les mêmes navigateurs et pages reviennent sans cesse


def _has_script(text: str) -> bool:
    if SCRIPT.search(text):
        return True
    for match in HANDLER.finditer(text):
        before = text[max(0, match.start() - 100):match.start() + 1].rpartition("&")[2]
        if any(char in before for char in "'\"<>"):
            return True
    return False


def simplify(text: str) -> str:
    for _ in range(MAX_DECODING):
        # « %u0027 » : ancien encodage de Microsoft, encore accepté par certains serveurs
        decoded = unquote_plus(re.sub(r"%u00([0-9a-fA-F]{2})", r"%\1", text))
        if decoded == text:
            break
        text = decoded
    return _spaces(text.replace("\0", "").replace("\ufffd", " ").lower())


def _spaces(text: str) -> str:
    return re.sub(r"\s+", " ", text)


SECRET_NAME = re.compile(r"pass|pwd|token|secret|session|sid|auth|key|jwt|code|mail|sig")
PLAIN_NAME = re.compile(r"[\w.\[\]-]{1,40}")
MAX_PARAMETERS = 100


def excerpt(url: str) -> str:
    """Adresse réduite aux paramètres qui contiennent l'attaque.

    Les autres peuvent contenir un mot de passe ou un jeton de session, qui n'ont rien à faire dans une
    alerte : ils sont retirés. Si l'attaque est répartie sur plusieurs, seuls les noms sont gardés.
    """
    path, mark, query = url.partition("?")
    if not mark:
        return url
    parameters = query.split("&")
    kept = []
    if len(parameters) <= MAX_PARAMETERS:
        kept = [_without_secret(parameter) for parameter in parameters if find_injections(parameter)]
    if kept or find_injections(path):
        dropped = ["[...]"] if len(kept) < len(parameters) else []
        return path + mark + "&".join(kept + dropped)
    return path + mark + "&".join(_hidden(parameter) for parameter in parameters)


def _without_secret(parameter: str) -> str:
    """L'attaque peut viser le champ du mot de passe, ou une adresse qui contient un jeton.

    Au moindre mot qui évoque un secret, tout est masqué : mieux vaut un exemple perdu qu'un mot de passe
    dans une alerte. Le type d'attaque reste indiqué.
    """
    return _hidden(parameter) if SECRET_NAME.search(simplify(parameter)) else parameter


def _hidden(parameter: str) -> str:
    """Le nom seul, s'il a l'air d'un nom : « password%3Dabc » n'a pas de « = » visible."""
    name, equal, _ = parameter.partition("=")
    return f"{name}=***" if equal and PLAIN_NAME.fullmatch(name) else "***"


def _without_comments(text: str) -> str:
    """Remplace « /* ... */ » par une espace, mais garde le contenu de « /*! ... */ », que MySQL exécute.

    Écrit sans expression régulière, qui serait très lente sur une suite de « /* » jamais fermés.
    """
    if "/*" not in text:
        return text
    parts, position = [], 0
    while (start := text.find("/*", position)) >= 0:
        end = text.find("*/", start + 2)
        parts += [text[position:start], " "]
        if end < 0:  # jamais fermé : le reste est gardé, il peut contenir l'attaque
            position = start + 2
            break
        if text.startswith("!", start + 2):
            parts += [text[start + 3:end].lstrip("0123456789"), " "]
        position = end + 2
    return "".join(parts) + text[position:]
