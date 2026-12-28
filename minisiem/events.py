"""Événement normalisé : la même forme pour tous les types de logs.

Les règles de détection n'auront ainsi jamais à connaître le format d'origine.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass
from datetime import datetime

# Actions possibles
LOGIN_FAILED = "login_failed"
LOGIN_SUCCESS = "login_success"
INVALID_USER = "invalid_user"  # compte inexistant ; un login_failed suit en général pour le même essai
REQUEST = "request"            # requête web, quel que soit son résultat


@dataclass(frozen=True)
class Event:
    time: datetime      # toujours avec fuseau, en UTC
    source: str         # "ssh" ou "web"
    action: str
    ip: str             # vide si l'adresse n'est pas sûre : voir candidates
    user: str = ""
    method: str = ""    # SSH : password, publickey... ; web : GET, POST...
    count: int = 1      # syslog regroupe les lignes identiques (« message repeated N times »)
    candidates: tuple[str, ...] = ()  # adresses possibles d'une ligne piégée, dont une seule est vraie
    # Requêtes web seulement
    path: str = ""      # chemin et paramètres, tels que le client les a envoyés
    status: int = 0
    size: int = 0
    referer: str = ""
    agent: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["time"] = self.time.isoformat()
        return data


def normalize_ip(text: str) -> str | None:
    """Forme unique d'une adresse IP, ou None si ce n'en est pas une.

    « ::ffff:1.2.3.4 » (IPv4 vue par un serveur IPv6) devient « 1.2.3.4 » : sans cela, un même
    attaquant compterait pour deux.
    """
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)
