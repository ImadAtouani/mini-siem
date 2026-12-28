# 📊 Mini-SIEM

![CI](https://github.com/ImadAtouani/mini-siem/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Petit **SIEM** écrit en Python sans aucune dépendance : il lit les logs d'un serveur pour y repérer les attaques.

Un SIEM (*Security Information and Event Management*) rassemble des logs de formats différents, les ramène à une forme commune, puis y cherche des comportements suspects. Ce projet reprend ces étapes une par une.

## Installation

```bash
git clone https://github.com/ImadAtouani/mini-siem.git
cd mini-siem
pip install -e .
```

Ou sans installation : `python -m minisiem ...`

## Utilisation

```bash
# Résumé d'un log SSH
minisiem parse /var/log/auth.log

# Événements en JSON, un par ligne
minisiem parse --json /var/log/auth.log > evenements.jsonl
```

```
/var/log/auth.log : 3 ligne(s), 2 événement(s), 1 ignorée(s)

Période : du 2026-12-28 09:00:00 au 2026-12-28 09:00:09 (UTC)
        1  connexions refusées
        1  connexions réussies
Adresses les plus actives :
        1  203.0.113.7
        1  198.51.100.2
```

| Option | Rôle |
|---|---|
| `--json` | écrit les événements en JSON sur la sortie standard, et le résumé sur la sortie d'erreur |
| `--year 2025` | année des dernières lignes, si le log n'en contient pas |
| `--utc-offset=-05:00` | fuseau du serveur, si le log n'en contient pas |

Le code de sortie est 2 si un fichier n'a pas pu être lu ; les autres fichiers sont quand même analysés.

## Formats reconnus

| Source | Événements |
|---|---|
| Serveur SSH (`auth.log`, `secure`) | connexions refusées, connexions réussies, comptes inexistants |

## Comment ça marche

- **Un événement normalisé** pour toutes les sources : date en UTC, adresse IP, action, utilisateur. Les règles de détection n'auront pas à connaître le format d'origine.
- **Le nom d'utilisateur est choisi par l'attaquant.** Il peut contenir des espaces et imiter la fin d'une ligne, par exemple `root from 198.51.100.9 port 22 ssh2`, pour faire accuser une autre adresse. L'adresse retenue est toujours la dernière de la ligne, celle que `sshd` a écrite lui-même.
- **L'année manque dans les logs syslog classiques** (`Dec 28 10:00:00`). On prend la plus récente qui ne place pas la ligne après la date du fichier : lu en janvier, un log de décembre reste dans la bonne année. Les dates ISO 8601 des systèmes récents sont lues telles quelles.
- **Les lignes regroupées sont comptées en entier** : `message repeated 5 times` vaut cinq tentatives.
- **Une adresse, une seule forme** : `::ffff:203.0.113.7` devient `203.0.113.7`, sinon un même attaquant compterait pour deux.
- **Lecture ligne par ligne** : un log de plusieurs Go ne remplit pas la mémoire. Une ligne de plus de 256 Ko n'est pas analysée, et le résumé le signale.
- Le texte venu des logs est affiché sans ses caractères de contrôle.

## Tests

```bash
python -m unittest discover -s tests -v
```

Les adresses des exemples et des tests viennent des plages réservées à la documentation (RFC 5737 et RFC 3849).

## Feuille de route

- [x] Lecture des logs SSH
- [ ] Lecture des logs Apache et Nginx, fichiers `.gz`
- [ ] Détection : brute-force SSH et password spraying
- [ ] Détection web : scans, injections SQL et XSS, outils d'attaque
- [ ] Règles configurables, gravité, MITRE ATT&CK, corrélation SSH et web
- [ ] Alertes en base SQLite, export, suivi en temps réel
- [ ] Application Windows avec tableau de bord
- [ ] Version 1.0.0 avec un `.exe` Windows

## Licence

MIT
