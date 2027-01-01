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
# Résumé d'un ou plusieurs logs : le format de chacun est reconnu tout seul
minisiem parse /var/log/auth.log /var/log/nginx/access.log /var/log/nginx/access.log.2.gz

# Événements en JSON, un par ligne
minisiem parse --json /var/log/auth.log > evenements.jsonl
```

Exemple de résumé :

```
/var/log/auth.log : 3 ligne(s), 2 événement(s), 1 ignorée(s)

Période : du 2026-12-28 09:00:00 au 2026-12-28 09:00:09 (UTC)
        1  connexions refusées
        1  connexions réussies
Adresses les plus actives :
        1  203.0.113.7
        1  198.51.100.2
```

### Chercher des attaques

```bash
minisiem detect /var/log/auth.log /var/log/nginx/access.log
```

```
[CRITIQUE] Brute-force SSH depuis 203.0.113.7
  du 2026-12-29 02:00:00 au 2026-12-29 02:04:06 (UTC)
  42 échec(s) sur 3 compte(s) : root (30), admin (10), test (2)
  connexion réussie pendant l'attaque : root. Compte peut-être compromis, à vérifier.
  MITRE ATT&CK : T1078 Valid Accounts, T1110.001 Brute Force: Password Guessing

[CRITIQUE] Scan web depuis 198.51.100.9
  du 2026-12-30 09:12:00 au 2026-12-30 09:12:27 (UTC)
  28 requête(s) suspecte(s) : pages absentes (27), chemins sensibles (4)
  exemples, chemins sensibles : /.env  /.git/config  /wp-login.php  /phpmyadmin/
  exemples, pages absentes : /.git/config  /wp-login.php  /phpmyadmin/  /admin  /old
  fichier sensible donné par le serveur : /.env. À vérifier tout de suite.
  MITRE ATT&CK : T1552.001 Unsecured Credentials: Credentials In Files, T1595.003 Active Scanning: Wordlist Scanning

[ÉLEVÉE] Attaque web depuis 192.0.2.44
  du 2026-12-30 09:13:00 au 2026-12-30 09:13:05 (UTC)
  3 requête(s) suspecte(s) : injection SQL (1), XSS (1), remontée de dossiers (1)
  exemples, injection SQL : /produit?id=1%27%20UNION/**/SELECT%201,2--%20
  exemples, XSS : /recherche?q=%3Cscript%3Ex%3C/script%3E
  exemples, remontée de dossiers : /img?f=../../../../etc/passwd
  MITRE ATT&CK : T1189 Drive-by Compromise, T1190 Exploit Public-Facing Application

3 alerte(s)
```

Le code de sortie est 0 sans alerte, 1 avec au moins une alerte et 2 si un fichier est illisible : la commande s'utilise telle quelle dans un script.

**Connexions SSH.** Une alerte s'ouvre quand une même source, **en 10 minutes**, accumule 10 échecs **ou** vise 5 comptes différents. Son nom dépend de la technique :

| Alerte | Technique |
|---|---|
| Brute-force | beaucoup de mots de passe essayés sur peu de comptes |
| Password spraying | un ou deux mots de passe courants essayés sur beaucoup de comptes, pour ne bloquer aucun d'eux (3 essais par compte au plus, en moyenne) |
| Recherche de comptes | beaucoup de noms inexistants, sans essayer de mot de passe |

Elle devient **critique** si cette source réussit à se connecter pendant l'attaque.

**Requêtes web.** Une alerte s'ouvre quand une même source, en 10 minutes :

| Signe | Seuil |
|---|---|
| Pages absentes (404) | 20 pages différentes |
| Chemins sensibles : secrets (`/.env`, `/.git/config`, sauvegardes...) ou interfaces d'administration absentes du site (`/wp-login.php`, `/phpmyadmin/`...) | 3 chemins différents |
| Outil d'attaque reconnu à son nom (sqlmap, nikto, gobuster, nuclei...) | 1 requête |
| Injection SQL, XSS ou remontée de dossiers (`../../etc/passwd`) dans l'adresse, le referer ou le navigateur | 1 requête |
| Fichier de secrets **réellement donné** par le serveur (code 200) | 1 requête, alerte **critique** |

**Attaques combinées.** Quand une même source attaque le site **et** le serveur SSH à moins de 24 heures d'écart, ses alertes sont réunies en une seule, de gravité élevée au moins :

```
[CRITIQUE] Attaque combinée SSH et web depuis 198.51.100.9
  du 2026-12-31 09:00:00 au 2026-12-31 09:00:02 (UTC)
  - Scan web, à partir de 09:00:00
    3 requête(s) suspecte(s) : chemins sensibles (3), pages absentes (3)
    exemples, chemins sensibles : /.env  /.git/config  /backup.zip
    exemples, pages absentes : /.env  /.git/config  /backup.zip
  connexion SSH réussie après le début de l'attaque web : deploy. Compte peut-être compromis, à vérifier.
  MITRE ATT&CK : T1078 Valid Accounts, T1595.003 Active Scanning: Wordlist Scanning
```

C'est le cas le plus utile : l'attaquant se connecte du premier coup, avec un mot de passe trouvé ailleurs. Aucun échec SSH ne l'annonce, seule la comparaison des deux logs le montre.

### Régler la détection

```bash
minisiem rules > regles.json                      # réglages par défaut, à modifier
minisiem detect --rules regles.json /var/log/auth.log /var/log/nginx/access.log
```

| Réglage | Rôle |
|---|---|
| `window_minutes` | durée de la fenêtre d'observation (10) |
| `correlation_hours` | délai maximum entre une attaque web et une activité SSH de la même source (24) |
| `ssh.failures`, `ssh.accounts` | échecs (10) et comptes différents (5) avant une alerte |
| `web.not_found`, `web.sensitive_paths` | pages absentes (20) et chemins sensibles (3) différents avant une alerte |
| `severity` | gravité de chaque règle : `medium` ou `high` |
| `disabled` | règles à ne pas afficher, par exemple `["web_scan"]` |
| `trusted` | adresses ou réseaux à ignorer : supervision, scanner interne... |

Un réglage absent garde sa valeur par défaut. Un réglage inconnu ou incorrect arrête le programme : une faute de frappe ignorée en silence laisserait croire qu'une règle est active.

**Une attaque qui a abouti n'est jamais masquée** : une alerte critique reste affichée même si sa règle est désactivée. De même, une attaque qui atteint le seuil d'une autre règle, encore active, reste affichée : l'attaquant ne peut pas se cacher en donnant à son attaque la forme d'une règle désactivée. Le nombre d'alertes masquées et d'événements ignorés est toujours indiqué.

### Garder les alertes

```bash
minisiem detect --db alertes.db /var/log/auth.log /var/log/nginx/access.log   # enregistrer
minisiem alerts alertes.db --since 2027-01-01 --severity high                 # relire
minisiem alerts alertes.db --export alertes.csv                               # exporter (.csv ou .json)
```

Les alertes sont enregistrées dans une base **SQLite**, **sans doublon** : analyser deux fois le même log ne les recopie pas. Une alerte connue est mise à jour si l'attaque continue ou s'aggrave. Relancer l'analyse sur une partie des logs n'efface jamais ce que la base savait : si deux analyses se contredisent, les deux alertes sont gardées.

### Surveiller en temps réel

```bash
minisiem watch --db alertes.db /var/log/auth.log /var/log/nginx/access.log
```

Chaque alerte s'affiche dès qu'elle s'ouvre, puis de nouveau seulement si elle apporte un fait nouveau : gravité, compte compromis, fichier exposé... `-i` règle le temps entre deux lectures (2 secondes), `--new-only` ignore ce que les logs contiennent déjà, et Ctrl+C arrête.

- **La rotation des logs est suivie**, que le fichier soit renommé ou vidé sur place. Sous Linux et macOS, l'ancien fichier est encore lu un moment, car un serveur continue souvent d'y écrire.
- **Une erreur n'arrête pas la surveillance** : si un log devient illisible ou si la base est occupée, l'erreur est affichée et l'opération est retentée au tour suivant.
- **Le programme peut tourner des mois** : les attaques terminées depuis longtemps sont oubliées (elles restent dans la base).

### MITRE ATT&CK

Chaque alerte donne les techniques observées dans [MITRE ATT&CK](https://attack.mitre.org), le catalogue commun des techniques d'attaque :

| Observation | Technique |
|---|---|
| Brute-force SSH | T1110.001 Password Guessing |
| Password spraying SSH | T1110.003 Password Spraying |
| Recherche de comptes SSH | T1589 Gather Victim Identity Information |
| Connexion réussie pendant ou après l'attaque | T1078 Valid Accounts |
| Pages absentes, chemins sensibles | T1595.003 Wordlist Scanning |
| Outil d'attaque | T1595.002 Vulnerability Scanning |
| Injection SQL, remontée de dossiers | T1190 Exploit Public-Facing Application |
| XSS | T1189 Drive-by Compromise |
| Fichier de secrets donné par le serveur | T1552.001 Credentials In Files |

### Options

| Option | Rôle |
|---|---|
| `--json` | écrit les événements (`parse`) ou les alertes (`detect`, `watch`) en JSON sur la sortie standard, et le résumé sur la sortie d'erreur |
| `--db alertes.db` | enregistre les alertes (`detect` et `watch`) |
| `--rules regles.json` | réglages de la détection (`detect` et `watch`) |
| `--year 2025` | année des dernières lignes, si le log n'en contient pas |
| `--utc-offset=-05:00` | fuseau du serveur, si le log n'en contient pas |

Le code de sortie est 2 si un fichier n'a pas pu être lu ; les autres fichiers sont quand même analysés.

## Application

```bash
python -m minisiem.app
```

![Mini-SIEM : 16 alertes par gravité, leur chronologie, les sources les plus actives et le détail d'une attaque combinée SSH et web](docs/app.png)

Ajoutez un ou plusieurs logs, puis choisissez :

- **Analyser** : une lecture complète des logs, compressés ou non ;
- **Surveiller en direct** : les nouvelles lignes sont lues toutes les 2 secondes. Si une alerte s'ouvre pendant que la fenêtre est en arrière-plan, son titre l'indique.

Le tableau de bord montre les alertes par gravité, leur chronologie et les sources les plus actives. Un clic sur une source ne garde que ses alertes, un deuxième les montre toutes. En dessous, les alertes sont listées, les plus graves d'abord, avec le détail de celle qui est choisie. On peut les filtrer et les **exporter** en CSV ou en JSON. **Base...** garde les alertes dans une base SQLite, la même que celle de `detect --db`, et **Règles...** charge un fichier de règles.

L'application utilise Tkinter, fourni avec Python sous Windows. Sous Debian ou Ubuntu : `sudo apt install python3-tk`.

## Formats reconnus

| Source | Événements |
|---|---|
| Serveur SSH (`auth.log`, `secure`) | connexions refusées, connexions réussies, comptes inexistants |
| Apache et Nginx (`access.log`, formats *common*, *combined* et *vhost_combined*) | requêtes : méthode, chemin, code de réponse, taille, referer, navigateur |

Les fichiers compressés avec gzip sont lus directement, quelle que soit leur extension.

## Comment ça marche

- **Un événement normalisé** pour toutes les sources : date en UTC, adresse IP, action, utilisateur. Les règles de détection n'auront pas à connaître le format d'origine.
- **Le nom d'utilisateur est choisi par l'attaquant**, comme la méthode de connexion demandée. Il peut contenir des espaces et imiter la fin d'une ligne, par exemple `root from 198.51.100.9 port 22 ssh2`, pour faire accuser une autre adresse. L'adresse retenue est la dernière de la ligne, celle que `sshd` a écrite lui-même. Avec une clé, `sshd` ajoute après l'adresse l'identifiant du certificat, que l'attaquant choisit aussi : si le compte existe, la vraie adresse est alors la première ; s'il n'existe pas et que plusieurs adresses sont possibles, on ne tranche pas. L'événement est gardé avec une adresse vide et la liste des adresses possibles (`candidates`), et le résumé le signale : l'écarter permettrait à un attaquant de rendre ses tentatives invisibles.
- **Le navigateur et l'URL aussi.** Le serveur web échappe les guillemets qu'ils contiennent : un champ se termine au premier guillemet non échappé, et un faux navigateur ne peut pas décaler les champs suivants. Les séquences comme `\x22` sont ensuite décodées, pour que les règles voient ce que le client a vraiment envoyé.
- **Les requêtes mal formées sont gardées** : une sonde TLS envoyée sur le port 80 ou un scanner maladroit sont justement des indices.
- **L'année manque dans les logs syslog classiques** (`Dec 28 10:00:00`). On prend la plus récente qui ne place pas la ligne après la date du fichier : lu en janvier, un log de décembre reste dans la bonne année. Les dates ISO 8601 des systèmes récents sont lues telles quelles.
- **Les lignes regroupées sont comptées en entier** : `message repeated 5 times` vaut cinq tentatives.
- **Une adresse, une seule forme** : `::ffff:203.0.113.7` devient `203.0.113.7`, sinon un même attaquant compterait pour deux.
- **Lecture ligne par ligne** : un log de plusieurs Go ne remplit pas la mémoire. Une ligne de plus de 256 Ko n'est pas analysée, et le résumé le signale. Un fichier compressé incomplet est lu jusqu'à la coupure, puis signalé.
- **Une attaque, une alerte.** Un incident dure tant que la source continue, et se ferme après 10 minutes de calme : une attaque de trois heures ne donne pas des centaines d'alertes.
- **Seuls les essais de mot de passe comptent.** Un client SSH ordinaire présente toutes ses clés avant de demander un mot de passe : compter ces refus accuserait des utilisateurs normaux. Pour un compte inexistant, `sshd` écrit deux lignes par essai : une seule est comptée.
- **En IPv6, on compte par réseau /64.** Un simple abonné en reçoit un entier : changer d'adresse à chaque essai ne suffit pas à rester sous le seuil.
- **Un site WordPress n'est pas accusé d'en être un** : `/wp-login.php` n'est suspect que s'il n'existe pas sur le serveur.
- **Les chemins déguisés sont reconnus** : `//%2Eenv`, `/./.ENV` et `/%252eenv` sont lus comme `/.env`.
- **Les injections sont cherchées dans un texte simplifié** : décodé jusqu'à cinq fois, en minuscules, sans commentaires SQL. `UnIoN/**/SeLeCt` et `%2575nion%20select` sont lus comme `union select`. Les motifs demandent une vraie syntaxe d'attaque : chercher « rock and roll » ou « d'or » ne déclenche rien.
- **Une alerte ne recopie pas les secrets** : l'exemple ne montre que le paramètre qui contient l'attaque, pas les mots de passe ou les jetons des autres.
- **Une ligne construite pour bloquer l'analyse ne marche pas** : les répétitions des motifs sont bornées, et des tests mesurent le temps passé sur des lignes hostiles.
- **Un export CSV ne peut pas piéger un tableur** : un texte qui commence comme une formule (`=`, `+`, `@`...) est neutralisé, car il peut venir de l'attaquant.
- **Les lignes piégées comptent aussi**, regroupées sous une adresse inconnue.
- **L'attaquant ne peut pas saturer l'outil** : les échecs gardés par source, les noms de comptes retenus et les sources suivies sont limités.
- Le texte venu des logs est affiché sans ses caractères de contrôle.

## Limites

- Une attaque très lente (moins de 10 essais et de 5 comptes en 10 minutes) ou répartie sur beaucoup d'adresses passe sous le seuil.
- Une tentative d'injection n'est pas une injection réussie : le log ne permet pas de le savoir. Les données envoyées en POST n'y apparaissent pas non plus.
- Le nom de l'outil d'attaque est donné par l'attaquant, qui peut le changer. C'est un indice facile, pas une protection.
- Un site qui répond 200 à toutes les adresses, même inexistantes, donnera de fausses alertes critiques.
- Plusieurs personnes derrière une même adresse (réseau d'entreprise) sont comptées ensemble. Un administrateur qui teste son propre site puis se connecte en SSH déclenche donc une alerte combinée : son adresse peut être ajoutée à `trusted`.
- Un attaquant qui change d'adresse entre le web et SSH n'est pas relié.

- Sous Windows, les lignes écrites entre la dernière lecture et le renommage d'un log sont perdues pour `watch` : garder le fichier ouvert empêcherait le serveur de le renommer.

## Tests

```bash
python -m unittest discover -s tests -v
```

Les tests de la fenêtre pilotent la vraie application ; ils sont ignorés sans écran, donc sous Linux dans la CI.

Les adresses des exemples et des tests viennent des plages réservées à la documentation (RFC 5737 et RFC 3849).

## Feuille de route

- [x] Lecture des logs SSH
- [x] Lecture des logs Apache et Nginx, fichiers `.gz`
- [x] Détection du brute-force SSH
- [x] Détection du password spraying
- [x] Détection des scans web et des outils d'attaque
- [x] Détection des injections SQL, XSS et remontées de dossiers
- [x] Règles configurables, gravité, MITRE ATT&CK
- [x] Corrélation des attaques SSH et web
- [x] Alertes en base SQLite, export JSON et CSV
- [x] Suivi des logs en temps réel
- [x] Application de bureau avec tableau de bord et surveillance en direct
- [ ] Version 1.0.0 avec un `.exe` Windows

## Licence

MIT
