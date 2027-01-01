"""Export des alertes enregistrées, en JSON ou en CSV."""

from __future__ import annotations

import csv
import io
import json
import os
import tempfile
from pathlib import Path

from .store import StoredAlert

HEADER = ("id", "severity", "rule", "source", "first", "last", "techniques", "details")
FORMATS = (".json", ".csv")


def csv_safe(text: str) -> str:
    """Empêche un tableur de lire une cellule comme une formule : le texte vient de l'attaquant, et
    « =HYPERLINK(...) » s'exécuterait à l'ouverture du fichier.

    Un Excel français coupe les cellules aux « ; » et non aux « , » : un « ;=... » au milieu du texte
    commencerait donc une nouvelle cellule. Ces séparateurs sont remplacés.
    """
    text = text.replace(";", ",").replace("\t", " ")
    return "'" + text if text.startswith(("=", "+", "-", "@", "\r", "\n")) else text


def export(alerts: list[StoredAlert], path: str | Path) -> None:
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".json":
        text = json.dumps([{"id": alert.id, **alert.data} for alert in alerts], indent=2, ensure_ascii=False)
        content = text.encode("utf-8") + b"\n"
    elif suffix == ".csv":
        output = io.StringIO()
        writer = csv.writer(output, quoting=csv.QUOTE_ALL)
        writer.writerow(HEADER)
        for alert in alerts:
            cells = (alert.severity, alert.rule, alert.source, alert.first, alert.last,
                     " ".join(alert.techniques), alert.details.replace("\n", " | "))
            writer.writerow([alert.id, *map(csv_safe, cells)])
        content = output.getvalue().encode("utf-8-sig")   # la marque aide Excel à lire les accents
    else:
        raise ValueError(f"format d'export inconnu : {path.name} (utilisez .json ou .csv)")
    # Écriture atomique : une coupure ne laisse pas un export à moitié écrit
    handle, temporary = tempfile.mkstemp(prefix=".minisiem-", dir=path.parent)
    try:
        with os.fdopen(handle, "wb") as file:
            file.write(content)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise
