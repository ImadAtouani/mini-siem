"""Application de bureau (Tkinter) : python -m minisiem.app

On choisit des logs, on les analyse une fois ou on les surveille en direct. Le tableau de bord montre les
alertes par gravité, leur chronologie et les sources les plus actives, puis le détail de chacune. Les
alertes peuvent être gardées dans une base SQLite, la même que celle de la ligne de commande.
"""

from __future__ import annotations

import queue
import sys
import threading
import tkinter as tk
from datetime import datetime, timedelta
from pathlib import Path
from tkinter import filedialog, ttk

from . import __version__
from .analysis import analyze
from .dashboard import severities, timeline, top_sources
from .display import safe
from .engine import ORDER, Alert, Engine
from .export import export
from .follow import LogFollower, Monitor
from .reader import LogError
from .report import RULES, SEVERITIES, title
from .rules import Rules, RulesError
from .rules import load as load_rules
from .store import Store, StoredAlert, StoreError
from .tracker import CRITICAL, HIGH, MEDIUM

BACKGROUND, CARD, FIELD = "#0f172a", "#1e293b", "#334155"
TEXT, MUTED, ACCENT = "#f1f5f9", "#a3b1c6", "#0d9488"
RED, ORANGE, YELLOW, GREEN = "#f87171", "#fb923c", "#facc15", "#34d399"
COLORS = {CRITICAL: RED, HIGH: ORANGE, MEDIUM: YELLOW}
FONT = "Segoe UI" if sys.platform == "win32" else "TkDefaultFont"
ICON = Path(__file__).parent / "assets" / "icon.png"

WIDTH = 1040
MAX_ROWS = 1000       # lignes affichées ; l'export et les compteurs concernent toutes les alertes
POLL_MS = 100
WATCH_SECONDS = 2     # entre deux lectures des logs, pendant la surveillance
CHART_HEIGHT = 104
TILES = {CRITICAL: "critiques", HIGH: "élevées", MEDIUM: "moyennes"}
ALL = "Toutes les gravités"
FILTERS = {ALL: None, "Élevées et critiques": HIGH, "Critiques seulement": CRITICAL}
COLUMNS = (("severity", "Gravité", 85), ("rule", "Attaque", 205), ("source", "Source", 160),
           ("first", "Début (UTC)", 130))


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.scale = root.winfo_fpixels("1i") / 96
        self.events: queue.Queue[tuple] = queue.Queue()
        self.job_id = 0                     # change à chaque action : un résultat en retard est ignoré
        self.stop = threading.Event()
        self.busy = False
        self.watching = False
        self.unseen_alerts = 0
        self.logs: list[str] = []
        self.rules_path: str | None = None
        self.db_path: str | None = None     # None : les alertes restent en mémoire
        self.alerts: list[StoredAlert] = []
        self.visible: list[StoredAlert] = []

        self.logs_text = tk.StringVar(root)
        self.filter = tk.StringVar(root, value=ALL)
        self.search = tk.StringVar(root)

        self.clear_title()
        root.bind("<FocusIn>", lambda _event: self.clear_title())
        root.configure(bg=BACKGROUND, padx=self.px(22), pady=self.px(14))
        try:
            self.icon = tk.PhotoImage(file=ICON)  # garder une référence, sinon l'image disparaît
            root.iconphoto(True, self.icon)
        except tk.TclError:
            pass
        self._build()
        self.filter.trace_add("write", lambda *_: self.show_alerts())
        self.search.trace_add("write", lambda *_: self.show_alerts())
        self.say("Ajoutez des logs SSH (auth.log) ou web (access.log), même compressés, puis analysez-les.")
        self.show_alerts()
        self.refresh()

    def px(self, size: float) -> int:
        return round(size * self.scale)

    @property
    def small_screen(self) -> bool:
        # macOS annonce 72 dpi (échelle 0,75) mais les polices ne rétrécissent pas : seuil jamais réduit
        return self.root.winfo_screenheight() < 900 * max(self.scale, 1)

    # --- Construction de la fenêtre ---------------------------------------------------

    def _label(self, parent: tk.Misc, text: str = "", size: int = 10, color: str = TEXT, bold: bool = False,
               **options) -> tk.Label:
        return tk.Label(parent, text=text, bg=parent["bg"], fg=color, anchor="w", justify="left",
                        font=(FONT, size, "bold" if bold else "normal"), **options)

    def _button(self, parent: tk.Misc, text: str, command, color: str = FIELD, **options) -> tk.Button:
        return tk.Button(parent, text=text, command=command, bg=color, fg=TEXT, activebackground=FIELD,
                         activeforeground=TEXT, disabledforeground=MUTED, relief="flat", bd=0,
                         font=(FONT, 10, "bold"), cursor="hand2", padx=self.px(12), pady=self.px(5),
                         **options)

    def _entry(self, parent: tk.Misc, variable: tk.StringVar, **options) -> tk.Entry:
        return tk.Entry(parent, textvariable=variable, font=(FONT, 10), bg=FIELD, fg=TEXT,
                        insertbackground=TEXT, readonlybackground=FIELD, relief="flat", bd=self.px(5),
                        **options)

    def _build(self) -> None:
        head = tk.Frame(self.root, bg=BACKGROUND)
        head.pack(fill="x")
        self._label(head, "Mini-SIEM", size=18, bold=True).pack(side="left")
        self._label(head, "Repère les attaques dans les logs SSH et web", color=MUTED).pack(
            side="left", padx=(self.px(14), 0), pady=(self.px(8), 0))

        form = tk.Frame(self.root, bg=CARD, padx=self.px(14), pady=self.px(10))
        form.pack(fill="x", pady=(self.px(8), 0))
        line = tk.Frame(form, bg=CARD)
        line.pack(fill="x")
        self._label(line, "Logs").pack(side="left", padx=(0, self.px(10)))
        self.clear_button = self._button(line, "Vider", self.clear_logs)
        self.clear_button.pack(side="right", padx=(self.px(8), 0))
        self.add_button = self._button(line, "Ajouter...", self.choose_logs)
        self.add_button.pack(side="right", padx=(self.px(8), 0))
        self._entry(line, self.logs_text, state="readonly").pack(side="left", fill="x", expand=True)

        self.actions = tk.Frame(form, bg=CARD)
        self.actions.pack(fill="x", pady=(self.px(8), 0))
        self.analyze_button = self._button(self.actions, "Analyser", self.start_analysis, width=10)
        self.analyze_button.pack(side="left")
        self.watch_button = self._button(self.actions, "Surveiller en direct", self.toggle_watch, width=18)
        self.watch_button.pack(side="left", padx=(self.px(8), 0))
        self.export_button = self._button(self.actions, "Exporter...", self.choose_export)
        self.export_button.pack(side="right", padx=(self.px(8), 0))
        self.db_button = self._button(self.actions, "Base...", self.choose_db)
        self.db_button.pack(side="right", padx=(self.px(8), 0))
        self.rules_button = self._button(self.actions, "Règles...", self.choose_rules)
        self.rules_button.pack(side="right", padx=(self.px(8), 0))

        self.status = self._label(self.root, color=MUTED, wraplength=self.px(WIDTH))
        self.status.pack(fill="x", pady=(self.px(8), 0))
        self._build_dashboard()
        self._build_style()
        self._build_alerts()

    def _build_dashboard(self) -> None:
        board = tk.Frame(self.root, bg=BACKGROUND)
        board.pack(fill="x", pady=(self.px(8), 0))

        tiles = tk.Frame(board, bg=CARD, padx=self.px(14), pady=self.px(8))
        tiles.pack(side="left", fill="y")
        self._label(tiles, "ALERTES", size=9, color=MUTED, bold=True).grid(row=0, column=0, columnspan=2,
                                                                           sticky="w")
        self.tiles: dict[str, tk.Label] = {}
        for row, (severity, name) in enumerate(TILES.items(), start=1):
            number = self._label(tiles, "0", size=15, color=COLORS[severity], bold=True, width=4)
            number.configure(anchor="e")
            number.grid(row=row, column=0, sticky="e")
            self._label(tiles, name).grid(row=row, column=1, sticky="w", padx=(self.px(8), 0))
            self.tiles[severity] = number

        # Les barres sont redessinées à chaque changement de taille
        self.charts = []
        for heading, width, draw in (("CHRONOLOGIE (UTC)", 470, self.draw_timeline),
                                     ("SOURCES LES PLUS ACTIVES, EN TENTATIVES", 330, self.draw_sources)):
            card = tk.Frame(board, bg=CARD, padx=self.px(14), pady=self.px(8))
            card.pack(side="left", fill="both", expand=True, padx=(self.px(10), 0))
            self._label(card, heading, size=9, color=MUTED, bold=True).pack(fill="x")
            canvas = tk.Canvas(card, width=self.px(width) - 2 * self.px(14), height=self.px(CHART_HEIGHT),
                               bg=CARD, highlightthickness=0)
            canvas.pack(fill="both", expand=True)
            canvas.bind("<Configure>", lambda _event, draw=draw: draw())
            self.charts.append(canvas)
        self.timeline_chart, self.sources_chart = self.charts
        self.sources_chart.configure(cursor="hand2")

    def _build_style(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")  # le seul thème intégré qui accepte des couleurs personnalisées
        style.configure("Alerts.Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                        rowheight=self.px(23), borderwidth=0, font=(FONT, 10))
        style.configure("Alerts.Treeview.Heading", background=FIELD, foreground=TEXT, relief="flat",
                        font=(FONT, 9, "bold"), padding=(self.px(6), self.px(3)))
        style.layout("Alerts.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.map("Alerts.Treeview", background=[("selected", FIELD)])
        style.map("Alerts.Treeview.Heading", background=[("active", FIELD)])
        style.configure("Alerts.Vertical.TScrollbar", background=FIELD, troughcolor=CARD, borderwidth=0,
                        bordercolor=CARD, lightcolor=FIELD, darkcolor=FIELD, arrowcolor=MUTED)
        style.map("Alerts.Vertical.TScrollbar", background=[("disabled", CARD), ("active", MUTED)],
                  arrowcolor=[("disabled", CARD)])

    def _build_alerts(self) -> None:
        bar = tk.Frame(self.root, bg=BACKGROUND)
        bar.pack(fill="x", pady=(self.px(10), self.px(5)))
        self.count = self._label(bar, size=11, bold=True)
        self.count.pack(side="left")
        self._entry(bar, self.search, width=20).pack(side="right")
        self._label(bar, "Source", color=MUTED).pack(side="right", padx=(self.px(14), self.px(6)))
        menu = tk.OptionMenu(bar, self.filter, *FILTERS)
        menu.configure(bg=FIELD, fg=TEXT, activebackground=FIELD, activeforeground=TEXT, relief="flat", bd=0,
                       highlightthickness=0, font=(FONT, 10), cursor="hand2")
        menu["menu"].configure(bg=CARD, fg=TEXT, activebackground=ACCENT, font=(FONT, 10))
        menu.pack(side="right")

        body = tk.Frame(self.root, bg=BACKGROUND)
        body.pack(fill="both", expand=True)
        table = tk.Frame(body, bg=CARD)
        table.pack(side="left", fill="both")
        self.tree = ttk.Treeview(table, columns=[column[0] for column in COLUMNS], show="headings",
                                 height=10 if self.small_screen else 16, style="Alerts.Treeview",
                                 selectmode="browse")
        for key, heading, width in COLUMNS:
            self.tree.heading(key, text=heading, anchor="w")
            self.tree.column(key, width=self.px(width), anchor="w", stretch=key == "rule")
        for severity, color in COLORS.items():
            self.tree.tag_configure(severity, foreground=color)
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview,
                               style="Alerts.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", lambda _event: self.show_detail())

        # Zone de texte plutôt qu'une étiquette : on peut y faire défiler et copier le détail
        self.detail = tk.Text(body, bg=CARD, fg=TEXT, font=(FONT, 10), relief="flat", bd=0, wrap="word",
                              width=1, height=1, padx=self.px(14), pady=self.px(10), state="disabled",
                              selectbackground=ACCENT, highlightthickness=0, cursor="arrow")
        self.detail.tag_configure("title", font=(FONT, 11, "bold"))
        self.detail.pack(side="left", fill="both", expand=True, padx=(self.px(10), 0))
        for severity, color in COLORS.items():
            self.detail.tag_configure(severity, foreground=color)

    # --- État de l'interface ----------------------------------------------------------

    def say(self, text: str, color: str = MUTED) -> None:
        self.status.configure(text=text, fg=color)

    def refresh(self) -> None:
        idle = not self.busy
        for button in (self.add_button, self.rules_button, self.db_button):
            button.configure(state="normal" if idle else "disabled")
        self.clear_button.configure(state="normal" if idle and self.logs else "disabled")
        self.export_button.configure(state="normal" if idle and self.visible else "disabled")
        for button, name, active, other in (
                (self.analyze_button, "Analyser", self.busy and not self.watching, self.watching),
                (self.watch_button, "Surveiller en direct", self.watching, self.busy and not self.watching)):
            usable = bool(self.logs) and not other
            button.configure(state="normal" if usable else "disabled", text="Arrêter" if active else name,
                             bg=RED if active else ACCENT if usable else FIELD)
        names = ", ".join(Path(log).name for log in self.logs)
        self.logs_text.set(f"{len(self.logs)} log(s) : {safe(names)}" if self.logs else "Aucun log choisi")
        self.rules_button.configure(
            text=f"Règles : {_short(self.rules_path)}" if self.rules_path else "Règles...")
        self.db_button.configure(text=f"Base : {_short(self.db_path)}" if self.db_path else "Base...")

    def show_alerts(self) -> None:
        """Applique les filtres, puis met à jour tout ce qui dépend des alertes."""
        minimum = FILTERS[self.filter.get()]
        levels = ORDER[:ORDER.index(minimum) + 1] if minimum else ORDER
        wanted = self.search.get().strip().lower()
        self.visible = [alert for alert in self.alerts
                        if alert.severity in levels and wanted in alert.source.lower()]
        selected = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for alert in self.visible[:MAX_ROWS]:
            self.tree.insert("", "end", iid=str(alert.id), tags=(alert.severity,), values=(
                SEVERITIES[alert.severity].capitalize(), RULES[alert.rule], safe(alert.source) or "inconnue",
                alert.first[:16].replace("T", " ")))
        text = f"{len(self.visible)} alerte(s)"
        if len(self.visible) < len(self.alerts):
            text += f" sur {len(self.alerts)}"
        if len(self.visible) > MAX_ROWS:
            text += f", les {MAX_ROWS} premières affichées"
        self.count.configure(text=text)
        for severity, number in severities(self.visible).items():
            self.tiles[severity].configure(text=str(number))
        self.draw_timeline()
        self.draw_sources()
        # Garde la sélection, sinon montre la première alerte
        rows = self.tree.get_children()
        keep = selected[0] if selected and selected[0] in rows else rows[0] if rows else None
        if keep:
            self.tree.selection_set(keep)
        self.show_detail()
        self.export_button.configure(state="normal" if self.visible and not self.busy else "disabled")

    def draw_timeline(self) -> None:
        canvas = self.timeline_chart
        canvas.delete("all")
        width, height = self._size(canvas)
        bars, step = timeline(self.visible)
        if not bars:
            self._empty_chart(canvas, "Aucune alerte")
            return
        small = (FONT, 8)
        top, bottom = self.px(14), height - self.px(16)
        highest = max(bar.total for bar in bars)
        slot = min(width / len(bars), self.px(60))
        gap = max(1, self.px(2))
        for index, bar in enumerate(bars):
            left, y = index * slot, bottom
            for severity in reversed(ORDER):   # la plus grave en haut de la barre
                if count := bar.counts[severity]:
                    size = (bottom - top) * count / highest
                    canvas.create_rectangle(left + gap, y - size, left + slot - gap, y, width=0,
                                            fill=COLORS[severity])
                    y -= size
            if bar.total == highest:
                canvas.create_text(left + slot / 2, y - self.px(6), text=str(bar.total), fill=TEXT,
                                   font=small)
        canvas.create_line(0, bottom, slot * len(bars), bottom, fill=FIELD)
        days = step >= timedelta(days=1)
        form = "%d/%m/%Y" if days else "%d/%m %H:%M"
        canvas.create_text(0, height, anchor="sw", text=bars[0].start.strftime(form), fill=MUTED, font=small)
        canvas.create_text(width, height, anchor="se", fill=MUTED, font=small,
                           text=f"une barre = {_duration(step)}")
        if len(bars) > 1 and slot * len(bars) > self.px(300):
            canvas.create_text(slot * len(bars) / 2, height, anchor="s", fill=MUTED, font=small,
                               text=bars[len(bars) // 2].start.strftime(form))

    def draw_sources(self) -> None:
        """Un clic sur une source ne montre plus que ses alertes ; un deuxième les montre toutes."""
        canvas = self.sources_chart
        canvas.delete("all")
        width, height = self._size(canvas)
        sources = top_sources(self.visible)
        if not sources:
            self._empty_chart(canvas, "Aucune source")
            return
        line = height / 5
        highest = max(count for _, count, _ in sources) or 1
        names = self.px(140)
        for index, (source, count, severity) in enumerate(sources):
            middle, tag = line * (index + 0.5), f"source{index}"
            canvas.create_rectangle(0, line * index, width, line * (index + 1), width=0, fill=CARD, tags=tag)
            name = safe(source) or "inconnue"
            canvas.create_text(0, middle, anchor="w", text=name if len(name) <= 20 else name[:19] + "…",
                               fill=TEXT, font=(FONT, 9), tags=tag)
            length = max(self.px(2), (width - names - self.px(46)) * count / highest)
            canvas.create_rectangle(names, middle - self.px(5), names + length, middle + self.px(5), width=0,
                                    fill=COLORS[severity], tags=tag)
            canvas.create_text(names + length + self.px(6), middle, anchor="w", text=str(count), fill=MUTED,
                               font=(FONT, 9), tags=tag)
            if source:
                canvas.tag_bind(tag, "<Button-1>", lambda _event, source=source: self.toggle_source(source))

    def toggle_source(self, source: str) -> None:
        self.search.set("" if self.search.get() == source else source)

    def _size(self, canvas: tk.Canvas) -> tuple[int, int]:
        # Avant le premier affichage, la taille réelle vaut 1 : on prend la taille demandée
        return max(canvas.winfo_width(), canvas.winfo_reqwidth()), max(canvas.winfo_height(),
                                                                       canvas.winfo_reqheight())

    def _empty_chart(self, canvas: tk.Canvas, text: str) -> None:
        width, height = self._size(canvas)
        canvas.create_text(width / 2, height / 2, text=text, fill=MUTED, font=(FONT, 10))

    def clear_title(self) -> None:
        self.unseen_alerts = 0
        self.root.title(f"Mini-SIEM {__version__}")

    def show_detail(self) -> None:
        selected = self.tree.selection()
        alert = next((a for a in self.visible if selected and str(a.id) == selected[0]), None)
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if alert:
            self.detail.insert("end", title(alert.severity, alert.rule, alert.source) + "\n",
                               ("title", alert.severity))
            self.detail.insert("end", "\n" + "\n".join(safe(line) for line in alert.details.split("\n")))
        else:
            self.detail.insert("end", "Le détail de l'alerte choisie s'affichera ici.")
        self.detail.configure(state="disabled")

    # --- Actions ----------------------------------------------------------------------

    def choose_logs(self) -> None:
        self.add_logs(filedialog.askopenfilenames(parent=self.root, title="Logs à analyser"))

    def add_logs(self, paths) -> None:
        self.logs += [str(path) for path in paths if str(path) not in self.logs]
        self.refresh()

    def clear_logs(self) -> None:
        self.logs = []
        self.refresh()

    def choose_rules(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root, title="Fichier de règles (Annuler : règles par défaut)",
            filetypes=[("Règles JSON", "*.json")])
        self.set_rules(path or None)

    def set_rules(self, path: str | None) -> None:
        try:
            if path:
                load_rules(path)   # vérifié tout de suite, puis relu à chaque analyse
        except RulesError as exc:
            self.say(f"Règles refusées : {safe(str(exc))}", RED)
            return
        self.rules_path = path
        self.say("Règles chargées : elles serviront à la prochaine analyse." if path
                 else "Règles par défaut.")
        self.refresh()

    def choose_db(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.root, title="Base d'alertes, existante ou nouvelle (Annuler : en mémoire)",
            defaultextension=".db", filetypes=[("Base SQLite", "*.db")], confirmoverwrite=False)
        self.set_db(path or None)

    def set_db(self, path: str | None) -> None:
        self.db_path = path
        if path and Path(path).exists():
            self.start(run_open, path)
        else:
            self.say("Les prochaines alertes seront enregistrées dans cette base." if path
                     else "Les alertes resteront en mémoire, jusqu'à la fermeture de la fenêtre.")
            self.refresh()

    def choose_export(self) -> None:
        path = filedialog.asksaveasfilename(parent=self.root, title="Exporter les alertes affichées",
                                            defaultextension=".csv", initialfile="alertes.csv",
                                            filetypes=[("CSV (Excel)", "*.csv"), ("JSON", "*.json")])
        if path:
            self.export_to(path)

    def export_to(self, path: str | Path) -> None:
        try:
            export(self.visible, path)
        except (OSError, ValueError) as exc:
            self.say(f"Export impossible : {safe(str(exc))}", RED)
            return
        self.say(f"{len(self.visible)} alerte(s) exportée(s) dans {safe(Path(path).name)}.", GREEN)

    def start_analysis(self) -> None:
        if self.busy:
            self.stop.set()
            self.analyze_button.configure(state="disabled", bg=FIELD)
            self.say("Arrêt de l'analyse...")
            return
        self.say("Analyse en cours...")
        self.start(run_analysis, tuple(self.logs), self.rules_path, self.db_path)

    def toggle_watch(self) -> None:
        if self.watching:
            self.stop.set()
            self.watch_button.configure(state="disabled", bg=FIELD)
            self.say("Arrêt de la surveillance...")
            return
        self.watching = True
        self.say("Démarrage de la surveillance...")
        self.start(run_watch, tuple(self.logs), self.rules_path, self.db_path)

    def start(self, target, *args) -> None:
        """Lance `target(file, numéro, arrêt, *args)` dans un thread.

        Le thread ne reçoit que des données simples, jamais la fenêtre : si un thread gardait la dernière
        référence à des objets Tkinter, ils seraient détruits hors du thread principal (plantage sous macOS).
        """
        self.job_id += 1
        self.busy = True
        self.stop = threading.Event()
        self.refresh()
        threading.Thread(target=target, args=(self.events, self.job_id, self.stop, *args),
                         daemon=True).start()
        self.root.after(POLL_MS, self._poll, self.job_id)

    def _poll(self, job_id: int) -> None:
        if job_id != self.job_id:
            return
        while True:
            try:
                event_id, kind, *data = self.events.get_nowait()
            except queue.Empty:
                break
            if event_id == job_id and self.handle(kind, data):
                self.busy = self.watching = False
                self.refresh()
                return
        self.root.after(POLL_MS, self._poll, job_id)

    def handle(self, kind: str, data: list) -> bool:
        """Traite un message du thread ; renvoie True quand l'action est terminée."""
        if kind == "progress":
            self.say(data[0])
            return False
        if kind == "alerts":
            # Les plus graves d'abord ; à gravité égale, l'ordre de la base : les plus récentes
            self.alerts = sorted(data[0], key=lambda alert: ORDER.index(alert.severity))
            self.show_alerts()
            return False
        if kind == "watching":
            text, failed = data
            self.say(safe(text), RED if failed else GREEN)
            return False
        if kind == "new":   # alertes ouvertes ou aggravées pendant la surveillance
            if self.root.focus_get() is None:   # fenêtre en arrière-plan : on attire l'attention
                self.unseen_alerts += data[0]
                self.root.title(f"({self.unseen_alerts}) Mini-SIEM - alerte")
                self.root.bell()
            return False
        text, failed = data   # "done"
        self.say(safe(text), RED if failed else GREEN)
        return True


def _duration(step: timedelta) -> str:
    if step >= timedelta(days=1):
        return f"{step.days} jour(s)"
    minutes = step // timedelta(minutes=1)
    return f"{minutes // 60} h" if minutes >= 60 else f"{minutes} min"


def _short(path: str | None) -> str:
    name = safe(Path(path or "").name)
    return name if len(name) <= 22 else name[:20] + "..."


# --- Threads ------------------------------------------------------------------------------
# Tkinter n'est pas prévu pour plusieurs threads : les résultats passent par la file `events`,
# lue par la fenêtre dans le thread principal. Chaque message porte le numéro de l'action.

def run_open(events: queue.Queue, job_id: int, _stop: threading.Event, db_path: str) -> None:
    try:
        with Store(db_path, create=False) as store:
            events.put((job_id, "alerts", store.alerts()))
        events.put((job_id, "done", "Base ouverte : les prochaines alertes s'y ajouteront.", False))
    except Exception as exc:   # toute erreur doit revenir à l'écran
        events.put((job_id, "done", f"Base refusée : {exc}", True))


def run_analysis(events: queue.Queue, job_id: int, stop: threading.Event, logs: tuple[str, ...],
                 rules_path: str | None, db_path: str | None) -> None:
    errors: list[str] = []
    try:
        engine = Engine(load_rules(rules_path) if rules_path else Rules())
        stats = analyze(logs, engine, errors.append, stop=stop, on_progress=lambda count: events.put(
            (job_id, "progress", f"Analyse en cours : {count} événements lus...")))
        with Store(db_path) as store:
            store.save(engine.alerts)
            events.put((job_id, "alerts", store.alerts()))
    except (RulesError, StoreError) as exc:
        events.put((job_id, "done", f"Analyse impossible : {exc}", True))
        return
    except Exception as exc:
        events.put((job_id, "done", f"Erreur inattendue : {exc}", True))
        return
    lines, found = sum(stat.lines for stat in stats), sum(stat.events for stat in stats)
    text = f"{lines} ligne(s) lue(s), {found} événement(s) reconnu(s)."
    if engine.hidden:
        text += f" {engine.hidden} alerte(s) masquée(s) par les règles."
    if engine.trusted_events:
        text += f" {engine.trusted_events} événement(s) ignoré(s), de sources de confiance."
    if stop.is_set():
        text = f"Analyse arrêtée avant la fin : {text}"
    if errors:
        text += " Erreur : " + " ; ".join(errors)
    elif lines and not found:
        text += " Ce format de log n'est pas reconnu."
    events.put((job_id, "done", text, bool(errors) or stop.is_set() or bool(lines and not found)))


def run_watch(events: queue.Queue, job_id: int, stop: threading.Event, logs: tuple[str, ...],
              rules_path: str | None, db_path: str | None) -> None:
    """Surveillance jusqu'à `stop`. Les alertes passent par une base, même en mémoire : le moniteur oublie
    les attaques terminées depuis longtemps, pas la base."""
    new: list[Alert] = []
    errors: list[str] = []
    followers: list[LogFollower] = []
    try:
        engine = Engine(load_rules(rules_path) if rules_path else Rules())
        for path in logs:
            followers.append(LogFollower(path))
        with Store(db_path) as store:
            monitor = Monitor(followers, engine, new.append, errors.append, store)
            first = True
            while True:
                if monitor.step() or first:
                    events.put((job_id, "alerts", store.alerts()))
                if new and not first:   # au démarrage, ce sont des attaques passées
                    events.put((job_id, "new", len(new)))
                lines = sum(follower.stats.lines for follower in followers)
                text = (f"Surveillance en cours : {lines} ligne(s) lue(s), dernière lecture à "
                        f"{datetime.now():%H:%M:%S}.")
                current = monitor.errors
                events.put((job_id, "watching", text + "".join(f" Erreur : {error}" for error in current),
                            bool(current)))
                new.clear()
                errors.clear()
                first = False
                if stop.wait(WATCH_SECONDS):
                    break
        events.put((job_id, "done", "Surveillance arrêtée.", False))
    except (RulesError, LogError, StoreError) as exc:
        events.put((job_id, "done", f"Surveillance impossible : {exc}", True))
    except Exception as exc:   # toute erreur doit revenir à l'écran
        events.put((job_id, "done", f"Erreur inattendue : {exc}", True))
    finally:
        for follower in followers:
            follower.close()


def main() -> None:
    if sys.platform == "win32":  # sans cela, la fenêtre est floue sur un écran à plus de 100 %
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    root = tk.Tk()
    app = App(root)
    root.update_idletasks()
    width, height = app.px(WIDTH + 44), root.winfo_reqheight()
    root.minsize(width, height)
    # Centrée dans la zone utile (sans la barre des tâches), barre de titre comprise
    area_width, area_height = root.wm_maxsize()
    root.geometry(f"{width}x{height}+{max(0, (area_width - width) // 2)}"
                  f"+{max(0, (area_height - height) // 2 - 20)}")
    root.mainloop()


if __name__ == "__main__":
    main()
