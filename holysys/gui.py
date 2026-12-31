import concurrent.futures, datetime, json, os, shutil, sys, tempfile, threading
from PySide6.QtCore import QObject, QSettings, QSortFilterProxyModel, Qt, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices, QFont, QIcon, QPainter, QPixmap, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QButtonGroup, QComboBox, QDialog, QFileDialog, QFormLayout,
    QFrame, QGridLayout, QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLineEdit, QListWidget, QMainWindow, QMessageBox, QPlainTextEdit, QProgressBar,
    QPushButton, QScrollArea, QSplitter, QStackedWidget, QTableView, QVBoxLayout, QWidget)
import bios, cover, db, deep, evidence, fetch, full, fuzz, i18n, lists, needs, programs, report, scanner, severity, similar, unpack, vmsetup, vulndb
from i18n import t

DARK = dict(bg="#17191c", side="#1e2125", card="#24282d", line="#343a41", text="#e8eaed", muted="#a0a7b0",
            acc="#8ab4f8", on="#10213d", sel="#2a3a55", red="#f2938c", amber="#f0c36d")
LIGHT = dict(bg="#ffffff", side="#f6f7f8", card="#f0f2f4", line="#dde1e5", text="#1b1f24", muted="#59616b",
             acc="#1f5fbf", on="#ffffff", sel="#dce8f8", red="#b3261e", amber="#805300")
QSS = """
* {{ font-family:'Segoe UI'; font-size:10pt; color:{text}; }}
QMainWindow,QWidget#page,QScrollArea,QScrollArea>QWidget>QWidget {{ background:{bg}; }}
QLabel {{ background:transparent; }}
QWidget#side {{ background:{side}; border-right:1px solid {line}; }}
QLabel#brand {{ font-size:14pt; font-weight:600; padding:8px 10px 16px; }}
QLabel#h1 {{ font-size:17pt; font-weight:600; }} QLabel#num {{ font-size:14pt; font-weight:600; }}
QLabel#muted {{ color:{muted}; }} QLabel#warn {{ color:{amber}; }}
QFrame#card {{ background:{card}; border-radius:8px; }}
QPushButton {{ background:transparent; border:1px solid {line}; border-radius:6px; padding:7px 14px; }}
QPushButton:hover {{ background:{card}; }} QPushButton:focus {{ border-color:{acc}; }}
QPushButton:disabled {{ color:{muted}; }}
QPushButton#main {{ background:{acc}; color:{on}; border-color:{acc}; font-weight:600; }}
QPushButton#help {{ border-radius:14px; padding:0; color:{muted}; }}
QPushButton#nav {{ border:0; text-align:left; padding:10px 12px; }}
QPushButton#nav:checked {{ background:{sel}; color:{acc}; }}
QLineEdit,QPlainTextEdit,QComboBox,QListWidget {{ background:{side}; border:1px solid {line}; border-radius:6px; padding:5px 8px; selection-background-color:{acc}; selection-color:{on}; }}
QListWidget::item {{ padding:6px 4px; border-radius:4px; }} QListWidget::item:selected {{ background:{sel}; color:{text}; }}
QLineEdit:focus,QPlainTextEdit:focus {{ border-color:{acc}; }}
QComboBox QAbstractItemView {{ background:{side}; selection-background-color:{sel}; }}
QTableView {{ background:{bg}; alternate-background-color:{side}; border:1px solid {line}; border-radius:6px; selection-background-color:{sel}; selection-color:{text}; }}
QHeaderView::section {{ background:{side}; color:{muted}; border:0; border-bottom:1px solid {line}; padding:7px; }}
QProgressBar {{ background:{card}; border:0; border-radius:3px; max-height:6px; }}
QProgressBar::chunk {{ background:{acc}; border-radius:3px; }}
QScrollBar:vertical {{ background:transparent; width:10px; margin:0; }}
QScrollBar:horizontal {{ background:transparent; height:10px; margin:0; }}
QScrollBar::handle {{ background:{line}; border-radius:4px; margin:1px; min-height:24px; min-width:24px; }}
QScrollBar::add-line,QScrollBar::sub-line {{ width:0; height:0; }}
QScrollBar::add-page,QScrollBar::sub-page {{ background:transparent; }}
QSplitter::handle {{ background:{bg}; }} QDialog,QMessageBox {{ background:{bg}; }}
"""


class Bus(QObject):
    progress = Signal(int, int, str)
    done = Signal(object)
    updated = Signal(object)
    failed = Signal(str)
    status = Signal(str)
    checked = Signal(object)
    bios = Signal(object)
    tool = Signal(str, str)
    cves = Signal(object)
    programs = Signal(object)
    offers = Signal(object)


def glyph(char, color):
    pm = QPixmap(40, 40)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    f = QFont("Segoe Fluent Icons")
    f.setFamilies(["Segoe Fluent Icons", "Segoe MDL2 Assets"])
    f.setPixelSize(32)
    p.setFont(f)
    p.setPen(QColor(color))
    p.drawText(pm.rect(), Qt.AlignCenter, char)
    p.end()
    return QIcon(pm)


def label(text, name="", wrap=False):
    w = QLabel(t(text))
    w.setObjectName(name)
    w.setWordWrap(wrap)
    w.setTextFormat(Qt.PlainText)
    return w


def button(text, slot, name=""):
    w = QPushButton(t(text))
    w.setObjectName(name)
    w.clicked.connect(lambda *_: slot())
    return w


HELP = {
    "scan": ("Was macht der Scan?", "Holy.sys liest alle Treiberdateien auf deinem PC. Es verändert und startet dabei nichts. "
             "Treiber sind kleine Programme mit besonders vielen Rechten. Ein Fehler darin kann den ganzen PC gefährden."),
    "check": ("Was macht die Vollprüfung?", "1. Das Programm Ghidra liest den Code des Treibers.\n2. Eine abgeschottete Test-VM (ein Windows im Windows, ohne Netzwerk) "
              "schickt dem Treiber tausende Anfragen.\n3. Stürzt die VM ab, wird der Absturz mehrfach wiederholt und mit Gegenproben geprüft.\n\nDein eigenes Windows bleibt unberührt."),
    "programs": ("Was wird bei Programmen geprüft?", "1. Gibt es für genau deine Version bekannte Schwachstellen?\n2. Darf ein normaler Benutzer Dateien verändern, die mit vollen Rechten laufen?\n3. Haben Dienste unsaubere Pfade?\n\n"
                 "Verglichen wird nur auf deinem PC. Deine Programmliste wird nirgends hingeschickt. Unbekannte Fehler in Programmen kann Holy.sys bisher nur bei Punkt 2 und 3 finden."),
    "severity": ("Was bedeutet die Schwere?", "Der CVSS-Wert von 0 bis 10 ist der weltweite Standard für die Schwere von Schwachstellen. Holy.sys bewertet nur, was es selbst nachgewiesen hat. "
                 "Der Hersteller kann anders einstufen. Ob und wie viel Belohnung es gibt, entscheidet allein das jeweilige Programm."),
    "report": ("Wie melde ich richtig?", "1. Prüfe den Fehler mit der neuesten Treiberversion.\n2. Schau nach, ob er schon bekannt ist.\n3. Schicke Bericht und Beweispaket nur an den Hersteller.\n"
               "4. Warte üblicherweise 90 Tage, bevor du etwas veröffentlichst. Wer vorher postet, gefährdet andere und verliert oft die Belohnung.\n\nHoly.sys verschickt nichts. Funde bleiben auf deinem PC."),
    "tools": ("Was sind die Werkzeuge?", "Zusatzfunktionen für später. Für eine normale Prüfung brauchst du sie nicht.\n\nGründlichkeit „Lang“: Holy.sys merkt sich Anfragen, die neuen Code im Treiber erreichen, und arbeitet sich damit tiefer hinein. Gut für die Nacht."),
}
MEANING = {  # verdict: what does it mean?, what do I do now?
    "Fehler bestätigt": ("Der Treiber hat einen echten Fehler. Er ließ sich in der Test-VM mehrfach auslösen.", "Nichts veröffentlichen. Neueste Version prüfen, dann den Hersteller informieren."),
    "Starker Hinweis": ("Wahrscheinlich steckt hier ein Fehler, der Beweis ist aber noch nicht vollständig.", "Vollprüfung mit „Lang“ wiederholen. Noch nichts melden."),
    "Hinweis im Code": ("Im Code fällt eine Stelle auf, ein Fehler trat aber nicht auf.", "Das ist kein Beweis. Bei Interesse mit „Lang“ wiederholen."),
    "Unvollständig": ("Der Test konnte nicht genug prüfen.", "Später wiederholen. Daraus lässt sich nichts schließen."),
    "Nichts gefunden": ("Der Treiber hat den Test überstanden.", "Nichts zu tun. Eine Garantie ist das nicht."),
    "Nicht testbar": ("Dieser Treiber lässt sich so nicht testen, zum Beispiel weil er echte Hardware braucht.", "Nichts zu tun. Das sagt nichts über seine Sicherheit aus."),
}


class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Holy.sys")
        self.resize(1180, 800)
        self.settings = QSettings("Holy.sys", "Holy.sys")
        self.results, self.current, self.busy = [], None, False
        self.bus = Bus()
        self.bus.progress.connect(self.on_progress)
        self.bus.done.connect(self.on_done)
        self.bus.updated.connect(self.on_updated)
        self.bus.failed.connect(self.on_failed)
        self.bus.status.connect(self.on_status)
        self.bus.checked.connect(self.on_checked)
        self.bus.bios.connect(self.on_bios)
        self.bus.tool.connect(self.on_tool)
        self.bus.offers.connect(self.on_offers)
        self.bus.cves.connect(self.on_cves)
        self.bus.programs.connect(self.on_programs)
        self.db = db.Database()
        self.stop_flag, self.queue, self.shown, self.rep_for, self.temp = False, [], None, None, []
        root = QWidget(objectName="page")
        lay = QHBoxLayout(root)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        side = QWidget(objectName="side")
        side.setAttribute(Qt.WA_StyledBackground)
        side.setFixedWidth(170)
        s = QVBoxLayout(side)
        s.addWidget(label("Holy.sys", "brand"))
        self.stack = QStackedWidget()
        self.nav = QButtonGroup(self)
        self.extra = []
        pages = [("Scanner", self.scan_page()), ("Ergebnisse", self.check_page()), ("Berichte", self.report_page()),
                 ("Datenbank", self.db_page()), ("Werkzeuge", self.tool_page()), ("Programme", self.prog_page())]
        for i, (name, page) in enumerate(pages):
            if i == 3:
                self.more = button("", self.toggle_more, "nav")
                s.addSpacing(12)
                s.addWidget(self.more)
            b = button(name, lambda i=i: self.go(i), "nav")
            b.setCheckable(True)
            self.nav.addButton(b, i)
            s.insertWidget(2, b) if i == 5 else s.addWidget(b)  # Programs sits right below Scanner
            self.stack.addWidget(page)
            if i in (3, 4):
                self.extra.append(b)
        s.addStretch()
        self.lang_box = QComboBox()
        for code, name in i18n.LANGS.items():
            self.lang_box.addItem(name, code)
        self.lang_box.setCurrentIndex(self.lang_box.findData(i18n.lang))
        self.lang_box.activated.connect(lambda *_: self.change_language())
        s.addWidget(self.lang_box)
        self.theme_btn = button("", self.toggle_theme)
        s.addWidget(self.theme_btn)
        lay.addWidget(side)
        lay.addWidget(self.stack, 1)
        self.setCentralWidget(root)
        self.apply_theme()
        self.show_more(self.settings.value("more", "0") == "1")
        self.fill_db()
        self.fill_checks()
        self.go(0)
        try:
            self.lists = lists.load()
            self.msg.setText(t("Bereit. Klicke auf „PC scannen“."))
        except RuntimeError as e:
            self.lists = None
            self.msg.setText(t(str(e)))

    def show_more(self, on):
        for b in self.extra:
            b.setVisible(on)
        self.more.setText(t("Weniger") if on else t("Erweitert"))

    def toggle_more(self):
        on = self.settings.value("more", "0") != "1"
        self.settings.setValue("more", "1" if on else "0")
        self.show_more(on)
        if not on and self.stack.currentIndex() in (3, 4):
            self.go(0)

    def change_language(self):
        if self.busy:
            self.lang_box.setCurrentIndex(self.lang_box.findData(i18n.lang))
            self.msg.setText(t("Bitte warte, bis die laufende Prüfung fertig ist."))
            return
        i18n.lang = self.lang_box.currentData()
        self.settings.setValue("lang", i18n.lang)
        QApplication.instance().rebuild()

    def help(self, key):
        title, text = HELP[key]
        QMessageBox.information(self, t(title), t(text))

    def intro(self):
        QMessageBox.information(self, t("Willkommen bei Holy.sys"), t(
            "So einfach geht es:\n\n1. Klicke auf „PC scannen“.\n2. Klicke auf „Auffällige prüfen“ und warte.\n3. Lies unter „Ergebnisse“, was herauskam.\n\n"
            "Holy.sys verändert deinen PC nicht. Gefährliche Tests laufen nur in einer abgeschotteten Test-VM. Hinter jedem „?“ steckt eine Erklärung."))

    def page(self, title, help_key=None):
        w = QWidget(objectName="page")
        l = QVBoxLayout(w)
        l.setContentsMargins(20, 14, 20, 14)
        l.setSpacing(9)
        row = QHBoxLayout()
        row.addWidget(label(title, "h1"))
        if help_key:
            b = button("?", lambda: self.help(help_key), "help")
            b.setFixedSize(28, 28)
            b.setAccessibleName(t("Erklärung"))
            row.addWidget(b)
        row.addStretch()
        l.addLayout(row)
        return w, l

    def db_page(self):
        w, l = self.page("Datenbank")
        self.db_search = QLineEdit(placeholderText=t("Suchen"))
        self.db_search.textChanged.connect(lambda *_: self.fill_db())
        l.addWidget(self.db_search)
        split = QSplitter()
        split.setChildrenCollapsible(False)
        self.db_list = QListWidget()
        self.db_list.currentRowChanged.connect(lambda *_: self.show_entry())
        split.addWidget(self.db_list)
        right = QWidget(objectName="page")
        r = QFormLayout(right)
        r.setRowWrapPolicy(QFormLayout.WrapAllRows)
        self.db_state, self.db_url, self.db_notes = QComboBox(), QLineEdit(), QPlainTextEdit()
        for x in db.STATES:
            self.db_state.addItem(t(x), x)
        self.db_url.setPlaceholderText("https://")
        r.addRow(t("Status"), self.db_state)
        r.addRow(t("Offizielle Seite des Herstellers"), self.db_url)
        r.addRow(t("Notizen"), self.db_notes)
        row = QHBoxLayout()
        row.addWidget(button("Speichern", self.save_entry, "main"))
        row.addWidget(button("Seite öffnen", self.open_entry))
        row.addWidget(button("Entfernen", self.drop_entry))
        r.addRow(row)
        self.db_msg = label("Treiber nimmst du im Scanner mit „Merken“ auf.", "muted", True)
        r.addRow(self.db_msg)
        split.addWidget(right)
        split.setSizes([330, 420])
        l.addWidget(split, 1)
        return w

    def fill_db(self):
        q = self.db_search.text().lower()
        self.entries = [e for e in self.db.all() if q in f"{e['name']} {e['company']} {e['state']}".lower()]
        self.db_list.clear()
        for e in self.entries:
            self.db_list.addItem(f"{e['name']}  {e['version']}\n{t(e['state'])}, {t(e['rating'])}" + (f"\n{t(evidence.deadline(e['reported'])['note'])}" if e["reported"] else ""))
        if self.entries:
            self.db_list.setCurrentRow(0)

    def entry(self):
        i = self.db_list.currentRow()
        return self.entries[i] if 0 <= i < len(self.entries) else None

    def show_entry(self):
        if e := self.entry():
            self.db_state.setCurrentIndex(self.db_state.findData(e["state"]))
            self.db_url.setText(e["url"])
            self.db_notes.setPlainText(e["notes"])

    def save_entry(self):
        if e := self.entry():
            try:
                self.db.edit(e["sha256"], self.db_state.currentData(), self.db_url.text().strip(), self.db_notes.toPlainText())
            except ValueError as x:
                self.db_msg.setText(t(str(x)))
                return
            self.fill_db()
            self.db_msg.setText(t("Gespeichert."))

    def open_entry(self):
        e = self.entry()
        if e and e["url"]:
            QDesktopServices.openUrl(QUrl(e["url"]))
        else:
            self.db_msg.setText(t("Kein Link gespeichert."))

    def drop_entry(self):
        e = self.entry()
        if e and QMessageBox.question(self, t("Eintrag entfernen"), t(f"{e['name']} mit Notizen und Prüfergebnis aus der Datenbank entfernen? Die Treiberdatei bleibt.")) == QMessageBox.Yes:
            self.db.remove(e["sha256"])
            self.fill_db()
            self.fill_checks()

    def tool_page(self):
        w, l = self.page("Werkzeuge", "tools")
        row = QHBoxLayout()
        row.addWidget(label("Gründlichkeit der Vollprüfung"))
        self.count = QComboBox()
        for text, n in (("Kurz", 5000), ("Normal", 20000), ("Lang, lernt dazu (dauert Stunden)", 500000)):
            self.count.addItem(t(text), n)
        self.count.setCurrentIndex(1)
        row.addWidget(self.count)
        row.addStretch()
        l.addLayout(row)
        grid = QGridLayout()
        self.tool_btns = []
        for i, (text, slot, info) in enumerate((
                ("Einrichtung", self.setup, "Fehlt noch etwas für die Vollprüfung? Holy.sys sucht danach und baut die Test-VM"),
                ("Ordner prüfen", self.scan_dir, "Alle Treiber in einem Ordner ansehen"),
                ("Listen aktualisieren", self.update_lists, "Neueste Listen bekannter Schwachstellen laden"),
                ("BIOS-Datei prüfen", self.scan_bios, "Module einer BIOS-Datei vom Hersteller ansehen"),
                ("Versionen vergleichen", self.compare, "Wurde ein Fehler in der neuen Version behoben?"),
                ("Zwillinge suchen", self.twins, "Andere Treiber mit ähnlichem Code wie der im Scanner gewählte"),
                ("Abdeckung messen", self.measure, "Wie viel Code erreicht der Test? Dauert etwa 10 Minuten oder länger"))):
            b = button(text, slot)
            self.tool_btns.append(b)
            grid.addWidget(b, i, 0)
            grid.addWidget(label(info, "muted", True), i, 1)
        grid.setColumnStretch(1, 1)
        l.addLayout(grid)
        self.tool_msg = label("", "muted", True)
        l.addWidget(self.tool_msg)
        self.tool_stop = button("Abbrechen", self.stop_build)
        self.tool_stop.hide()
        l.addWidget(self.tool_stop, 0, Qt.AlignLeft)
        self.tool_out = QPlainTextEdit(readOnly=True)
        l.addWidget(self.tool_out, 1)
        return w

    def setup(self):
        """Shows what is missing for the full check and builds the test VM on request."""
        if self.busy:
            self.tool_msg.setText(t("Es läuft schon eine Prüfung."))
            return
        try:
            needs.unpack()
        except (RuntimeError, OSError) as e:
            QMessageBox.warning(self, t("Einrichtung"), t(str(e)))
        rows = needs.check()
        box = QDialog(self)
        box.setWindowTitle(t("Einrichtung"))
        box.setMinimumWidth(620)
        l = QVBoxLayout(box)
        l.addWidget(label("Alles ist bereit." if all(r["ok"] for r in rows) else
                          "Lade Fehlendes von der Herstellerseite in deinen Ordner „Downloads“ und klicke danach auf „Neu suchen“. Holy.sys findet es selbst.", "", True))
        grid = QGridLayout()
        grid.setColumnStretch(1, 1)
        for i, r in enumerate(rows):
            grid.addWidget(label(("✔  " if r["ok"] else "✘  ") + t(r["name"])), i, 0)
            grid.addWidget(label("Vorhanden" if r["ok"] else r["text"], "muted", True), i, 1)
            if not r["ok"] and (url := needs.PAGES.get("windows" if r["key"] == "vm" else r["key"])):
                grid.addWidget(button("Herstellerseite", lambda _=0, u=url: QDesktopServices.openUrl(QUrl(u))), i, 2)
        l.addLayout(grid)
        row = QHBoxLayout()
        again = {"search": False}

        def search():
            again["search"] = True
            box.accept()

        def folder():
            if p := QFileDialog.getExistingDirectory(box, t("In welchem Ordner liegen die Programme?")):
                needs.remember(os.path.normpath(p))
                search()
        if any(not r["ok"] and r["key"] in fetch.SOURCES for r in rows):
            row.addWidget(button("Fehlendes herunterladen", lambda: box.done(3), "main"))
        row.addWidget(button("Neu suchen", search))
        row.addWidget(button("Anderer Ordner", folder))
        row.addStretch()
        state = {r["key"]: r["ok"] for r in rows}
        if not state["vm"] and state["qemu"] and state["hypervisor"] and state["space"]:
            row.addWidget(button("Test-VM bauen", lambda: box.done(2), "main"))
        row.addWidget(button("Schließen", box.reject))
        l.addLayout(row)
        code = box.exec()
        if again["search"]:
            self.setup()
        elif code == 2:
            self.build_vm()
        elif code == 3:
            self.offer_tools()

    def offer_tools(self):
        """Looks for missing tools on this PC and offers only those. Nothing is downloaded without a yes."""
        if self.busy or not (keys := fetch.missing()):
            return
        names = ", ".join({"ghidra": "Ghidra", "java": "Java", "qemu": "QEMU"}[k] for k in keys)
        if QMessageBox.question(self, t("Fehlende Programme"), t(
                f"Für die Vollprüfung fehlt auf diesem PC: {names}. Soll Holy.sys auf den offiziellen Seiten nach der aktuellen Version sehen? "
                "Vor dem Herunterladen siehst du Quelle und Größe. Der Scanner funktioniert auch ohne diese Programme.")) != QMessageBox.Yes:
            return
        self.go(4)
        self.tool_out.clear()
        self.tool_msg.setText(t("Aktuelle Versionen werden gesucht"))
        self.work(lambda: fetch.offers(keys), self.bus.offers)

    def on_offers(self, found):
        self.idle()
        self.tool_msg.setText("")
        text = "\n".join(f"{o['name']}: {o['size'] / 2 ** 20:.0f} MB, {o['source']}\n    {o['file']}" for o in found)
        note = "\n\n" + t("QEMU wird danach installiert, dafür fragt Windows noch einmal nach.") if any(o["key"] == "qemu" for o in found) else ""
        if QMessageBox.question(self, t("Jetzt herunterladen?"), t("Diese Dateien werden geladen und mit der Prüfsumme des Anbieters verglichen:")
                                + "\n\n" + text + note) != QMessageBox.Yes:
            return

        def fn():
            fetch.get(found, self.bus.status.emit, lambda: self.stop_flag)
            return "Alle Programme sind eingerichtet.", "Als Nächstes fehlt nur noch die Test-VM. Klicke dafür auf „Einrichtung“." if not fuzz.ready() else ""
        self.stop_flag = False
        self.tool("Programme werden heruntergeladen", fn)
        self.tool_stop.show()

    def build_vm(self):
        iso = next(iter(needs.isos()), "") or QFileDialog.getOpenFileName(self, t("Windows-Abbild wählen"), "", t("Windows-Abbild") + " (*.iso)")[0]
        if not iso or QMessageBox.question(self, t("Test-VM bauen"), t(
                f"Holy.sys installiert jetzt Windows aus {os.path.basename(iso)} in die Test-VM. Das dauert etwa 15 bis 40 Minuten und braucht keine Klicks. "
                "Dabei werden die Lizenzbedingungen von Microsoft angenommen. Bist du damit einverstanden?")) != QMessageBox.Yes:
            return

        def fn():
            vmsetup.install(iso, self.bus.status.emit, lambda: self.stop_flag)
            return "Test-VM ist fertig.", "Du kannst jetzt im Scanner einen Treiber wählen und die Vollprüfung starten."
        self.stop_flag = False
        self.tool("Test-VM wird gebaut", fn)
        self.tool_stop.show()

    def stop_build(self):
        self.stop_flag = True
        self.tool_msg.setText(t("Wird abgebrochen"))

    def on_tool(self, head, text):
        self.idle()
        self.tool_msg.setText(t(head))
        self.tool_out.setPlainText(t(text))

    def tool(self, head, fn):
        if self.busy:
            self.tool_msg.setText(t("Es läuft schon eine Prüfung."))
            return
        self.go(4)
        self.tool_msg.setText(t(head))
        self.tool_out.clear()

        def run():
            self.bus.tool.emit(*fn())
        self.work(run, None)

    def pick(self, title):
        return QFileDialog.getOpenFileName(self, t(title), "", t("Treiber") + " (*.sys)")[0]

    def compare(self):
        a = self.pick("Alte Version wählen")
        b = a and self.pick("Neue Version wählen")
        if not b:
            return

        def fn():
            with concurrent.futures.ThreadPoolExecutor(2) as ex:
                old, new = ex.map(deep.analyze, (a, b))
            c, n = similar.compare(old, new), similar.likeness(similar.prints(a), similar.prints(b))
            lines = [f"Gemeinsamer Code: {n} Prozent", f"Auffällige Stellen in beiden Versionen: {c['patterns_same']}",
                     f"Nur in der alten Version: {len(c['patterns_gone'])}", f"Nur in der neuen Version: {len(c['patterns_new'])}",
                     f"Neue Anfragecodes: {', '.join(c['codes_new']) or '-'}", f"Entfernte Anfragecodes: {', '.join(c['codes_gone']) or '-'}", "",
                     "Das ist ein Vergleich des Codes. Ob ein Fehler wirklich behoben ist, zeigt nur die Vollprüfung der neuen Version."]
            return "Vergleich fertig", "\n".join(lines)
        self.tool("Beide Versionen werden gelesen, das dauert einige Minuten", fn)

    def twins(self):
        if not self.current:
            self.tool_msg.setText(t("Wähle zuerst im Scanner einen Treiber aus."))
            return
        d, others = self.current.dict(), [x.dict() for x in self.results]

        def fn():
            found = similar.twins(d, others)
            return f"{len(found)} ähnliche Treiber gefunden", "\n".join(f"{n} %  {x['name']}  {x['version']}  {x['company']}\n    {x['path']}" for n, x in found)
        self.tool("Ähnlicher Code wird gesucht", fn)

    def measure(self):
        if not self.current:
            self.tool_msg.setText(t("Wähle zuerst im Scanner einen Treiber aus."))
            return
        d = self.current.dict()

        def fn():
            r = cover.measure(d["path"], deep.analyze(d["path"]))
            return "Messung fertig", r["text"]
        self.tool("Abdeckung wird gemessen, das dauert lange", fn)

    def check_page(self):
        w, l = self.page("Ergebnisse", "check")
        split = QSplitter()
        split.setChildrenCollapsible(False)
        self.checks = QListWidget()
        self.checks.setMinimumWidth(210)
        self.checks.currentRowChanged.connect(lambda *_: self.show_check())
        split.addWidget(self.checks)
        right = QWidget(objectName="page")
        r = QVBoxLayout(right)
        r.setContentsMargins(8, 0, 0, 0)
        self.verdict = label("Noch keine Vollprüfung", "num", True)
        self.check_msg = label("Klicke im Scanner auf „Auffällige prüfen“ oder wähle einen Treiber und klicke auf „Vollprüfung“.", "muted", True)
        r.addWidget(self.verdict)
        r.addWidget(self.check_msg)
        self.sev = QFrame(objectName="card")
        g = QVBoxLayout(self.sev)
        top = QHBoxLayout()
        self.sev_head = label("", "num", True)
        top.addWidget(self.sev_head, 1)
        b = button("?", lambda: self.help("severity"), "help")
        b.setFixedSize(28, 28)
        top.addWidget(b)
        g.addLayout(top)
        self.pub_text = label("", "", True)
        self.pub_text.setTextFormat(Qt.PlainText)
        g.addWidget(self.pub_text)
        self.sev_text = label("", "muted", True)
        g.addWidget(self.sev_text)
        links = QHBoxLayout()
        self.vendor_btn = button("Seite des Herstellers öffnen", lambda: self.open_url(self.vendor_url))
        links.addWidget(self.vendor_btn)
        self.bounty_btn = button("Belohnungsprogramm ansehen", lambda: self.open_url(self.bounty_url))
        self.zdi_btn = button("Zero Day Initiative ansehen", lambda: self.open_url(severity.BROKER[1]))
        links.addWidget(self.bounty_btn)
        links.addWidget(self.zdi_btn)
        links.addStretch()
        g.addLayout(links)
        self.sev.hide()
        r.addWidget(self.sev)
        self.check_out = QPlainTextEdit(readOnly=True)
        self.check_out.hide()
        r.addWidget(self.check_out, 1)
        r.addStretch(0)
        split.addWidget(right)
        split.setSizes([230, 600])
        l.addWidget(split, 1)
        row = QHBoxLayout()
        self.go_report = button("Bericht erstellen", self.report_check, "main")
        self.zip_btn = button("Beweispaket speichern", self.save_package)
        self.tech_btn = button("Technische Details", self.toggle_tech)
        self.stop_btn = button("Abbrechen", self.stop_check)
        for b in (self.go_report, self.zip_btn, self.tech_btn, self.stop_btn):
            b.hide()
            row.addWidget(b)
        row.addStretch()
        l.addLayout(row)
        return w

    def open_url(self, url):
        QDesktopServices.openUrl(QUrl(url))

    def toggle_tech(self):
        self.check_out.setVisible(self.check_out.isHidden())

    def fill_checks(self, choose=None):
        self.done = [(json.loads(e["data"]), json.loads(e["verdict"])) for e in self.db.all() if e["verdict"]]
        self.done.sort(key=lambda x: full.RANK.index(x[1]["verdict"]))
        self.checks.blockSignals(True)
        self.checks.clear()
        for d, v in self.done:
            self.checks.addItem(f"{d['name']}\n{t(v['verdict'])}")
        self.checks.blockSignals(False)
        row = next((i for i, (d, _) in enumerate(self.done) if d["sha256"] == choose), 0)
        if self.done and not self.busy:
            self.checks.setCurrentRow(row)
            self.show_check()

    def show_check(self):
        i = self.checks.currentRow()
        if self.busy or not 0 <= i < len(self.done):
            return
        d, v = self.done[i]
        r = v | {"driver": d}
        self.shown = (d, r)
        what, now = MEANING[r["verdict"]]
        self.verdict.setText(f"{d['name']}: {t(r['verdict'])}")
        self.check_msg.setText(f"{t('Was heißt das?')} {t(what)}\n{t('Was mache ich jetzt?')} {t(now)}"
                               + (f"\n{t(f'Gründlichkeit: {g[0]}. {g[1]}')}" if (g := full.thorough(r)) and not r["vm"].get("request") else ""))
        who = evidence.contact(d)
        s = severity.rate(r, who["name"])
        self.sev.setVisible(bool(s))
        if s:
            self.sev_head.setText(f"{t('Schwere')}: {s['score']} {t('von 10')} ({t(s['level'])})" + ("" if s["sure"] else f", {t('vorläufig')}"))
            ready = [f"{'✓' if ok else '✗'} {t(k)}" for k, ok in s["ready"].items() if ok is not None] + [f"✗ {t('Neueste Version geprüft (musst du bestätigen)')}"]
            self.sev_text.setText("\n".join([f"{t(s['kind'])} ({s['cwe']})", f"{t('Nachgewiesen')}: {t(s['proof'])}", f"{t('Nicht bewiesen')}: {t(s['maybe'])}", *([t(s["combo"])] if s["combo"] else []), *ready]))
            pub = evidence.known(r, vulndb.file())
            self.vendor_url = who["url"]
            lines = [f"{t('Schon öffentlich bekannt?')} {t(pub['head'])}.", t(pub["money"])]
            if pub["hits"]:
                lines[-1] += " " + ", ".join(c["id"] for c in pub["hits"][:3])
            more = [t("Schon öffentlich bekannt?"), *(f"{c['id']} ({c['date']}): {c['text']}" for c in pub["hits"][:10]),
                    *([t(f"Nur auf deinem PC geprüft, Stand {pub['date']}. Auf Herstellerseiten stehen Fehler oft früher.")] if pub["date"] else []), "", ""]
            self.pub_text.setText("\n".join(lines))
            self.bounty_url = s["program"]["url"] if s["program"] else ""
            self.bounty_btn.setVisible(bool(s["program"]))
        self.check_out.setPlainText("\n".join(more if s else []) + t(full.text(r)))
        self.check_out.hide()
        self.tech_btn.show()
        bad = bool(s)
        self.go_report.setVisible(bad)
        self.zip_btn.setVisible(bad)

    def report_check(self):
        if self.shown:
            d, r = self.shown
            self.fill_report(d, full.fields(r))
            self.go(2)

    def save_package(self):
        if not self.shown:
            return
        d, r = self.shown
        p, _ = QFileDialog.getSaveFileName(self, t("Beweispaket speichern"), os.path.splitext(d["name"])[0] + "-beweise.zip", "ZIP (*.zip)")
        if p:
            values = self.values() if self.rep_for and self.rep_for["sha256"] == d["sha256"] else full.fields(r)
            try:
                evidence.package(p, d, r, values)
                self.check_msg.setText(t("Gespeichert. Das Paket ist vertraulich und nur für den Hersteller bestimmt."))
            except (OSError, ValueError) as e:
                self.check_msg.setText(t("Das hat nicht geklappt.") + " " + t(str(e)))

    def stop_check(self):
        self.stop_flag, self.queue = True, []
        self.check_msg.setText(t("Wird abgebrochen, das Code-Lesen läuft noch zu Ende."))

    def begin(self, title):
        self.go(1)
        self.stop_flag = False
        self.verdict.setText(title)
        self.check_msg.setText("")
        self.check_out.clear()
        for x in (self.sev, self.check_out, self.go_report, self.zip_btn, self.tech_btn):
            x.hide()

    def full_check(self):
        if not self.busy and self.current:
            if not self.prepared():
                return
            self.queue = [self.current.dict()]
            self.total = 1
            self.ask_db()
            self.next_check()

    def check_all(self):
        """Checks all suspicious drivers one after another."""
        if self.busy:
            return
        self.queue = [d.dict() for d in self.results if d.status == scanner.SUSPICIOUS and d.sha256]
        self.total = len(self.queue)
        if self.queue and self.prepared():
            self.ask_db()
            self.next_check()

    def prepared(self):
        """Before the first full check: if something is missing, go to the setup."""
        state = {r["key"]: r["ok"] for r in needs.check()}
        if all(ok for key, ok in state.items() if key != "space"):
            return True
        if state["java"] and QMessageBox.question(self, t("Einrichtung"), t(
                "Die Test-VM fehlt noch. Holy.sys kann den Code trotzdem lesen, aber nichts beweisen. Nur den Code lesen?")) == QMessageBox.Yes:
            return True
        self.setup()
        return False

    def ask_db(self):
        self.want_db = not os.path.isfile(vulndb.file()) and QMessageBox.question(self, t("Schon öffentlich bekannt?"), t(
            "Damit Holy.sys bei jedem Fund automatisch prüfen kann, ob er schon bekannt ist, braucht es einmalig etwa 300 MB öffentliche Daten. Jetzt laden?")) == QMessageBox.Yes

    def next_check(self):
        d, n = self.queue.pop(0), self.count.currentData()
        nr = self.total - len(self.queue)
        self.begin(d["name"] + (f"  ({nr}/{self.total})" if self.total > 1 else ""))
        self.stop_btn.show()

        def fn():  # refresh the public lists first, then check
            if self.want_db:
                try:
                    vulndb.update(vulndb.file(), self.bus.status.emit)
                except (OSError, RuntimeError, ValueError):
                    pass
                self.want_db = False
            else:
                vulndb.refresh(vulndb.file(), self.bus.status.emit)
            return full.check(d, n, self.bus.status.emit, lambda: self.stop_flag)
        self.work(fn, self.bus.checked)

    def on_status(self, text):
        for m in (self.check_msg, self.prog_msg, self.tool_msg):
            m.setText(t(text))

    def on_checked(self, r):
        self.idle()
        d = r["driver"]
        self.db.add(d)
        self.db.set_verdict(d["sha256"], {k: v for k, v in r.items() if k != "driver"})
        if self.queue and not self.stop_flag:
            self.next_check()
            return
        self.stop_btn.hide()
        self.fill_db()
        self.fill_checks(d["sha256"] if self.total == 1 else None)
        if r["verdict"] == "Fehler bestätigt" and self.total == 1:
            self.check_msg.setText("Hasta la vista, Bug. " + self.check_msg.text())

    def scan_bios(self):
        p, _ = QFileDialog.getOpenFileName(self, t("BIOS-Datei vom Hersteller wählen"))
        if p and not self.busy and self.lists:
            self.tool_msg.setText(t("Module werden ausgelesen"))
            self.work(lambda: bios.scan(p, self.lists), self.bus.bios)

    def on_bios(self, mods):
        self.idle()
        known = sum(m["status"] == "Bekannt" for m in mods)
        self.tool_msg.setText(t(f"{len(mods)} UEFI-Module, {known} bekannt verwundbar. Geprüft wurde nur die Datei, nicht der Chip auf dem Mainboard."))
        mods.sort(key=lambda m: (m["status"] != "Bekannt", not m["reasons"], m["name"].lower()))
        self.tool_out.setPlainText("\n".join(f"{m['name']}  ({m['kind']}, {t(m['status'])})" + "".join(f"\n    {t(x)}" for x in m["reasons"]) for m in mods))

    def prog_page(self):
        w, l = self.page("Programme", "programs")
        row = QHBoxLayout()
        self.prog_btns = [button("Programme prüfen", self.check_programs, "main"), button("Datenbank aktualisieren", self.load_vulns)]
        for b in self.prog_btns:
            row.addWidget(b)
        row.addStretch()
        l.addLayout(row)
        self.prog_msg = label("Prüft installierte Programme und Dienste. Es wird nichts verändert und nichts verschickt.", "muted", True)
        l.addWidget(self.prog_msg)
        split = QSplitter()
        split.setChildrenCollapsible(False)
        self.prog_list = QListWidget()
        self.prog_list.currentRowChanged.connect(lambda *_: self.show_program())
        split.addWidget(self.prog_list)
        self.prog_out = QPlainTextEdit(readOnly=True)
        split.addWidget(self.prog_out)
        split.setSizes([300, 520])
        l.addWidget(split, 1)
        self.prog_found = []
        return w

    def load_vulns(self, then_check=False):
        if self.busy:
            self.prog_msg.setText(t("Es läuft schon eine Prüfung."))
            return
        if QMessageBox.question(self, t("Datenbank aktualisieren"), t("Etwa 300 MB öffentliche Schwachstellen-Daten herunterladen? Das dauert einige Minuten.")) != QMessageBox.Yes:
            return

        def fn():
            vulndb.update(vulndb.file(), self.bus.status.emit)
            return self.run_programs() if then_check else None
        self.work(fn, self.bus.programs)

    def run_programs(self):
        return programs.scan(os.path.join(os.path.dirname(vulndb.file()), "ausgenutzt.json"), vulndb.file(), self.bus.status.emit)

    def check_programs(self):
        if not os.path.isfile(vulndb.file()):
            self.load_vulns(True)
        else:
            self.work(self.run_programs, self.bus.programs)

    def on_programs(self, r):
        self.idle()
        if r is None:
            self.prog_msg.setText(t("Datenbank ist aktuell. Klicke auf „Programme prüfen“."))
            return
        self.prog_found = r["found"]
        self.prog_list.clear()
        for f in self.prog_found:
            self.prog_list.addItem(f"{f['name']}\n{t(f['level'])}")
        n = len(self.prog_found)
        self.prog_msg.setText(t(f"Fertig: {len(r['programs'])} Programme und alle Dienste geprüft, {n} auffällig.") + ("" if r["kev"] else " " + t("Die Liste aktiv ausgenutzter Schwachstellen fehlt.")))
        self.prog_out.setPlainText("" if n else t("Nichts gefunden. Eine Garantie ist das nicht."))
        if n:
            self.prog_list.setCurrentRow(0)

    def show_program(self):
        i = self.prog_list.currentRow()
        if not 0 <= i < len(self.prog_found):
            return
        f = self.prog_found[i]
        lines = [f"{f['name']}  {f['version']}", f["company"], "", f"{t('Was heißt das?')} {t(f['text'])}", "", f"{t('Was mache ich jetzt?')} {t(f['next'])}"]
        if f["path"]:
            lines += ["", f"{t('Pfad:')} {f['path']}"]
        for c in f.get("cves", [])[:25]:
            lines.append(("\n" if c is f["cves"][0] else "") + f"{c['id']}  {c['score'] or '?'}  {c['date']}")
        if len(f.get("cves", [])) > 25:
            lines.append(t(f"und {len(f['cves']) - 25} weitere"))
        self.prog_out.setPlainText("\n".join(lines))

    def scan_page(self):
        w, l = self.page("Scanner", "scan")
        row = QHBoxLayout()
        self.all_btn = button("Auffällige prüfen", self.check_all, "main")
        self.all_btn.hide()
        self.actions = [button("PC scannen", self.scan_pc, "main"), self.all_btn, button("Datei prüfen", self.scan_file)]
        for b in self.actions:
            row.addWidget(b)
        row.addStretch()
        l.addLayout(row)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        l.addWidget(self.bar)
        self.msg = label("", "muted", True)
        l.addWidget(self.msg)
        cards = QHBoxLayout()
        self.nums = {}
        for key, text in ((scanner.KNOWN, "Bekannt verwundbar"), (scanner.SUSPICIOUS, "Verdächtig"),
                          (scanner.CLEAN, "Ohne Treffer")):
            f = QFrame(objectName="card")
            c = QHBoxLayout(f)
            c.setContentsMargins(12, 5, 12, 5)
            c.addWidget(label(text, "muted"), 1)
            self.nums[key] = label("–", "num")
            c.addWidget(self.nums[key])
            cards.addWidget(f)
        l.addLayout(cards)
        self.search = QLineEdit(placeholderText=t("Treiber oder Hersteller suchen"))
        self.search.setClearButtonEnabled(True)
        l.addWidget(self.search)
        self.model = QStandardItemModel(0, 5)
        self.model.setHorizontalHeaderLabels([t(x) for x in ("Treiber", "Hersteller", "Version", "Bewertung", "Punkte")])
        self.proxy = QSortFilterProxyModel()
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.UserRole)
        self.proxy.setFilterKeyColumn(-1)
        self.proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.search.textChanged.connect(self.proxy.setFilterFixedString)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.verticalHeader().hide()
        self.table.doubleClicked.connect(lambda *_: self.full_check())
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        h = self.table.horizontalHeader()
        h.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        h.setSectionResizeMode(QHeaderView.Interactive)
        h.setSectionResizeMode(1, QHeaderView.Stretch)
        for col, width in ((0, 140), (2, 115), (3, 100), (4, 60)):
            self.table.setColumnWidth(col, width)
        h.moveSection(3, 1)
        h.setMinimumSectionSize(50)
        self.table.selectionModel().selectionChanged.connect(lambda *_: self.show_detail())
        split = QSplitter()
        split.setChildrenCollapsible(False)
        split.addWidget(self.table)
        d = QFrame(objectName="card")
        dl = QVBoxLayout(d)
        self.detail = QPlainTextEdit(t("Starte einen Scan und wähle dann einen Treiber aus."), readOnly=True)
        self.detail.setStyleSheet("background:transparent; border:0; padding:0;")
        dl.addWidget(self.detail, 1)
        r = QHBoxLayout()
        self.rep_btn = button("Bericht", self.make_report)
        self.web_btn = button("Eintrag", lambda: QDesktopServices.openUrl(QUrl(self.current.url)))
        self.full_btn = button("Vollprüfung", self.full_check, "main")
        self.keep_btn = button("Merken", self.keep)
        for b in (self.full_btn, self.keep_btn, self.rep_btn, self.web_btn):
            b.hide()
            r.addWidget(b)
        r.addStretch()
        dl.addLayout(r)
        split.addWidget(d)
        split.setSizes([560, 330])
        l.addWidget(split, 1)
        return w

    def report_page(self):
        w, l = self.page("Berichte", "report")
        self.rep_driver = label("Noch kein Treiber gewählt. Wähle im Scanner einen aus.", "muted", True)
        l.addWidget(self.rep_driver)
        steps = QHBoxLayout()
        self.step_btns = [button("1. Schon bekannt?", self.ask_cves), button("2. Meldeseite öffnen", self.open_contact),
                          button("3. Heute gemeldet", self.mark_reported)]
        for b in self.step_btns:
            b.setEnabled(False)
            steps.addWidget(b)
        steps.addStretch()
        l.addLayout(steps)
        self.step_msg = label("", "muted", True)
        l.addWidget(self.step_msg)
        split = QSplitter()
        split.setChildrenCollapsible(False)
        form_w = QWidget(objectName="page")
        form = QFormLayout(form_w)
        form.setRowWrapPolicy(QFormLayout.WrapAllRows)
        self.inputs = {}
        for key, ui, _, _ in report.FIELDS:
            if key in ("summary", "setup", "cause", "impact"):
                e = QPlainTextEdit()
                e.setTabChangesFocus(True)
                e.setFixedHeight(62)
            else:
                e = QLineEdit()
            e.textChanged.connect(lambda *_: self.preview())
            self.inputs[key] = e
            form.addRow(t(ui), e)
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.NoFrame)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        area.setMinimumWidth(270)
        area.setWidget(form_w)
        split.addWidget(area)
        right = QWidget(objectName="page")
        r = QVBoxLayout(right)
        opts = QHBoxLayout()
        self.kind, self.lang, self.fmt = QComboBox(), QComboBox(), QComboBox()
        self.kind.addItem(t("An Hersteller"), "vendor")
        self.kind.addItem(t("Forenbeitrag"), "forum")
        self.lang.addItem("Deutsch", "de")
        self.lang.addItem("English", "en")
        self.lang.setCurrentIndex(1)
        self.fmt.addItems(["Markdown", "BBCode", "Text"])
        for c in (self.kind, self.lang, self.fmt):
            c.currentIndexChanged.connect(lambda *_: self.preview())
            opts.addWidget(c, 2 if c is self.kind else 1)
        r.addLayout(opts)
        self.out = QPlainTextEdit(readOnly=True)
        r.addWidget(self.out, 1)
        self.rep_msg = label("", "warn", True)
        r.addWidget(self.rep_msg)
        b = QHBoxLayout()
        b.addWidget(button("Text kopieren", self.copy_report, "main"))
        b.addWidget(button("Speichern", self.save_report))
        b.addStretch()
        r.addLayout(b)
        split.addWidget(right)
        split.setSizes([360, 500])
        l.addWidget(split, 1)
        self.inputs["setup"].setPlainText(report.windows_version())
        return w

    def go(self, i):
        self.nav.button(i).setChecked(True)
        self.stack.setCurrentIndex(i)

    def apply_theme(self):
        dark = self.settings.value("dark", "1") == "1"
        self.colors = DARK if dark else LIGHT
        QApplication.instance().setStyleSheet(QSS.format(**self.colors))
        for i, char in enumerate("\ue721\uebe8\ue8a5\ue8b7\ue90f\ue71d"):
            self.nav.button(i).setIcon(glyph(char, self.colors["muted"]))
        self.theme_btn.setText(t("Helles Design") if dark else t("Dunkles Design"))
        self.paint_status()

    def toggle_theme(self):
        self.settings.setValue("dark", "0" if self.settings.value("dark", "1") == "1" else "1")
        self.apply_theme()

    def paint_status(self):
        c = {scanner.KNOWN: "red", scanner.SUSPICIOUS: "amber"}
        for row in range(self.model.rowCount()):
            it = self.model.item(row, 3)
            it.setForeground(QColor(self.colors[c.get(it.data(Qt.UserRole + 2), "muted")]))

    def work(self, fn, signal):
        if self.busy:
            return
        self.busy = True
        for b in self.actions + self.tool_btns + self.step_btns + self.prog_btns + [self.full_btn]:
            b.setEnabled(False)

        def run():
            try:
                result = fn()
            except Exception as e:
                self.bus.failed.emit(f"{type(e).__name__}: {e}")
            else:
                if signal:
                    signal.emit(result)
        threading.Thread(target=run, daemon=True).start()

    def idle(self):
        self.busy = False
        self.tool_stop.hide()
        self.bar.setRange(0, 100)
        for b in self.actions + self.tool_btns + self.prog_btns + [self.full_btn]:
            b.setEnabled(True)
        for b in self.step_btns:
            b.setEnabled(bool(self.rep_for))

    def start_scan(self, get_paths, whole=False):
        if not self.lists:
            self.msg.setText(t("Bitte zuerst unter „Erweitert“ und „Werkzeuge“ die Listen aktualisieren."))
            return
        self.whole = whole
        self.go(0)
        self.work(lambda: scanner.scan(get_paths(), self.lists, self.bus.progress.emit), self.bus.done)

    def scan_pc(self):
        self.start_scan(scanner.find_drivers, True)

    def scan_file(self):
        p, _ = QFileDialog.getOpenFileName(self, t("Treiber oder Installer wählen"), "", t("Treiber und Installer") + " (*.sys *.exe *.msi *.zip *.cab *.7z)")
        if p and p.lower().endswith(".sys"):
            self.start_scan(lambda: scanner.collect(p))
        elif p:
            def unpacked():
                self.bus.progress.emit(0, 0, "Installer wird entpackt, nicht ausgeführt")
                folder = tempfile.mkdtemp(prefix="holypaket")
                self.temp.append(folder)
                return unpack.drivers(p, folder)
            self.start_scan(unpacked)

    def closeEvent(self, e):
        self.stop_flag = True
        for folder in self.temp:
            shutil.rmtree(folder, ignore_errors=True)
        super().closeEvent(e)

    def scan_dir(self):
        p = QFileDialog.getExistingDirectory(self, t("Ordner wählen"))
        if p:
            self.start_scan(lambda: scanner.collect(os.path.normpath(p)))

    def update_lists(self):
        self.go(0)
        self.msg.setText(t("Listen werden von loldrivers.io und microsoft.com geladen"))
        self.bar.setRange(0, 0)
        self.work(lists.update, self.bus.updated)

    def on_updated(self, data):
        self.idle()
        self.lists = data
        self.msg.setText(t(f"Listen aktualisiert. Stand: {data['date']}"))

    def on_failed(self, text):
        self.idle()
        self.bar.setValue(0)
        self.stop_btn.hide()
        text = t("Das hat nicht geklappt.") + " " + t(text)
        for m in (self.check_msg, self.msg, self.tool_msg, self.step_msg, self.prog_msg):
            m.setText(text)

    def on_progress(self, done, total, text):
        self.bar.setRange(0, total if done else 0)
        self.bar.setValue(done)
        self.msg.setText(f"{t(text)} ({done}/{total})" if total else t(text))

    def on_done(self, results):
        self.idle()
        self.results = results
        self.bar.setValue(100 if results else 0)
        self.table.setSortingEnabled(False)
        self.model.removeRows(0, self.model.rowCount())
        for i, d in enumerate(results):
            cells = [(d.name, d.name.lower()), (d.company, d.company.lower()), (d.version, d.version),
                     (t(d.status), scanner.ORDER[d.status] * 1000 - d.score), (str(d.score), d.score)]
            row = []
            for text, key in cells:
                it = QStandardItem(text)
                it.setData(key, Qt.UserRole)
                it.setData(i, Qt.UserRole + 1)
                row.append(it)
            row[3].setData(d.status, Qt.UserRole + 2)
            self.model.appendRow(row)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(3, Qt.AscendingOrder)
        self.paint_status()
        for k, w in self.nums.items():
            w.setText(str(sum(d.status == k for d in results)))
        bad = sum(d.status == scanner.ERROR for d in results)
        text = t(f"Fertig: {len(results)} Treiber geprüft.") if results else t("Keine Treiberdateien (.sys) gefunden.")
        if bad:
            text += " " + t(f"{bad} davon waren nicht lesbar.")
        if self.whole:
            news = self.db.news([d.dict() for d in results])
            if n := len(news["new"]) + len(news["changed"]):
                text += " " + t(f"Seit dem letzten Scan sind {n} Treiber neu oder geändert.")
        self.msg.setText(text)
        n = sum(d.status == scanner.SUSPICIOUS and bool(d.sha256) for d in results)
        self.all_btn.setText(t(f"Auffällige prüfen ({n})"))
        self.all_btn.setVisible(n > 0)
        self.search.clear()
        self.current = None
        if results:
            self.table.selectRow(0)
        self.show_detail()

    def show_detail(self):
        rows = self.table.selectionModel().selectedRows()
        self.current = self.results[rows[0].data(Qt.UserRole + 1)] if rows else None
        d = self.current
        for b in (self.full_btn, self.keep_btn, self.rep_btn):
            b.setVisible(bool(d and d.sha256))
        self.web_btn.setVisible(bool(d and d.url))
        if not d:
            self.detail.setPlainText(t("Wähle einen Treiber aus."))
            return
        next_step = {scanner.KNOWN: "Beim Hersteller nach einem Update suchen oder die Software entfernen.",
                     scanner.SUSPICIOUS: "Klicke auf „Vollprüfung“. Bisher steht nur fest, was der Treiber könnte, nicht ob er einen Fehler hat.",
                     scanner.ERROR: "Datei erneut herunterladen oder eine andere Datei wählen."}.get(
                         d.status, "Nichts zu tun. Das ist aber keine Garantie, dass der Treiber fehlerfrei ist.")
        self.detail.setPlainText("\n".join(
            [f"{d.name}   {d.version}", d.description or t("Keine Beschreibung"), "", f"{t('Nächster Schritt:')} {t(next_step)}", ""]
            + [f"•  {t(r)}" for r in d.reasons or ["Keine Auffälligkeiten gefunden"]]
            + self.public(d.dict())
            + ["", f"{t('Signiert von:')} {d.signer or t('niemandem')}",
               f"{t('Pfad:')} {d.path}", "SHA-256: " + " ".join(d.sha256[i:i + 16] for i in range(0, 64, 16))]))

    def public(self, d):
        """Public entries about this driver, only from the database on this PC."""
        if not os.path.isfile(vulndb.file()):
            return []
        hits = evidence.entries(d, vulndb.file())
        return ["", t(f"Öffentliche Einträge zu diesem Produkt: {len(hits)}")] + [f"{c['id']} ({c['date']}): {c['text'][:140]}…" for c in hits[:3]]

    def keep(self):
        self.db.add(self.current.dict())
        self.fill_db()
        self.msg.setText(t(f"{self.current.name} steht jetzt in der Datenbank."))

    def fill_report(self, driver, values):
        saved = next((e["reported"] for e in self.db.all() if e["sha256"] == driver["sha256"]), "")
        for key, e in self.inputs.items():
            if key == "setup":
                continue
            text = saved if key == "vendor" else values.get(key, "")
            if isinstance(e, QPlainTextEdit):
                e.setPlainText(text)
            else:
                e.setText(text)
                e.setCursorPosition(0)
        self.inputs["setup"].setPlainText(values.get("setup") or report.windows_version())
        self.rep_for = driver
        self.rep_driver.setText(f"{driver['name']}  {driver['version']}  {driver['company']}")
        for b in self.step_btns:
            b.setEnabled(True)
        self.step_msg.setText(t(evidence.deadline(saved)["note"]) if saved else t("Gehe die drei Schritte der Reihe nach durch."))
        self.preview()

    def ask_cves(self):
        words, ok = QInputDialog.getText(self, t("Schon bekannt?"), t(
            "Gesucht wird nur in der Datenbank auf diesem PC. Es wird nichts verschickt."), text=evidence.search_words(self.rep_for))
        if ok and words.strip() and not self.busy:
            self.step_msg.setText(t("Datenbank wird durchsucht"))
            self.work(lambda: evidence.cves(words, vulndb.file()), self.bus.cves)

    def on_cves(self, found):
        self.idle()
        if not found:
            self.step_msg.setText(t("Kein Eintrag zu diesen Wörtern. Schau auch auf der Sicherheitsseite des Herstellers nach (Schritt 2), dort stehen Fehler oft Wochen früher."))
            return
        self.step_msg.setText(t(f"{len(found)} Einträge gefunden. Vergleiche sie und schau auch auf der Sicherheitsseite des Herstellers nach (Schritt 2)."))
        box = QMessageBox(self)
        box.setWindowTitle(t("Schon bekannt?"))
        box.setTextFormat(Qt.PlainText)
        box.setText("\n\n".join(f"{c['id']}  ({c['date']})\n{c['text'][:260]}" for c in found[:6]))
        box.exec()

    def open_contact(self):
        c = evidence.contact(self.rep_for)
        self.step_msg.setText(t(f"Meldestelle: {c['name']}") + (f", {c['mail']}" if c["mail"] else "") + ("" if c["exact"] else ". " + t(
            "Für diesen Hersteller ist keine eigene Adresse hinterlegt. CERT/CC vermittelt neutral.")))
        self.open_url(c["url"])

    def mark_reported(self):
        if QMessageBox.question(self, t("Heute gemeldet"), t("Hast du den Hersteller heute wirklich informiert? Dann startet die 90-Tage-Frist.")) != QMessageBox.Yes:
            return
        today, d = datetime.date.today().isoformat(), self.rep_for
        self.db.add(d)
        self.db.set_reported(d["sha256"], today)
        self.inputs["vendor"].setText(today)
        self.step_msg.setText(t(evidence.deadline(today)["note"]))
        self.fill_db()

    def make_report(self):
        d = self.current.dict()
        old = next((e["verdict"] for e in self.db.all() if e["sha256"] == d["sha256"] and e["verdict"]), "")
        self.fill_report(d, full.fields(json.loads(old)) if old else {})
        self.go(2)

    def values(self):
        return {k: e.toPlainText() if isinstance(e, QPlainTextEdit) else e.text() for k, e in self.inputs.items()}

    def preview(self):
        if not hasattr(self, "rep_msg"):
            return
        v = self.values()
        self.out.setPlainText(report.build(self.rep_for, v, self.kind.currentData(),
                                           self.lang.currentData(), self.fmt.currentText()))
        gaps = report.missing(v)
        text = t(f"Es fehlen noch {len(gaps)} Angaben.") if gaps else t("Alle Felder sind ausgefüllt.")
        if self.kind.currentData() == "forum" and not v["vendor"].strip():
            text = t("Achtung: Noch kein Meldedatum. Informiere zuerst den Hersteller.") + " " + text
        self.rep_msg.setText(text)

    def allowed(self):
        if not self.rep_for:
            self.rep_msg.setText(t("Wähle zuerst im Scanner einen Treiber aus."))
            return False
        if self.kind.currentData() == "forum" and not self.values()["vendor"].strip():
            return QMessageBox.warning(self, t("Hersteller noch nicht informiert"),
                t("Ein Forenbeitrag ist öffentlich, auch für Angreifer. Trotzdem fortfahren?"),
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) == QMessageBox.Yes
        return True

    def copy_report(self):
        if self.allowed():
            QApplication.clipboard().setText(self.out.toPlainText())
            self.rep_msg.setText(t("Kopiert. Lies den Text vor dem Absenden noch einmal durch."))

    def save_report(self):
        if not self.allowed():
            return
        p, _ = QFileDialog.getSaveFileName(self, t("Bericht speichern"), self.rep_for["name"] + "-bericht.txt",
                                           "Text (*.txt *.md)")
        if p:
            try:
                with open(p, "w", encoding="utf-8") as f:
                    f.write(self.out.toPlainText())
                self.rep_msg.setText(t("Gespeichert."))
            except OSError as e:
                self.rep_msg.setText(t("Das hat nicht geklappt.") + f" {e}")


class App(QApplication):
    win = None

    def rebuild(self):
        """Rebuilds the window in the chosen language."""
        old, self.win = self.win, Window()
        if old:
            self.win.setGeometry(old.geometry())
            old.close()
            old.deleteLater()
        size = self.win.screen().availableGeometry()
        if size.width() < 1250 or size.height() < 850:
            self.win.showMaximized()
        else:
            self.win.show()


if __name__ == "__main__":
    app = App(sys.argv)
    app.setQuitOnLastWindowClosed(True)
    test = sys.argv[2] if len(sys.argv) == 3 and sys.argv[1] == "--selbsttest" else ""
    app.setStyle("Fusion")
    settings = QSettings("Holy.sys", "Holy.sys")
    i18n.lang = settings.value("lang") or i18n.system()
    app.rebuild()
    if test:  # scans once, saves pictures of all pages and exits
        def shots(*_):
            win = app.win
            win.make_report()
            win.show_more(True)
            for i in range(6):
                win.go(i)
                app.processEvents()
                win.grab().save(f"{test}-{i + 1}.png")
            app.quit()
        app.win.bus.done.connect(shots)
        app.win.bus.failed.connect(lambda *_: app.exit(1))
        app.win.scan_pc()
    elif settings.value("intro", "0") != "1":
        app.win.intro()
        settings.setValue("intro", "1")
        app.win.offer_tools()
    sys.exit(app.exec())
