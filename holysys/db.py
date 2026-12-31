"""Local collection of drivers with review status and results (SQLite)."""
import datetime, json, os, sqlite3
import paths
from contextlib import closing

STATES = ["Offen", "In Prüfung", "Fehler bestätigt", "Gemeldet", "Erledigt"]
SCHEMA = """CREATE TABLE IF NOT EXISTS drivers(
 sha256 TEXT PRIMARY KEY, name TEXT NOT NULL, company TEXT, version TEXT, score INTEGER, rating TEXT,
 state TEXT NOT NULL DEFAULT 'Offen', url TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
 added TEXT NOT NULL, data TEXT NOT NULL, verdict TEXT NOT NULL DEFAULT '', reported TEXT NOT NULL DEFAULT '')"""
SEEN = "CREATE TABLE IF NOT EXISTS seen(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL)"


class Database:
    def __init__(self, path=None):
        self.path = path or paths.data("holysys.db")
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with self._open() as c, c:
            c.execute(SCHEMA)
            c.execute(SEEN)
            if "reported" not in [r["name"] for r in c.execute("PRAGMA table_info(drivers)")]:
                c.execute("ALTER TABLE drivers ADD COLUMN reported TEXT NOT NULL DEFAULT ''")

    def _open(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        return closing(c)

    def add(self, driver):
        """Adds a driver or refreshes its scan data. Status, link and notes are kept."""
        if not driver.get("sha256"):
            raise ValueError("Dieser Treiber konnte nicht gelesen werden.")
        with self._open() as c, c:
            c.execute("""INSERT INTO drivers(sha256,name,company,version,score,rating,added,data)
                VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(sha256) DO UPDATE SET name=excluded.name,
                company=excluded.company,version=excluded.version,score=excluded.score,
                rating=excluded.rating,data=excluded.data""",
                (driver["sha256"], driver["name"], driver["company"], driver["version"], driver["score"],
                 driver["status"], datetime.date.today().isoformat(), json.dumps(driver, ensure_ascii=False)))

    def edit(self, sha256, state, url, notes):
        if state not in STATES:
            raise ValueError("Unbekannter Status")
        if url and not url.lower().startswith(("https://", "http://")):
            raise ValueError("Der Link muss mit https:// beginnen.")
        with self._open() as c, c:
            c.execute("UPDATE drivers SET state=?,url=?,notes=? WHERE sha256=?", (state, url, notes, sha256))

    def set_verdict(self, sha256, verdict):
        with self._open() as c, c:
            c.execute("UPDATE drivers SET verdict=? WHERE sha256=?", (json.dumps(verdict, ensure_ascii=False), sha256))

    def set_reported(self, sha256, date):
        if date:
            datetime.date.fromisoformat(date)
        with self._open() as c, c:
            c.execute("UPDATE drivers SET reported=? WHERE sha256=?", (date, sha256))

    def news(self, drivers):
        """Watchdog: compares with the last PC scan and remembers the new state."""
        now = {d["path"].lower(): d["sha256"] for d in drivers if d["sha256"]}
        with self._open() as c, c:
            old = {r["path"]: r["sha256"] for r in c.execute("SELECT * FROM seen")}
            c.execute("DELETE FROM seen")
            c.executemany("INSERT INTO seen VALUES(?,?)", now.items())
        if not old:
            return {"new": [], "changed": []}
        known = set(old.values())
        return {"new": [p for p, h in now.items() if p not in old and h not in known],
                "changed": [p for p, h in now.items() if p in old and old[p] != h]}

    def remove(self, sha256):
        with self._open() as c, c:
            c.execute("DELETE FROM drivers WHERE sha256=?", (sha256,))

    def all(self):
        with self._open() as c:
            return [dict(r) for r in c.execute("SELECT * FROM drivers ORDER BY score DESC, name")]
