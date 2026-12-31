"""Local vulnerability database from the public NVD packages. Matching by product and version number."""
import datetime, gzip, io, json, os, re, sqlite3, tempfile, time, urllib.error, zipfile
import paths
import net

FEED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
FIRST = 2016
# worldwide CVE directory (cve.org): daily packages, usually hours to days faster than the NVD
CVELIST = "https://github.com/CVEProject/cvelistV5/releases/download/cve_{0}_{1}/{0}_delta_CVEs_at_{2}.zip"


def ver(s):
    m = re.match(r"\d+(?:\.\d+)*", s or "")
    return tuple(int(x) for x in m[0].split(".")) if m else None


def cmp(a, b):
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def rows(feed):
    """Returns one entry with version limits per affected Windows software."""
    for v in feed["vulnerabilities"]:
        c = v["cve"]
        if c.get("vulnStatus") == "Rejected":
            continue
        m = c.get("metrics", {})
        score = next((x[0]["cvssData"]["baseScore"] for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30") if (x := m.get(k))), None)
        seen = set()
        for conf in c.get("configurations") or []:
            for node in conf.get("nodes", []):
                for x in node.get("cpeMatch", []):
                    p = re.split(r"(?<!\\):", x["criteria"])
                    if not x.get("vulnerable") or p[2] != "a" or p[10] not in ("*", "windows", "-", "x64", "x86"):
                        continue
                    lo, hi = x.get("versionStartIncluding") or x.get("versionStartExcluding"), x.get("versionEndExcluding") or x.get("versionEndIncluding")
                    exact = p[5].replace("\\", "") if p[5] not in ("*", "-") else None
                    if not hi and not exact:
                        continue  # without an upper limit there would only be false alarms
                    r = (p[3].replace("\\", ""), p[4].replace("\\", ""), p[9].replace("\\", ""), c["id"], c["published"][:10], score, lo, "versionStartExcluding" in x, hi, "versionEndExcluding" in x, exact)
                    if r not in seen:
                        seen.add(r)
                        yield r


def nvd(f):
    with gzip.open(f, "rt", encoding="utf-8") as g:
        feed = json.load(g)
    words = [(x["cve"]["id"], x["cve"]["published"][:10], next((d["value"] for d in x["cve"]["descriptions"] if d["lang"] == "en"), "")[:600])
             for x in feed["vulnerabilities"] if x["cve"].get("vulnStatus") != "Rejected"]
    return list(rows(feed)), words


def cvelist(data):
    """Reads a daily package. Product names are appended to the text so that the search finds them."""
    words = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for i in z.infolist():
            if not re.fullmatch(r"(?:.*/)?CVE-\d+-\d+\.json", i.filename) or i.file_size > 5 * 2 ** 20:
                continue
            x = json.loads(z.read(i))
            m, cna = x["cveMetadata"], x.get("containers", {}).get("cna", {})
            if m.get("state") != "PUBLISHED":
                continue
            text = next((d["value"] for d in cna.get("descriptions", []) if d["lang"].startswith("en")), "")[:600]
            names = dict.fromkeys(f"{a.get('vendor') or ''} {a.get('product') or ''}".strip() for a in cna.get("affected", []))
            words.append((m["cveId"], (m.get("datePublished") or "")[:10], f"{text} [{'; '.join(names)[:400]}]"))
    return words


def put(c, words, data=None):
    """Replaces older versions. Version limits only come from the NVD and otherwise stay as they are."""
    new = {w[0]: w for w in words}
    old = [r[0] for r in c.execute("SELECT rowid, cve FROM t") if r[1] in new]
    c.executemany("DELETE FROM t WHERE rowid=?", [(x,) for x in old])
    c.executemany("INSERT INTO t VALUES(?,?,?)", new.values())
    if data is not None:
        c.executemany("DELETE FROM v WHERE cve=?", [(x,) for x in new])
        c.executemany("INSERT INTO v VALUES(?,?,?,?,?,?,?,?,?,?,?)", data)


def build(path, files):
    tmp = path + ".teil"
    if os.path.exists(tmp):
        os.remove(tmp)
    c = sqlite3.connect(tmp)
    c.execute("CREATE VIRTUAL TABLE t USING fts5(cve UNINDEXED, date UNINDEXED, text)")
    c.execute("CREATE TABLE v(vendor,product,edition,cve,date,score,lo,lox,hi,hix,exact)")
    for f in files:
        data, words = nvd(f)
        if os.path.basename(f).startswith("modified"):
            put(c, words, data)
            continue
        c.executemany("INSERT INTO t VALUES(?,?,?)", words)
        c.executemany("INSERT INTO v VALUES(?,?,?,?,?,?,?,?,?,?,?)", data)
        if f == files[0]:
            c.execute("CREATE INDEX i ON v(cve)")
    c.execute("CREATE INDEX p ON v(product)")
    c.execute("CREATE TABLE info(date)")
    c.execute("INSERT INTO info VALUES(?)", (datetime.date.today().isoformat(),))
    n = c.execute("SELECT count(*) FROM v").fetchone()[0]
    c.commit()
    c.execute("VACUUM")
    c.close()
    if n < 1000:
        raise RuntimeError("Die Schwachstellen-Datenbank ist unvollständig.")
    os.replace(tmp, path)
    return n


def file():
    return paths.data("schwachstellen.db")


def update(path, say=lambda t: None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="holynvd") as folder:
        return _update(path, folder, say)


def fetch(url, file=None):
    with net.download(url) as r:
        if file is None:
            return r.read(200 * 2 ** 20)
        with open(file, "wb") as o:
            while b := r.read(1 << 20):
                o.write(b)


def newest(c, since, say):
    """Daily packages since the last state and the latest hourly package of today."""
    now = datetime.datetime.now(datetime.timezone.utc)
    day, count = max(since, now.date() - datetime.timedelta(days=8)), 0
    while day < now.date():
        say(f"Neueste CVE-Einträge werden geladen: {day}")
        try:
            put(c, w := cvelist(fetch(CVELIST.format(day, "at_end_of_day", "end_of_day"))))
            count += len(w)
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
        day += datetime.timedelta(days=1)
    for h in range(now.hour, -1, -1):
        try:
            put(c, w := cvelist(fetch(CVELIST.format(now.date(), f"{h:02}00Z", f"{h:02}00Z"))))
            return count + len(w)
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    return count


def refresh(path, say=lambda t: None, hours=6):
    """Small update before a check. Without internet the old state stays valid."""
    if not os.path.isfile(path) or time.time() - os.path.getmtime(path) < hours * 3600:
        return False
    since = datetime.date.fromisoformat(stand(path))
    late = (datetime.date.today() - since).days > 7
    c = sqlite3.connect(path)
    try:
        with tempfile.TemporaryDirectory(prefix="holynvd") as t:
            for y in ([*range(since.year, datetime.date.today().year + 1)] if late else []) + ["modified"]:
                say(f"Schwachstellen-Datenbank wird geladen: {y}")
                f = os.path.join(t, "x.json.gz")
                fetch(FEED.format(y), f)
                data, words = nvd(f)
                put(c, words, data)
        newest(c, since - datetime.timedelta(days=2), say)
        c.execute("UPDATE info SET date=?", (datetime.date.today().isoformat(),))
        c.commit()
        os.utime(path)
        return True
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, sqlite3.Error):
        c.rollback()
        return False
    finally:
        c.close()


def _update(path, folder, say):
    files = []
    for y in [*range(FIRST, datetime.date.today().year + 1), "modified"]:
        say(f"Schwachstellen-Datenbank wird geladen: {y}")
        f = os.path.join(folder, f"{y}.json.gz")
        fetch(FEED.format(y), f)
        files.append(f)
    say("Schwachstellen-Datenbank wird aufgebaut")
    n = build(path, files)
    refresh(path, say, 0)
    return n


def stand(path):
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return c.execute("SELECT date FROM info").fetchone()[0]
    finally:
        c.close()


def search(path, words, phrase=False):
    """Full-text search in the descriptions, entirely on this PC."""
    if not os.path.isfile(path):
        raise RuntimeError("Die Schwachstellen-Datenbank fehlt noch. Lade sie unter „Programme“ einmal herunter.")
    parts = re.findall(r"[A-Za-z0-9]+", words)
    q = f'"{" ".join(parts)}"' if phrase and parts else " ".join(f'"{w}"' for w in parts)
    if not q:
        return []
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return [{"id": a, "date": b, "text": d, "url": "https://nvd.nist.gov/vuln/detail/" + a}
                for a, b, d in c.execute("SELECT cve, date, text FROM t WHERE t MATCH ? ORDER BY date DESC LIMIT 50", (q,))]
    finally:
        c.close()


# vendors whose name in the database differs from the installer
ALIAS = {"rarlab": "winrar", "piriform": "ccleaner", "the_document_foundation": "documentfoundation", "libreoffice": "libreoffice", "gimp": "gimp", "python": "python"}
NOISE = r"\((?:x64|x86|64-bit|32-bit|user|machine|[a-z]{2}(?:-[a-z]{2})?|x64 [a-z-]+|x86 [a-z-]+|x64 edition)\)|\b(?:x64|x86|64-bit|32-bit|win64|win32|version|edition)\b|\bv?\d+(?:\.\d+)+\S*"


def names(program):
    """Possible product names in CPE spelling, with and without the vendor in front."""
    n = re.sub(NOISE, " ", program["name"].lower())
    n = re.sub(r"[^a-z0-9+.-]+", " ", n).strip(" -.")
    words, out = n.split(), set()
    firm = re.sub(r"[^a-z0-9 -]", "", program["company"].lower()).split()
    for w in (words, words[1:] if words and firm and words[0] == firm[0] else words):
        for x in (w, w[:-1] if w and w[-1].isdigit() else w):
            if x:
                out |= {"_".join(x), "-".join(x), "".join(x)}
    return {x for x in out if len(x) > 1}


def lookup(path, program):
    """All known vulnerabilities for exactly this version. Vendor, product and version must match."""
    mine = ver(program["version"])
    if not mine or not os.path.isfile(path):
        return []
    squash = lambda x: re.sub(r"[^a-z0-9]", "", x.lower().replace("+", "plus"))
    who = squash(f"{program['company']} {program['name']}")
    out = {}
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        ns = names(program)
        q = f"SELECT * FROM v WHERE product IN ({','.join('?' * len(ns))})"
        for vendor, _, edition, cve, date, score, lo, lox, hi, hix, exact in c.execute(q, list(ns)):
            short = ALIAS.get(vendor, squash(vendor))
            if short not in who or edition in ("android", "iphone_os", "macos", "linux", "mac_os_x"):
                continue
            if exact:
                e = ver(exact)
                hit = bool(e) and len(e) > 1 and cmp(mine, e) == 0 and re.fullmatch(r"[\d.]+", exact)
            else:
                h, l = ver(hi), ver(lo) if lo else None
                if not h or (l and cmp(mine, l) < (1 if lox else 0)):
                    continue
                hit = cmp(mine, h) < (0 if hix else 1)
            if hit:
                out[cve] = {"id": cve, "date": date, "score": score, "fixed": hi if hix else ""}
    finally:
        c.close()
    return sorted(out.values(), key=lambda x: (-(x["score"] or 0), x["id"]))
