"""Everything around reporting: evidence package, deadlines, CVE lookup, vendor contacts. Sends nothing to vendors."""
import datetime, hashlib, json, os, re, zipfile
import full, report, severity, vulndb

# part of the vendor name, display name, page for reports, e-mail (only if confirmed on that page)
CONTACTS = [
    ("advanced micro devices", "AMD", "https://www.amd.com/en/resources/product-security.html", ""),
    ("amd", "AMD", "https://www.amd.com/en/resources/product-security.html", ""),
    ("nvidia", "NVIDIA", "https://www.nvidia.com/en-us/security/report-vulnerability/", "psirt@nvidia.com"),
    ("microsoft", "Microsoft", "https://msrc.microsoft.com/report/vulnerability", ""),
    ("asustek", "ASUS", "https://www.asus.com/security-advisory/", ""),
    ("asus", "ASUS", "https://www.asus.com/security-advisory/", ""),
    ("broadcom", "Broadcom", "https://www.broadcom.com/support/resources/product-security-center", ""),
    ("qualcomm", "Qualcomm", "https://www.qualcomm.com/company/product-security", ""),
    ("intel", "Intel", "https://www.intel.com/content/www/us/en/security-center/vulnerability-handling-guidelines.html", "secure@intel.com"),
    ("lenovo", "Lenovo", "https://www.lenovo.com/hk/en/product-security/reporting-a-vulnerability/", "psirt@lenovo.com"),
    ("giga-byte", "Gigabyte", "https://www.gigabyte.com/security/vulnerability-disclosure-policy", ""),
    ("gigabyte", "Gigabyte", "https://www.gigabyte.com/security/vulnerability-disclosure-policy", ""),
    ("micro-star", "MSI", "https://www.msi.com/support/security-advisory", ""),
    ("msi", "MSI", "https://www.msi.com/support/security-advisory", ""),
    ("corsair", "Corsair", "https://www.corsair.com/us/en/s/security", "security@corsair.com"),
]
FALLBACK = ("CERT/CC", "https://www.kb.cert.org/vuls/report/", "")
DAYS = 90
FILLER = {"driver", "treiber", "for", "windows", "kernel", "mode", "the", "and", "inc", "corporation", "system", "device", "service", "software"}


def contact(driver):
    who = f"{driver.get('company') or ''} {driver.get('signer') or ''}".lower()
    for part, name, url, mail in CONTACTS:
        if re.search(rf"\b{re.escape(part)}\b", who):
            return {"name": name, "url": url, "mail": mail, "exact": True}
    return dict(zip(("name", "url", "mail"), FALLBACK)) | {"exact": False}


def search_words(driver):
    """Search words from vendor and description, never details of a finding."""
    c, words = contact(driver), []
    for w in re.findall(r"[A-Za-z][A-Za-z0-9-]{2,}", (c["name"] + " " if c["exact"] else "") + (driver.get("description") or "")):
        if w.lower() not in FILLER and w.lower() not in [x.lower() for x in words]:
            words.append(w)
    return " ".join(words[:4]) or os.path.splitext(driver.get("name") or "")[0]


def cves(words, path):
    """Searches the local database only. No search word leaves the PC."""
    if not words.strip():
        raise ValueError("Bitte einen Suchbegriff eingeben.")
    return vulndb.search(path, words)


SAME = {"CWE-125": r"out.of.bounds|out.of.range|over.?read|length|buffer", "CWE-119": r"overflow|out.of.bounds|out.of.range|memory corruption|buffer",
        "CWE-121": r"overflow|buffer|stack", "CWE-415": r"double free|use.after.free|memory corruption", "CWE-822": r"pointer|input validation",
        "CWE-200": r"address|information|disclos|leak|uninitiali", "CWE-20": r"input validation|null pointer|crash|denial of service|availability"}


def entries(d, path):
    """All public entries that mention the product or file name of this driver."""
    found, words, name = {}, search_words(d), d.get("name") or ""
    stem = os.path.splitext(name)[0]
    if len(words.split()) > 1:  # a single word would be too vague
        found |= {c["id"]: c for c in vulndb.search(path, words)}
    if len(stem) > 3:  # file name only as an exact sequence, e.g. "example sys"
        found |= {c["id"]: c for c in vulndb.search(path, name, True)}
    return sorted(found.values(), key=lambda c: c["date"], reverse=True)


def known(r, path):
    """Is the finding already public? Purely local. "No entry" explicitly does not mean "new"."""
    d, k = r["driver"], severity.kind(r)
    if not k:
        return None
    if d.get("status") == "Bekannt":
        return {"state": "ja", "head": "Ja, dieser Treiber steht schon auf einer öffentlichen Liste", "money": "Geld ist hier sehr unwahrscheinlich.", "hits": [], "date": ""}
    if not os.path.isfile(path):
        return {"state": "offen", "head": "Noch nicht geprüft, die Schwachstellen-Datenbank fehlt", "money": "Lade sie unter „Programme“ einmal herunter.", "hits": [], "date": ""}
    hits = entries(d, path)
    for c in hits:
        c["same"] = bool(re.search(SAME.get(k[1], "$^"), c["text"], re.I))
    hits.sort(key=lambda c: not c["same"])
    date = vulndb.stand(path)
    if any(c["same"] for c in hits):
        return {"state": "vielleicht", "head": "Vielleicht, es gibt ähnliche Einträge zu diesem Produkt", "money": "Lies die Einträge. Beschreibt einer deinen Fehler, gibt es meist kein Geld mehr.", "hits": hits, "date": date}
    if hits:
        return {"state": "vielleicht", "head": "Es gibt Einträge zu diesem Produkt, aber zu anderen Fehlerarten", "money": "Ob es Geld gibt, ist offen. Prüfe zuerst die Seite des Herstellers.", "hits": hits, "date": date}
    return {"state": "nein", "head": "Kein Eintrag gefunden. Das beweist nicht, dass der Fehler neu ist", "money": "Ob es Geld gibt, ist offen. Prüfe zuerst die Seite des Herstellers.", "hits": [], "date": date}


def deadline(reported, today=None):
    """Common disclosure period: 90 days from the report."""
    today = today or datetime.date.today()
    end = datetime.date.fromisoformat(reported) + datetime.timedelta(DAYS)
    left = (end - today).days
    if left < 0:
        note = f"Frist seit {-left} Tagen abgelaufen. Vor einer Veröffentlichung noch einmal nachfragen."
    elif left <= 14:
        note = f"Noch {left} Tage. Jetzt beim Hersteller nach dem Stand fragen."
    else:
        note = f"Noch {left} Tage bis {end:%d.%m.%Y}. Bis dahin nichts veröffentlichen."
    return {"end": end.isoformat(), "left": left, "note": note}


def package(path, driver, r, values):
    """Evidence package for the vendor as a ZIP. Contains checksums of all files."""
    with open(driver["path"], "rb") as f:
        binary = f.read()
    if driver.get("sha256") and hashlib.sha256(binary).hexdigest() != driver["sha256"]:
        raise ValueError("Die Treiberdatei hat sich seit der Prüfung geändert. Bitte neu prüfen.")
    vm = r.get("vm", {})
    log = {"verdict": r["verdict"], "date": r["date"], "vm": vm, "ioctls": r["code"].get("ioctls", []),
           "patterns": [{k: v for k, v in p.items() if k != "code"} for p in r["code"].get("patterns", [])]}
    files = {
        "bericht-de.md": report.build(driver, values, "vendor", "de").encode(),
        "report-en.md": report.build(driver, values, "vendor", "en").encode(),
        "analyse.txt": report.redact(full.text(r)).encode(),
        "protokoll.json": report.redact(json.dumps(log, ensure_ascii=False, indent=2)).encode(),
        "treiber/" + os.path.basename(driver["path"]): binary}
    files["SHA256SUMS.txt"] = "".join(f"{hashlib.sha256(b).hexdigest()}  {n}\n" for n, b in files.items()).encode()
    tmp = path + ".teil"
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in files.items():
            z.writestr(n, b)
    os.replace(tmp, path)
    return list(files)
