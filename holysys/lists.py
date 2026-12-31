"""Loads, condenses and updates the two public driver lists."""
import net
import paths
import datetime, io, json, os, re, sys, zipfile
import xml.etree.ElementTree as ET

LOL_URL = "https://www.loldrivers.io/api/drivers.json"
MS_URL = "https://aka.ms/VulnerableDriverBlockList"
HEX = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
NAME_ATTRS = ("FileName", "ProductName", "InternalName", "FileDescription")


def user_file():
    return paths.data("lists.json")


def bundled_file():
    return paths.base("lists.json")


def compact(lol_bytes, ms_zip_bytes):
    hashes = {}
    for e in json.loads(lol_bytes):
        samples = e.get("KnownVulnerableSamples") or []
        name = next((t for t in e.get("Tags") or [] if t), "") or "unbenannt"
        info = {"source": "LOLDrivers", "name": name, "category": e.get("Category", ""),
                "url": f"https://www.loldrivers.io/drivers/{e['Id']}/"}
        for s in samples:
            auth = s.get("Authentihash") or {}
            for h in (s.get("SHA256"), s.get("SHA1"), auth.get("SHA256"), auth.get("SHA1")):
                h = str(h or "").strip().lower()
                if HEX.match(h):
                    hashes.setdefault(h, info)
    lol_count = len(hashes)
    with zipfile.ZipFile(io.BytesIO(ms_zip_bytes)) as z:
        xml = next(n for n in z.namelist() if n.endswith("DriverPolicy_Enforced.xml"))
        root = ET.fromstring(z.read(xml))
    rules, ms_count = [], 0
    for r in root.iter():
        tag = r.tag.split("}")[-1]
        if tag not in ("Deny", "FileAttrib"):
            continue
        h = r.get("Hash", "").lower()
        if tag == "Deny" and HEX.match(h):
            ms_count += 1
            hashes.setdefault(h, {"source": "Microsoft-Blockliste", "name": r.get("FriendlyName", ""),
                                  "category": "blocked", "url": ""})
            continue
        field = next((a for a in NAME_ATTRS if r.get(a)), None)
        if field and r.get(field) != "*":
            ms_count += 1
            rules.append({"deny": tag == "Deny", "field": field, "value": r.get(field).lower(),
                          "min": r.get("MinimumFileVersion"), "max": r.get("MaximumFileVersion")})
    if lol_count < 1000 or ms_count < 500:
        raise ValueError("Die geladenen Listen sind unvollständig.")
    return {"date": datetime.date.today().isoformat(), "hashes": hashes, "rules": rules}


def save(data, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(path + ".tmp", path)


def load():
    found = []
    for p in (user_file(), bundled_file()):
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            d["date"], d["hashes"], d["rules"]
            found.append(d)
        except (OSError, ValueError, KeyError, TypeError):
            pass
    if not found:
        raise RuntimeError("Keine Treiberliste gefunden. Bitte zuerst die Listen aktualisieren.")
    return max(found, key=lambda d: d["date"])


def _get(url):
    with net.download(url, 60) as r:
        return r.read(200_000_000)


def update():
    data = compact(_get(LOL_URL), _get(MS_URL))
    save(data, user_file())
    return data


if __name__ == "__main__":
    with open(sys.argv[1], "rb") as a, open(sys.argv[2], "rb") as b:
        d = compact(a.read(), b.read())
    save(d, bundled_file())
    print(len(d["hashes"]), "Hashes,", len(d["rules"]), "Namensregeln")
