"""First start: downloads missing tools from their official sources, but only after the user has agreed."""
import ctypes, hashlib, json, os, re, shutil
import deep, needs, net

GHIDRA = "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest"
JAVA = "https://api.adoptium.net/v3/assets/latest/25/hotspot?architecture=x64&image_type=jdk&os=windows"
QEMU = "https://qemu.weilnetz.de/w64/"
RESERVE = 2 * 2 ** 30  # room for unpacking and the installation


def _read(url):
    with net.download(url, 30) as r:
        return r.read(20_000_000).decode("utf-8")


def _ghidra():
    a = next(a for a in json.loads(_read(GHIDRA))["assets"] if re.fullmatch(r"ghidra_[\d.]+_PUBLIC_\d+\.zip", a["name"]))
    return dict(name="Ghidra", file=a["name"], url=a["browser_download_url"], size=a["size"], source="github.com/NationalSecurityAgency",
                algo="sha256", hash=a["digest"].removeprefix("sha256:"))


def _java():
    p = next(r["binary"]["package"] for r in json.loads(_read(JAVA)) if r["binary"]["package"]["name"].endswith(".zip"))
    return dict(name="Java", file=p["name"], url=p["link"], size=p["size"], source="adoptium.net", algo="sha256", hash=p["checksum"])


def _qemu():
    name = max(re.findall(r"qemu-w64-setup-\d{8}(?=\.exe)", _read(QEMU)))
    with net.download(QEMU + name + ".exe", 30) as r:  # only the size, nothing is read
        size = int(r.headers["Content-Length"])
    return dict(name="QEMU", file=name + ".exe", url=QEMU + name + ".exe", size=size, source="qemu.weilnetz.de",
                algo="sha512", hash=_read(QEMU + name + ".sha512").split()[0])


SOURCES = {"ghidra": _ghidra, "java": _java, "qemu": _qemu}


def missing():
    """Tools that are not on this PC. Only these are offered."""
    state = {r["key"]: r["ok"] for r in needs.check()}
    if not state["java"] and any(v[0] >= 25 for v, _ in deep.javas()):
        state["java"] = True  # Java is there, only Ghidra is missing
    return [k for k in SOURCES if not state[k]]


def offers(keys):
    """Asks the official sources for file, size and checksum of the current version."""
    try:
        found = [SOURCES[k]() | {"key": k} for k in keys]
    except (OSError, ValueError, KeyError, IndexError, StopIteration, AttributeError) as e:
        raise RuntimeError("Die Download-Seiten sind gerade nicht erreichbar. Bitte später noch einmal versuchen.") from e
    if not all(re.fullmatch(r"[0-9a-fA-F]{%d}" % (64 if o["algo"] == "sha256" else 128), o["hash"]) for o in found):
        raise RuntimeError("Zu einer Datei fehlt die Prüfsumme. Holy.sys lädt sie deshalb nicht herunter.")
    return found


def _load(o, path, say, stop):
    digest, got, shown = hashlib.new(o["algo"]), 0, -1
    with net.download(o["url"], 60) as r, open(path, "wb") as f:
        while part := r.read(2 ** 20):
            if stop():
                raise RuntimeError("Download abgebrochen.")
            f.write(part)
            digest.update(part)
            got += len(part)
            if got > o["size"]:
                break
            if (p := got * 100 // o["size"]) != shown:
                shown = p
                say(f"{o['name']} wird heruntergeladen: {p} %")
    if got != o["size"] or digest.hexdigest() != o["hash"].lower():
        raise RuntimeError(f"Die Prüfsumme von {o['file']} stimmt nicht. Die Datei wurde gelöscht und nicht benutzt.")


class _Run(ctypes.Structure):
    _fields_ = [("size", ctypes.c_ulong), ("mask", ctypes.c_ulong), ("hwnd", ctypes.c_void_p), ("verb", ctypes.c_wchar_p), ("file", ctypes.c_wchar_p),
                ("params", ctypes.c_wchar_p), ("folder", ctypes.c_wchar_p), ("show", ctypes.c_int), ("inst", ctypes.c_void_p), ("idlist", ctypes.c_void_p),
                ("cls", ctypes.c_wchar_p), ("key", ctypes.c_void_p), ("hot", ctypes.c_ulong), ("icon", ctypes.c_void_p), ("process", ctypes.c_void_p)]


def _install(path):
    """Runs the QEMU installer. Windows itself asks for permission first."""
    x = _Run(mask=0x40, verb="runas", file=path, params="/S", show=1)  # 0x40: keep the process handle
    x.size = ctypes.sizeof(x)
    shell, kernel = ctypes.WinDLL("shell32", use_last_error=True), ctypes.WinDLL("kernel32")
    if not shell.ShellExecuteExW(ctypes.byref(x)) or not x.process:
        raise RuntimeError("QEMU wurde nicht installiert, weil die Windows-Abfrage nicht bestätigt wurde.")
    handle = ctypes.c_void_p(x.process)
    done = kernel.WaitForSingleObject(handle, 600_000) == 0
    kernel.CloseHandle(handle)
    if not done:
        raise RuntimeError("Die Installation von QEMU dauert ungewöhnlich lange. Bitte später auf „Neu suchen“ klicken.")


def get(found, say=lambda t: None, stop=lambda: False):
    """Downloads, verifies and sets up. A file with a wrong checksum is deleted and never used."""
    folder = deep.tool_dirs()[0]
    os.makedirs(folder, exist_ok=True)
    if shutil.disk_usage(folder).free < 3 * sum(o["size"] for o in found) + RESERVE:
        raise RuntimeError("Für die Downloads ist zu wenig Speicherplatz frei.")
    for o in found:
        final = os.path.join(folder, o["file"])
        part = final + ".teil"
        try:
            _load(o, part, say, stop)
            os.replace(part, final)
            if o["key"] == "qemu":
                say("QEMU wird installiert. Bitte die Windows-Abfrage bestätigen.")
                _install(final)
            else:
                needs.unpack(say)
        except OSError as e:
            raise RuntimeError(f"{o['name']} konnte nicht geladen werden: {e}") from e
        finally:
            for p in (part, final):
                if os.path.isfile(p):
                    os.remove(p)
    if left := [o["name"] for o in found if o["key"] in missing()]:
        raise RuntimeError(f"Nach der Einrichtung fehlt noch: {', '.join(left)}")
