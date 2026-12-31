"""Looks for the tools Holy.sys needs. Downloads nothing and changes nothing about them."""
import ctypes, glob, json, os, re, shutil, zipfile
import deep, fuzz

PAGES = {"ghidra": "https://github.com/NationalSecurityAgency/ghidra/releases",
         "java": "https://adoptium.net/temurin/releases/?version=25&os=windows&arch=x64&package=jdk",
         "qemu": "https://www.qemu.org/download/#windows",
         "windows": "https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-iot-enterprise-ltsc",
         "7zip": "https://www.7-zip.org/"}
ZIPS = {"ghidra": "ghidra_*_PUBLIC_*.zip", "java25": "OpenJDK25U-jdk_x64_windows_*.zip"}
SPACE = 45  # GB for two Windows images, the frozen state and working copies


def hypervisor():
    """Is the Windows Hypervisor Platform enabled? Without it the test VMs are too slow."""
    try:
        there, size = ctypes.c_uint32(0), ctypes.c_uint32(0)
        code = ctypes.WinDLL("WinHvPlatform.dll").WHvGetCapability(0, ctypes.byref(there), 4, ctypes.byref(size))
        return code == 0 and there.value == 1
    except (OSError, AttributeError):
        return False


def free_gb(path):
    while not os.path.isdir(path):
        path = os.path.dirname(path)
    return shutil.disk_usage(path).free // 2 ** 30


def found(fn):
    try:
        return fn()
    except RuntimeError:
        return None


def check():
    """One row per requirement: key, name, present, explanation, mandatory."""
    try:
        tools, why = deep.find_tools(), ""
    except RuntimeError as e:
        tools, why = None, str(e)
    qemu, vm = found(lambda: fuzz.qemu("qemu-system-x86_64")), fuzz.ready()
    gb = free_gb(os.path.dirname(fuzz.image()))
    rows = [("ghidra", "Ghidra", bool(deep.ghidras()), "Liest den Code der Treiber. ZIP herunterladen, das Entpacken macht Holy.sys."),
            ("java", "Java", bool(tools), "Wird von Ghidra gebraucht." + (f" {why}" if why and deep.ghidras() else "")),
            ("qemu", "QEMU", bool(qemu), "Betreibt die abgeschottete Test-VM. Bitte normal installieren."),
            ("hypervisor", "Windows-Hypervisor-Plattform", hypervisor(), "Macht die Test-VM schnell. Einschalten unter „Windows-Features aktivieren oder deaktivieren“, danach neu starten."),
            ("space", "Freier Speicherplatz", vm or gb >= SPACE, f"{gb} GB frei, zum Einrichten sind {SPACE} GB nötig."),
            ("vm", "Test-VM", vm, "Baut Holy.sys selbst. Dafür brauchst du nur die Windows-Testversion von Microsoft (ISO-Datei).")]
    return [dict(key=a, name=b, ok=c, text=d) for a, b, c, d in rows]


def unpack(say=lambda t: None):
    """Unpacks downloaded ZIP files of Ghidra and Java into the folder of Holy.sys."""
    for kind, pattern in ZIPS.items():
        if deep.ghidras() if kind == "ghidra" else deep.javas():
            continue
        zips = [z for d in deep.places() for z in glob.glob(os.path.join(glob.escape(d), pattern))]
        if not zips:
            continue
        zips.sort(key=os.path.getmtime)
        say(f"{os.path.basename(zips[-1])} wird entpackt")
        out = os.path.join(deep.tool_dirs()[0], kind)
        part = out + ".teil"
        shutil.rmtree(part, ignore_errors=True)
        try:
            with zipfile.ZipFile(zips[-1]) as z:
                z.extractall(part)
        except zipfile.BadZipFile:
            shutil.rmtree(part, ignore_errors=True)
            raise RuntimeError(f"{os.path.basename(zips[-1])} ist beschädigt. Bitte noch einmal herunterladen.") from None
        shutil.rmtree(out, ignore_errors=True)
        os.replace(part, out)


def remember(folder):
    """Remembers a folder chosen by the user that should be searched."""
    os.makedirs(os.path.dirname(deep.places_file()), exist_ok=True)
    known = [p for p in deep.extra() if p != folder] + [folder]
    with open(deep.places_file(), "w", encoding="utf-8") as f:
        json.dump(known, f)


def isos():
    """Windows images from the usual folders, newest first."""
    files = [p for d in deep.places() for p in glob.glob(os.path.join(glob.escape(d), "*.iso"))
             if re.search(r"win|x64fre|ltsc", os.path.basename(p), re.I) and os.path.getsize(p) > 3 * 2 ** 30]
    return sorted(set(files), key=os.path.getmtime, reverse=True)
