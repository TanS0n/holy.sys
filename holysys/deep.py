"""Runs Ghidra in the background and rates the result. The driver is only read."""
import glob, hashlib, json, os, re, shutil, subprocess, sys, tempfile
import paths


def tool_dirs():
    here = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
    return [paths.data("tools"), os.path.join(os.path.dirname(here), "tools")]


def places_file():
    return paths.data("ordner.json")


def extra():
    """Search folders chosen by the user."""
    try:
        with open(places_file(), encoding="utf-8") as f:
            return [p for p in json.load(f) if isinstance(p, str)]
    except (OSError, ValueError):
        return []


def places():
    """Folders where tools and downloads usually live."""
    home, program = os.path.expanduser("~"), os.environ.get("ProgramFiles", "")
    all_ = [*tool_dirs(), *extra(), *(os.path.join(home, d) for d in ("Downloads", "Desktop", "Documents")), program,
            *(os.path.join(program, d) for d in ("Eclipse Adoptium", "Java", "Microsoft"))]
    return [d for d in dict.fromkeys(all_) if os.path.isdir(d)]


def _version(path, key):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            m = re.search(rf'^{re.escape(key)}="?([\d.]+)', f.read(), re.M)
    except OSError:
        return (0,)
    return tuple(int(x) for x in m[1].split(".") if x) if m else (0,)


def _find(*tails):
    return {os.path.normpath(p) for d in places() for tail in tails for p in glob.glob(os.path.join(glob.escape(d), tail))}


def ghidras():
    """Ghidra folders found, as (version, required Java, folder), newest first."""
    tail, out = os.path.join("support", "analyzeHeadless.bat"), []
    for p in _find(tail, os.path.join("ghidra_*", tail), os.path.join("ghidra*", "ghidra_*", tail)):
        folder = os.path.dirname(os.path.dirname(p))
        info = os.path.join(folder, "Ghidra", "application.properties")
        out.append((_version(info, "application.version"), _version(info, "application.java.min")[0], folder))
    return sorted(out, reverse=True)


def javas():
    """Java folders (JDK) found, as (version, folder), newest first."""
    tail = os.path.join("bin", "javac.exe")
    found = _find(tail, os.path.join("jdk*", tail), os.path.join("java*", "jdk*", tail))
    if home := os.environ.get("JAVA_HOME"):
        found |= {p for p in [os.path.join(home, tail)] if os.path.isfile(p)}
    folders = {os.path.dirname(os.path.dirname(p)) for p in found}
    return sorted(((_version(os.path.join(f, "release"), "JAVA_VERSION"), f) for f in folders), reverse=True)


def find_tools():
    g = ghidras()
    if not g:
        raise RuntimeError("Ghidra wurde nicht gefunden.")
    _, need, folder = g[0]
    java = next((f for v, f in javas() if v[0] >= need), None)
    if not java:
        raise RuntimeError(f"Java {need or 25} oder neuer wurde nicht gefunden.")
    return os.path.join(folder, "support", "analyzeHeadless.bat"), java


def cache_file(path):
    """The same driver and the same analysis script give the same result. Both are part of the name."""
    h = hashlib.sha256()
    for p in (path, paths.base("ghidra", "HolyAnalyze.java")):
        with open(p, "rb") as f:
            h.update(hashlib.sha256(f.read()).digest())
    return paths.data("analyse", h.hexdigest() + ".json")


def analyze(path, analysis=300, reading=120):
    known = cache_file(path)
    try:
        with open(known, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        pass
    r = _analyze(path, analysis, reading)
    if r.get("complete") and not r["analysis_timed_out"]:  # remember complete results only
        try:
            os.makedirs(os.path.dirname(known), exist_ok=True)
            with open(known + ".teil", "w", encoding="utf-8") as f:
                json.dump(r, f)
            os.replace(known + ".teil", known)
        except OSError:
            pass
    return r


def _analyze(path, analysis, reading):
    bat, java = find_tools()
    with tempfile.TemporaryDirectory(prefix="holydeep", ignore_cleanup_errors=True) as t:
        sample = os.path.join(t, "treiber.sys")
        shutil.copyfile(path, sample)
        t = os.path.realpath(t)
        sample, out = os.path.join(t, "treiber.sys"), os.path.join(t, "out.json")
        opts = " ".join(f'"-Dapplication.{k}dir={os.path.join(t, k)}"' for k in ("settings", "cache", "temp"))
        for k in ("settings", "cache", "temp", "home"):
            os.mkdir(os.path.join(t, k))
        env = dict(os.environ, JAVA_HOME=java, JAVA_TOOL_OPTIONS=opts + f' "-Duser.home={os.path.join(t, "home")}"')
        p = subprocess.Popen([bat, t, "p", "-import", sample, "-scriptPath", paths.base("ghidra"),
                              "-postScript", "HolyAnalyze.java", out, str(reading), "-deleteProject",
                              "-analysisTimeoutPerFile", str(analysis)], env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                             errors="replace", creationflags=paths.NOWIN)
        try:
            log, _ = p.communicate(timeout=analysis + reading + 180)
        except subprocess.TimeoutExpired:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True, creationflags=paths.NOWIN)
            p.communicate()
            raise RuntimeError("Die Analyse hat zu lange gedauert.")
        if not os.path.isfile(out):
            raise RuntimeError("Ghidra lieferte kein Ergebnis:\n" + log[-1500:])
        with open(out, encoding="utf-8") as f:
            r = json.load(f)
        r["analysis_timed_out"] = "timed out" in log.lower()
        return r


def judge(r):
    """Verdict from the code alone. It can never be "confirmed"."""
    if not r["dispatch"]:
        return "Nicht testbar", "Es wurde keine Stelle gefunden, an der der Treiber Anfragen annimmt."
    open_ = [f for f in r["findings"] if not f["check_seen"]]
    if r.get("patterns"):
        p = max(r["patterns"], key=lambda p: p["position"])
        more = f" Insgesamt {len(r['patterns'])} solche Stellen." if len(r["patterns"]) > 1 else ""
        if p.get("neither"):
            return "Hinweis im Code", f"Bei {p['offset']} benutzt der Treiber einen Zeiger des Programms, ohne dass eine Prüfung erkennbar ist.{more}"
        return "Hinweis im Code", (f"Bei {p['offset']} liest der Treiber die Eingabe an Position {p['position']}, "
                                   f"ohne dass eine Längenprüfung erkennbar ist.{more}")
    if open_:
        return "Hinweis im Code", f"{len(open_)} riskante Stellen sind über Anfragen erreichbar, ohne dass eine Prüfung erkennbar ist."
    if not r["complete"] or r["analysis_timed_out"]:
        return "Unvollständig", "Der Treiber ist zu groß für die eingestellte Zeit."
    return "Nichts gefunden", "Keine ungeprüfte riskante Stelle erkannt. Das ist keine Garantie."


if __name__ == "__main__":
    r = analyze(sys.argv[1])
    print(os.path.basename(sys.argv[1]), judge(r), {k: v for k, v in r.items() if k not in ("findings", "patterns", "blocks")})
    for p in r["patterns"]:
        print("   MUSTER", p["offset"], "Position", p["position"], "Länge übergeben:", p["length_passed"])
    for f in r["findings"][:15]:
        print("  ", f["offset"], f["risky"], f["path"], "Prüfung" if f["check_seen"] else "KEINE Prüfung erkannt")
