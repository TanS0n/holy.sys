"""Severity of a finding according to CVSS 3.1. Rates only what the test has proven."""
import math

W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44}, "PR": {"N": .85, "L": .62, "H": .27},
     "UI": {"N": .85, "R": .62}, "C": {"H": .56, "L": .22, "N": 0}, "I": {"H": .56, "L": .22, "N": 0}, "A": {"H": .56, "L": .22, "N": 0}}


def cvss(vector):
    """Base score by the official formula, for unchanged scope (S:U)."""
    v = dict(x.split(":") for x in vector.split("/"))
    if v["S"] != "U":
        raise ValueError("Nur S:U wird unterstützt")
    impact = 6.42 * (1 - (1 - W["C"][v["C"]]) * (1 - W["I"][v["I"]]) * (1 - W["A"][v["A"]]))
    if impact <= 0:
        return 0.0
    ease = 8.22 * W["AV"][v["AV"]] * W["AC"][v["AC"]] * W["PR"][v["PR"]] * W["UI"][v["UI"]]
    n = round(min(impact + ease, 10) * 100000)
    return n / 100000 if n % 10000 == 0 else (math.floor(n / 10000) + 1) / 10


def level(score):
    return "kritisch" if score >= 9 else "hoch" if score >= 7 else "mittel" if score >= 4 else "niedrig" if score > 0 else "keine"


PROGRAMS = {  # vendor, page with the rules
    "AMD": "https://app.intigriti.com/programs/amd/amd", "Intel": "https://www.intel.com/content/www/us/en/security-center/bug-bounty-program.html",
    "Microsoft": "https://www.microsoft.com/msrc/bounty"}
BROKER = ("Zero Day Initiative", "https://www.zerodayinitiative.com/")


def kind(r):
    """Bug type with CWE number. Without clear evidence it stays a general classification."""
    vm = r["vm"]
    q, code = vm.get("request"), vm.get("bugcheck")
    if not q:
        return ("Kernel-Adressen in der Antwort", "CWE-200") if vm.get("leaks") else None
    if q.get("ptr"):
        return "Ungeprüfter Zeiger vom Programm (METHOD_NEITHER)", "CWE-822"
    at = [int(x, 16) for x in [vm.get("location", "") or ""] if x.startswith("+") and " " not in x]
    if code == "0x50" and at and any(0 <= at[0] - int(p["offset"], 16) < p.get("size", 0) and q["in_size"] <= p["position"]
                                     for p in r["code"].get("patterns", [])):
        return "Lesen hinter dem Ende der Eingabe", "CWE-125"
    if code in ("0xc1", "0xcd", "0x19"):
        return "Schreiben oder Lesen über das Ende eines Speicherblocks", "CWE-119"
    if code == "0xf7":
        return "Überlauf auf dem Stapelspeicher", "CWE-121"
    if code == "0xc2":
        return "Fehlerhafte Speicherfreigabe", "CWE-415"
    return "Fehlende Prüfung der Eingabe", "CWE-20"


def rate(r, vendor):
    vm, k = r["vm"], kind(r)
    if not k or r["verdict"] not in ("Fehler bestätigt", "Starker Hinweis"):
        return None
    crash = bool(vm.get("request"))
    user = vm.get("user") if crash else any(x["user"] for x in vm.get("leaks", []))
    vector = f"AV:L/AC:L/PR:{'L' if user else 'H'}/UI:N/S:U/" + ("C:N/I:N/A:H" if crash else "C:L/I:N/A:N")
    score = cvss(vector)
    writes = k[1] in ("CWE-119", "CWE-121", "CWE-415", "CWE-822")
    spots = {f.get("location") or f["request"]["code"] for f in vm.get("finds", [])}
    combo = ""
    if writes and vm.get("leaks"):
        combo = "Dieser Treiber verrät Kernel-Adressen und beschädigt Speicher. Zusammen könnte das schwerer wiegen als einzeln. Das wurde nicht getestet."
    elif len(spots) > 1:
        combo = f"In diesem Treiber wurden {len(spots)} verschiedene Abstürze gefunden. Bitte alle zusammen melden."
    test = {c["key"]: c["crash"] for c in vm.get("controls", [])}
    return {"kind": k[0], "cwe": k[1], "score": score, "level": level(score), "vector": "CVSS:3.1/" + vector,
            "sure": r["verdict"] == "Fehler bestätigt",
            "proof": ("Windows stürzt ab" if crash else "Der Treiber verrät interne Kernel-Adressen") + (", ausgelöst mit normalen Benutzerrechten" if user else ", Administratorrechte nötig"),
            "maybe": "Solche Fehler können manchmal zu höheren Rechten führen. Das wurde nicht geprüft und nicht bewiesen." if writes else
                     "Eine schwerere Folge als oben ist nicht bewiesen.",
            "combo": combo,
            "program": {"name": vendor, "url": PROGRAMS[vendor]} if vendor in PROGRAMS else None, "broker": BROKER,
            "ready": {"Wiederholbar": r["verdict"] == "Fehler bestätigt" if crash else any(x.get("confirmed") for x in vm.get("leaks", [])),
                      "Ohne Driver Verifier bestätigt": test.get("normal") is True if crash else None}}
