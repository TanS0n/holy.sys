"""Full check: read the code, fuzz in the test VM, form an understandable verdict."""
import datetime, re
import deep, fuzz, severity

RANK = ["Fehler bestätigt", "Starker Hinweis", "Hinweis im Code", "Unvollständig", "Nichts gefunden", "Nicht testbar"]


def check(driver, count=20000, say=lambda t: None, stop=lambda: False):
    say("Ziel wird erfasst: Ghidra liest den Code, das dauert meist 1 bis 5 Minuten")
    try:
        code = deep.analyze(driver["path"])
        cv, cw = deep.judge(code)
    except (RuntimeError, OSError, ValueError) as e:
        code, cv, cw = {"ioctls": [], "findings": []}, "Nicht testbar", str(e)
    if stop():
        vm = {"verdict": "Unvollständig", "why": "Abgebrochen."}
    else:
        try:
            vm = fuzz.campaign(driver["path"], code["ioctls"], code.get("numbers", ()), count, say=say, stop=stop, blocks=code.get("blocks", ()), patterns=code.get("patterns", ()), code=code)
        except (RuntimeError, OSError, ValueError) as e:
            vm = {"verdict": "Nicht testbar", "why": str(e)}
        except fuzz.subprocess.SubprocessError as e:
            vm = {"verdict": "Nicht testbar", "why": f"Die Test-VM meldet einen Fehler: {e}"}
    best = min((vm["verdict"], cv), key=RANK.index)
    return {"driver": driver, "verdict": best, "why": f"Test-VM: {vm['why']} Code: {cw}", "code": code,
            "code_verdict": cv, "vm": vm, "date": datetime.date.today().isoformat()}


def _contact(driver):
    import evidence  # evidence uses full, hence the late import
    return evidence.contact(driver)


def cause(r):
    """Combines crash location, code and control tests into an understandable explanation."""
    vm = r["vm"]
    if not vm.get("request"):
        return ""
    out, spots = [], [int(x, 16) for x in re.findall(r"\+(0x[0-9a-f]+)", " ".join([vm.get("location") or ""] + vm.get("stack", [])))]
    p = next((p for x in spots[:1] for p in r["code"].get("patterns", []) if not p.get("neither") and 0 <= x - int(p["offset"], 16) < p.get("size", 0)), None)
    test = {c["key"]: c["crash"] for c in vm.get("controls", [])}
    if p:
        out.append(f"Der Treiber liest in der Funktion {p['offset']} die Eingabe an Position {p['position']}, eine Längenprüfung ist im Code nicht erkennbar.")
        if vm["request"]["in_size"] <= p["position"]:
            out.append(f"Die auslösende Eingabe ist mit {vm['request']['in_size']} Bytes kürzer. Der Treiber greift also hinter ihr Ende.")
    elif vm.get("bugcheck") in ("0xc1", "0xcd"):
        out.append("Der Treiber greift über das Ende eines reservierten Speicherblocks hinaus.")
    if vm["request"].get("ptr"):
        out.append("Der Treiber benutzt einen vom Programm übergebenen Zeiger, ohne ihn zu prüfen (METHOD_NEITHER).")
    if p and test.get("lang") is False:
        out.append("Dazu passt: Mit langer Eingabe blieb der Absturz aus.")
    if test.get("andere") is False:
        out.append("Andere Anfragecodes lösten ihn im Test nicht aus.")
    if test.get("normal") is True:
        out.append("Er tritt auch unter normalen Bedingungen ohne Driver Verifier auf.")
    elif test.get("normal") is False:
        out.append("Ohne Driver Verifier trat er im Test nicht auf.")
    return " ".join(out)


def text(r):
    vm, out = r["vm"], [f"Urteil: {r['verdict']}", r["why"], ""]
    if c := cause(r):
        out += ["Wahrscheinliche Ursache: " + c, ""]
    for n, f in enumerate(vm.get("finds", []), 1):
        q = f["request"]
        out += [f"Absturz {n}: {q['code']}, {q['in_size']} Bytes Eingabe, {q['out_size']} Bytes Ausgabe", f"Daten: {q['data'] or 'leer'}",
                f"Wiederholt durch: {f.get('how_text') or 'nicht gelungen'} ({f['hits']} von {f['tries']})",
                *[f"  Schritt {k}: " + ("Verbindung neu öffnen, dann " if x["reopen"] else "") + f"{x['code']}, {x['in_size']} Bytes Eingabe, {x['out_size']} Bytes Ausgabe" for k, x in enumerate(f.get("steps", []), 1)],
                f"Fehlercode: {f.get('bugcheck', 'unbekannt')} {f.get('bugcheck_text', '')}",
                f"Absturzstelle: {f.get('location') or 'nicht eindeutig'}", ""]
    for x in vm.get("leaks", []):
        out.append(f"Kernel-Adresse in der Antwort: Anfrage {x['code']}, Position {x['offset']}, {x['count']}-mal gesehen, "
                   + ("lesbar für normale Benutzer" if x["user"] else "lesbar für Administratoren"))
    if vm.get("controls"):
        out += ["Gegenproben:"] + [f"- {c['text']}: " + {True: "Absturz", False: "kein Absturz", None: "ohne Ergebnis"}[c["crash"]] for c in vm["controls"]] + [""]
    if s := vm.get("suspects"):
        out.append("Verdächtige Stellen, gezielt nachgeprüft:")
        hit = {int(x, 16) for x in re.findall(r"\+(0x[0-9a-f]+)", " ".join(str(f.get("location")) for f in vm.get("finds", [])))}
        size = {p["offset"]: p.get("size", 0) for p in r["code"].get("patterns", [])}
        for x in s:
            a = int(x["offset"], 16)
            state = ("Absturz bestätigt" if any(a <= h < a + size.get(x["offset"], 0) for h in hit) else "nicht getestet" if not x["tested"] else
                     "im Test nicht erreicht, bleibt offen" if x["reached"] is False else
                     "Funktion lief im Test, kein Absturz, Verdacht wahrscheinlich unbegründet" if x["reached"] else
                     "kein Absturz, ob die Stelle erreicht wurde, zeigt nur die Gründlichkeit „Lang“")
            out.append(f"- {x['offset']}, Position {x['position']}: {state}")
        out.append("")
    if vm.get("pnp"):
        out += ["Der Treiber brauchte ein Gerät. Holy.sys hat ihm eines vorgetäuscht, echte Hardware war nicht beteiligt.", ""]
    if g := thorough(r):
        out += [f"Gründlichkeit: {g[0]}. {g[1]}", ""]
    out.append("Anfragecodes (Kandidaten): " + (", ".join(r["code"]["ioctls"]) or "keine gefunden"))
    for p in r["code"].get("patterns", []):
        out += ["", f"Muster {p['offset']}: " + ("Zeiger des Programms ohne erkennbare Prüfung" if p.get("neither") else f"Zugriff auf Position {p['position']} ohne erkennbare Längenprüfung"), p["code"]]
    for f in sorted(r["code"]["findings"], key=lambda f: f["check_seen"])[:20]:
        out += ["", f"Stelle {f['offset']}: {', '.join(f['risky'])}, " + ("Prüfung im Pfad vorhanden" if f["check_seen"] else "KEINE Prüfung erkannt"),
                "Weg: " + " > ".join(f["path"]), f["code"]]
    return "\n".join(out)


def thorough(r):
    """How much does the result say? Rates only what the test really reached."""
    vm = r["vm"]
    if "codes_ok" not in vm:
        return None
    ok, all_, taken = vm["codes_ok"], vm["codes"], vm["accepted"]
    level = "gering" if not taken else "gut" if ok >= 0.8 * all_ and taken >= 5000 else "mittel" if ok >= 0.3 * all_ and taken >= 1000 else "gering"
    return level, f"{ok} von {all_} Anfragearten nahm der Treiber an, dabei {taken} von {vm['requests']} Anfragen."


def fields(r):
    vm = r["vm"]
    q = vm.get("request")
    if r["verdict"] != "Fehler bestätigt":
        return {}
    if not q:
        x = next((x for x in vm.get("leaks", []) if x.get("confirmed")), None)
        if not x:
            return {}
        s, a = severity.rate(r, _contact(r["driver"])["name"]), x["request"]
        return {"summary": "Der Treiber verrät in seinen Antworten Kernel-Adressen.", "setup": "Windows in einer isolierten QEMU-VM ohne Netzwerk, frische Kopie je Versuch.",
                "trigger": f"{a['code']}, {a['in_size']} Bytes Eingabe, {a['out_size']} Bytes Ausgabe. Die Adresse steht an Position {x['offset']} der Antwort.",
                "when": "Bei 3 von 3 Wiederholungen", "rights": "Normaler Benutzer (Gerät ließ sich mit eingeschränkten Rechten öffnen)" if x["user"] else "Administrator",
                "cause": "Die Antwort enthält interne Zeiger. Die Werte wechseln bei jedem Neustart und liegen im Kernel-Bereich.",
                "location": f"Antwort auf {x['code']}, Position {x['offset']}", "impact": "Kernel-Adressen sind lesbar, mehr nicht nachgewiesen",
                "severity": f"{s['kind']} ({s['cwe']}). {s['vector']}, Wert {s['score']}." if s else "", "found": r["date"]}
    single = vm.get("how") == "einzeln"
    s = severity.rate(r, _contact(r["driver"])["name"]) if r.get("driver") else None
    data = q["data"] if q["data"].strip("0") else ("nur Nullen" if q["data"] else "leer")
    normal = next((c["crash"] for c in vm.get("controls", []) if c["key"] == "normal"), None)
    return {"summary": {"einzeln": "Eine einzelne Anfrage", "wiederholt": "Eine wiederholt gesendete Anfrage",
                         "kette": "Eine Verkettung mehrerer Anfragen", "gleichzeitig": "Gleichzeitig gesendete Anfragen"}.get(vm.get("how"), "Eine Folge von Anfragen") + " an den Treiber bringt Windows zum Absturz.",
            "setup": "Windows in einer isolierten QEMU-VM ohne Netzwerk, frische Kopie je Versuch. " + ("Das Gerät ist vorgetäuscht (Root-Enumeration), echte Hardware war nicht beteiligt. " if vm.get("pnp") else "") + "Windows überwacht dabei auch den Eingabepuffer (Special Pool, Kennung IoSB). Driver Verifier war "
                     + ("bei der Suche an, der Absturz tritt auch ohne ihn auf." if normal else "an."),
            "trigger": f"{q['code']}, {q['in_size']} Bytes Eingabe, {q['out_size']} Bytes Ausgabe, Daten: {data}"
                       + (", ungültiger Eingabezeiger" if q.get("ptr") else "") + ("" if single else f". Ausgelöst durch {vm.get('how_text')}, dies war die letzte Anfrage davor.")
                       + "".join(f" Schritt {k}: " + ("Verbindung neu öffnen, dann " if x["reopen"] else "") + f"{x['code']} mit {x['in_size']} Bytes." for k, x in enumerate(vm.get("steps", []), 1)),
            "when": f"Bei {vm['hits']} von {vm['tries']} Wiederholungen", "cause": cause(r),
            "rights": "Normaler Benutzer (Gerät ließ sich mit eingeschränkten Rechten öffnen)" if vm.get("user") else "Administrator",
            "location": vm.get("location") or "", "impact": f"Systemabsturz ({vm.get('bugcheck', 'Fehlercode unbekannt')}), mehr nicht nachgewiesen",
            "severity": f"{s['kind']} ({s['cwe']}). {s['vector']}, Wert {s['score']}. {s['combo']}".strip() if s else "",
            "found": r["date"]}
