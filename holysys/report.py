"""Report templates. Missing information is marked and never made up."""
import os, platform, re, sys
import i18n

FIELDS = [  # key, label in the user interface, German, English
    ("summary", "Zusammenfassung", "Zusammenfassung", "Summary"),
    ("setup", "Versuchsaufbau", "Versuchsaufbau", "Test setup"),
    ("trigger", "Auslösende Anfrage", "Auslöser", "Trigger"),
    ("when", "Wann tritt der Fehler auf?", "Auftreten", "Reproducibility"),
    ("rights", "Nötige Rechte", "Nötige Rechte", "Required privileges"),
    ("location", "Absturzstelle", "Absturzstelle", "Crash location"),
    ("cause", "Wahrscheinliche Ursache", "Wahrscheinliche Ursache", "Probable root cause"),
    ("impact", "Nachgewiesene Auswirkung", "Auswirkung", "Demonstrated impact"),
    ("severity", "Schwere", "Einschätzung der Schwere", "Severity estimate"),
    ("found", "Gefunden am", "Gefunden am", "Discovered on"),
    ("vendor", "Hersteller informiert am", "Hersteller informiert am", "Vendor notified on"),
]
TEXT = {
    "de": dict(title="Schwachstellenmeldung", affected="Betroffener Treiber", file="Datei", company="Hersteller",
               version="Version", signer="Signiert von", hints="Statische Hinweise",
               note="Automatisch erkannt. Diese Hinweise zeigen Fähigkeiten des Treibers und sind kein Nachweis einer Schwachstelle.",
               missing="FEHLT", withheld="Details sind dem Hersteller vorbehalten und werden hier nicht veröffentlicht.",
               tool="Verwendetes Werkzeug"),
    "en": dict(title="Vulnerability report", affected="Affected driver", file="File", company="Vendor",
               version="Version", signer="Signed by", hints="Static indicators",
               note="Detected automatically. These indicators show driver capabilities and do not prove a vulnerability.",
               missing="MISSING", withheld="Details are reserved for the vendor and are not published here.",
               tool="Tool used"),
}
COMMON = {"root", "admin", "administrator", "user", "benutzer", "test", "default", "public", "gast", "guest"}


def windows_version():
    v = sys.getwindowsversion()
    return f"Windows {'11' if v.build >= 22000 else '10'}, Build {v.build}, {platform.machine()}"


def redact(s):
    s = re.sub(r"(?i)(\\users\\)[^\\\r\n]+", r"\1<user>", s)
    for env, repl in (("COMPUTERNAME", "<pc>"), ("USERNAME", "<user>")):
        v = os.environ.get(env, "")
        if len(v) >= 3 and v.lower() not in COMMON:
            s = re.sub(rf"(?i)(?<!\w){re.escape(v)}(?!\w)", lambda _: repl, s)
    return s


def missing(values):
    return [ui for key, ui, _, _ in FIELDS if not values.get(key, "").strip()]


def build(driver, values, kind="vendor", lang="de", fmt="Markdown"):
    t = TEXT[lang]
    get = lambda k, d="": (driver.get(k) if driver else d) or ""
    gap = lambda s, label: redact(s.strip()) if s and s.strip() else f"[{t['missing']}: {label}]"

    def head(s, level=2):
        return {"Markdown": "#" * level + " " + s, "BBCode": f"[b]{s}[/b]"}.get(fmt, s + "\n" + "-" * len(s))

    def bullets(rows):
        if fmt == "BBCode":
            return "[list]\n" + "\n".join(f"[*]{r}" for r in rows) + "\n[/list]"
        return "\n".join(f"- {r}" for r in rows)

    parts = [head(f"{t['title']}: {gap(get('name'), t['file'])} {get('version')}".strip(), 1), head(t["affected"]),
             bullets([f"{label}: {gap(get(k), label)}" for k, label in
                      (("name", t["file"]), ("company", t["company"]), ("version", t["version"]),
                       ("signer", t["signer"]), ("sha256", "SHA-256"))])]
    for key, _, de, en in FIELDS:
        label = de if lang == "de" else en
        value = values.get(key, "")
        value = gap(i18n.translate(value, lang), label)
        if kind == "forum" and key in ("trigger", "location", "cause"):
            value = t["withheld"]
        parts += [head(label), value]
    reasons = get("reasons", []) or []
    if reasons:
        reasons = [i18n.translate(r, lang) for r in reasons]
        parts += [head(t["hints"]), t["note"], bullets(reasons)]
    parts.append(f"{t['tool']}: Holy.sys 1.0")
    return "\n\n".join(parts) + "\n"
