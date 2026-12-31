"""Checks installed programs and services. Read-only, changes nothing and sends no program list."""
import base64, json, os, re, subprocess, tempfile, winreg
import paths
import net, vulndb

KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
# permissions are checked by security identifiers, so it works in every Windows language
PS = r"""
$ErrorActionPreference='SilentlyContinue'
$weak='S-1-1-0','S-1-5-11','S-1-5-32-545','S-1-5-4'
function Bad($p,[switch]$dir){
 $a=Get-Acl -LiteralPath $p; if(!$a){return $false}
 $mask=if($dir){0x2 -bor 0x40 -bor 0x40000 -bor 0x80000}else{0x2 -bor 0x4 -bor 0x40000 -bor 0x80000}
 $deny=0;$allow=0
 foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  if($weak -notcontains $r.IdentityReference.Value){continue}
  if($r.PropagationFlags -band 2){continue}
  $v=[int64]$r.FileSystemRights; if($v -band 0x10000000 -or $v -band 0x40000000){$v=$v -bor 0xC0046}
  if($r.AccessControlType -eq 'Deny'){$deny=$deny -bor $v}else{$allow=$allow -bor $v}
 }
 return [bool](($allow -band (-bnot $deny)) -band $mask)
}
$out=foreach($s in Get-CimInstance Win32_Service){
 $c=$s.PathName; if(!$c){continue}
 $exe=if($c -match '^\s*"([^"]+)"'){$Matches[1]}elseif($c -match '^(.+?\.exe)(\s|$)'){$Matches[1]}else{$c}
 $exe=[Environment]::ExpandEnvironmentVariables($exe); $ok=Test-Path -LiteralPath $exe -PathType Leaf
 $d=Split-Path $exe
 [pscustomobject]@{name=$s.Name;title="$($s.DisplayName)";cmd="$c";exe=$exe;exists=$ok;account="$($s.StartName)";mode="$($s.StartMode)";
  file=$(if($ok){Bad $exe}else{$false});folder=$(if($ok){Bad $d -dir}else{$false});company=$(if($ok){"$((Get-Item -LiteralPath $exe).VersionInfo.CompanyName)"}else{''});
  version=$(if($ok){"$((Get-Item -LiteralPath $exe).VersionInfo.FileVersion)"}else{''})}
}
[IO.File]::WriteAllText($env:HOLY_OUT,(ConvertTo-Json @($out) -Compress))
"""


def installed():
    out = {}
    for root, flag in ((winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY), (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY), (winreg.HKEY_CURRENT_USER, 0)):
        try:
            key = winreg.OpenKey(root, UNINSTALL, 0, winreg.KEY_READ | flag)
        except OSError:
            continue
        with key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                try:
                    with winreg.OpenKey(key, winreg.EnumKey(key, i)) as k:
                        def get(n):
                            try:
                                return str(winreg.QueryValueEx(k, n)[0]).strip()
                            except OSError:
                                return ""
                        if get("DisplayName") and get("SystemComponent") != "1" and not get("ParentKeyName"):
                            p = {"name": get("DisplayName"), "version": get("DisplayVersion"), "company": get("Publisher")}
                            out[(p["name"].lower(), p["version"])] = p
                except OSError:
                    continue
    return sorted(out.values(), key=lambda p: p["name"].lower())


def services():
    with tempfile.TemporaryDirectory() as t:
        path = os.path.join(t, "out.json")
        ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\WindowsPowerShell\v1.0\powershell.exe")
        subprocess.run([ps, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.b64encode(PS.encode("utf-16-le")).decode()],
                       env=os.environ | {"HOLY_OUT": path}, stdin=subprocess.DEVNULL, capture_output=True, creationflags=paths.NOWIN, timeout=300)
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
    return data if isinstance(data, list) else [data]


def unquoted(cmd):
    """Path with spaces and without quotes: Windows then also tries shorter paths."""
    m = re.match(r"\s*([A-Za-z]:\\.+?\.exe)(\s|$)", cmd, re.I)
    return bool(m and " " in m[1])


def kev(cache, fetch=None):
    if fetch:
        data = fetch()
    else:
        try:
            with net.download(KEV, 60) as r:
                data = json.loads(r.read())
            if len(data["vulnerabilities"]) < 500:
                raise ValueError("unvollständig")
            with open(cache + ".teil", "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(cache + ".teil", cache)
        except (OSError, ValueError, KeyError):
            if not os.path.isfile(cache):
                return None
            with open(cache, encoding="utf-8") as f:
                data = json.load(f)
    return data["vulnerabilities"]


def scan(cache, base, say=lambda t: None, fetch=None):
    say("Installierte Programme werden gelesen")
    progs = installed()
    say("Dienste und ihre Dateirechte werden geprüft")
    found = []
    for s in services():
        if s["file"] or s["folder"]:
            what = "Die Programmdatei" if s["file"] else "Der Programmordner"
            system = s["account"].lower() in ("localsystem", "nt authority\\system", "")
            found.append({"level": "hoch" if system else "mittel", "name": s["title"] or s["name"], "company": s["company"], "version": s["version"], "path": s["exe"],
                          "text": f"{what} dieses Dienstes darf von normalen Benutzern verändert werden. Der Dienst läuft als {s['account'] or 'LocalSystem'}.",
                          "next": "Rechte von Hand nachprüfen, neueste Version testen, dann dem Hersteller melden."})
        elif unquoted(s["cmd"]):
            found.append({"level": "niedrig", "name": s["title"] or s["name"], "company": s["company"], "version": s["version"], "path": s["exe"],
                          "text": "Der Dienstpfad enthält Leerzeichen, steht aber nicht in Anführungszeichen.",
                          "next": "Meist nur ausnutzbar, wenn normale Benutzer in einen der Ordner davor schreiben dürfen."})
    say("Programme werden mit der lokalen Schwachstellen-Datenbank verglichen")
    known = kev(cache, fetch) or []
    used = {v["cveID"] for v in known}
    for p in progs:
        if h := vulndb.lookup(base, p):
            bad = [c for c in h if c["id"] in used]
            top = max((c["score"] or 0) for c in h)
            fixed = sorted({c["fixed"] for c in h if c["fixed"]}, key=vulndb.ver)
            found.append({"level": "hoch" if bad or top >= 7 else "mittel", "name": p["name"], "company": p["company"], "version": p["version"], "path": "", "cves": h,
                          "text": f"Für diese Version sind {len(h)} Schwachstellen bekannt, höchster Wert {top}." + (f" {len(bad)} davon werden aktiv ausgenutzt." if bad else ""),
                          "next": f"Auf Version {fixed[-1]} oder neuer aktualisieren." if fixed else "Neueste Version installieren."})
    order = ["hoch", "mittel", "niedrig"]
    return {"programs": progs, "found": sorted(found, key=lambda f: order.index(f["level"])), "kev": bool(known)}
