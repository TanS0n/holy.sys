"""Reads driver files and rates them. A driver is never loaded or modified."""
import concurrent.futures
import base64, glob, hashlib, json, os, re, subprocess, tempfile, winreg
import paths
from dataclasses import asdict, dataclass, field

import pefile

KNOWN, SUSPICIOUS, CLEAN, ERROR = "Bekannt", "Verdächtig", "Ohne Treffer", "Nicht lesbar"
ORDER = {KNOWN: 0, SUSPICIOUS: 1, ERROR: 2, CLEAN: 3}
THRESHOLD = 50

PS = r"""
$ErrorActionPreference='SilentlyContinue'
$out=foreach($p in [IO.File]::ReadAllLines($env:HOLY_LIST)){
 $s=Get-AuthenticodeSignature -LiteralPath $p
 $v=[Diagnostics.FileVersionInfo]::GetVersionInfo($p)
 [pscustomobject]@{path=$p;status="$($s.Status)";
  signer=$(if($s.SignerCertificate){$s.SignerCertificate.GetNameInfo('SimpleName',$false)}else{''});
  company="$($v.CompanyName)";version=("{0}.{1}.{2}.{3}" -f $v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart);
  FileName="$($v.OriginalFilename)";ProductName="$($v.ProductName)";InternalName="$($v.InternalName)";FileDescription="$($v.FileDescription)"}
}
[IO.File]::WriteAllText($env:HOLY_OUT,(ConvertTo-Json @($out) -Compress))
"""


@dataclass
class Driver:
    path: str
    name: str
    company: str = ""
    version: str = ""
    description: str = ""
    signer: str = ""
    signature: str = ""
    sha256: str = ""
    authentihash: str = ""
    score: int = 0
    status: str = CLEAN
    reasons: list = field(default_factory=list)
    url: str = ""

    def dict(self):
        return asdict(self)


def _normalize(p):
    p = os.path.expandvars(p.strip().strip('"'))
    root = os.environ.get("SystemRoot", r"C:\Windows")
    if p.startswith("\\??\\"):
        p = p[4:]
    if p.lower().startswith("\\systemroot\\"):
        p = root + p[11:]
    elif p.lower().startswith("system32\\"):
        p = os.path.join(root, p)
    return os.path.normpath(p)


def find_drivers():
    found = {}
    root = os.environ.get("SystemRoot", r"C:\Windows")
    for p in glob.glob(os.path.join(root, "System32", "drivers", "*.sys")):
        found[p.lower()] = p
    key = r"SYSTEM\CurrentControlSet\Services"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
        for i in range(winreg.QueryInfoKey(k)[0]):
            try:
                with winreg.OpenKey(k, winreg.EnumKey(k, i)) as s:
                    if winreg.QueryValueEx(s, "Type")[0] not in (1, 2):
                        continue
                    p = _normalize(winreg.QueryValueEx(s, "ImagePath")[0])
            except OSError:
                continue
            if os.path.isfile(p):
                found.setdefault(p.lower(), p)
    return sorted(found.values(), key=str.lower)


def collect(target):
    if os.path.isdir(target):
        return sorted(os.path.join(d, f) for d, _, fs in os.walk(target) for f in fs
                      if f.lower().endswith(".sys"))
    return [os.path.abspath(target)]


def file_info(files):
    """Signature (including catalog signatures) and version data through Windows itself."""
    with tempfile.TemporaryDirectory(prefix="holysys") as t:
        src, out = os.path.join(t, "in.txt"), os.path.join(t, "out.json")
        with open(src, "w", encoding="utf-8") as f:
            f.write("\n".join(files))
        exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                           r"System32\WindowsPowerShell\v1.0\powershell.exe")
        env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
        env.update(HOLY_LIST=src, HOLY_OUT=out)
        subprocess.run([exe, "-NoProfile", "-NonInteractive", "-EncodedCommand",
                        base64.b64encode(PS.encode("utf-16-le")).decode()],
                       env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, creationflags=paths.NOWIN, timeout=900, check=True)
        with open(out, encoding="utf-8-sig") as f:
            return {r["path"].lower(): r for r in json.load(f)}


def authentihash(data, pe):
    checksum = pe.OPTIONAL_HEADER.get_file_offset() + 64
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    entry = sec.get_file_offset()
    end = sec.VirtualAddress if sec.VirtualAddress and sec.Size else len(data)
    body = data[:checksum] + data[checksum + 4:entry] + data[entry + 8:end]
    body += b"\0" * (-end % 8)
    return hashlib.sha256(body).hexdigest(), hashlib.sha1(body).hexdigest()


def _ver(s):
    return tuple(int(x) for x in (re.findall(r"\d+", s or "") + ["0"] * 4)[:4])


def match_rules(info, rules):
    v = _ver(info.get("version"))
    for r in rules:
        value = (info.get(r["field"]) or "").lower().removesuffix(".mui")
        if value and value == r["value"]:
            if (not r["min"] or v >= _ver(r["min"])) and (not r["max"] or v <= _ver(r["max"])):
                yield r


def heuristics(data, pe):
    """Static hints. They show capabilities, not proven bugs."""
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    imp = {i.name.decode("ascii", "ignore") for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
           for i in d.imports if i.name}
    code = b"".join(s.get_data() for s in pe.sections if s.Characteristics & 0x20000000)
    text = lambda s: s.encode("utf-16-le") in data
    score, why = 0, []

    def add(points, reason):
        nonlocal score
        score += points
        why.append(reason)

    if imp & {"MmMapIoSpace", "MmMapIoSpaceEx"}:
        add(30, "Kann physischen Speicher einblenden (MmMapIoSpace)")
    if text("\\Device\\PhysicalMemory") and "ZwMapViewOfSection" in imp:
        add(35, "Greift auf \\Device\\PhysicalMemory zu")
    if imp & {"MmCopyMemory", "MmCopyVirtualMemory"}:
        add(20, "Kann fremden Speicher kopieren (MmCopyMemory/MmCopyVirtualMemory)")
    if "ZwTerminateProcess" in imp and imp & {"ZwOpenProcess", "PsLookupProcessByProcessId", "ObOpenObjectByPointer"}:
        add(20, "Kann andere Prozesse beenden (ZwTerminateProcess)")
    if re.search(rb"\x48\xc1\xea\x20.{0,12}?\x0f\x30", code, re.S):
        add(20, "Schreibt CPU-Register (WRMSR)")
    elif b"\x0f\x32\x48\xc1\xe2\x20" in code:
        add(10, "Liest CPU-Register (RDMSR)")
    if imp & {"HalSetBusDataByOffset", "HalSetBusData"}:
        add(10, "Schreibt PCI-Konfiguration (HalSetBusData)")
    if not score:
        return 0, []
    if "IoCreateSymbolicLink" in imp and imp & {"IoCreateDevice", "IoCreateDeviceSecure"}:
        if "IoCreateDeviceSecure" in imp or text("D:P"):
            add(5, "Von Programmen ansprechbar, Zugriffsbeschränkung vorhanden")
        else:
            add(25, "Von Programmen ansprechbar, keine Zugriffsbeschränkung erkennbar")
    elif "WdfVersionBind" in imp:
        add(5, "Nutzt WDF, Zugriffsregeln sind statisch nicht erkennbar")
    else:
        score //= 2
        why.append("Kein direkt ansprechbares Device erkannt")
    return min(score, 100), why


def analyze(path, info, lists):
    d = Driver(path=path, name=os.path.basename(path), company=info.get("company", "").strip(),
               version=info.get("version", ""), description=info.get("FileDescription", "").strip(),
               signer=info.get("signer", ""), signature=info.get("status") or "Unbekannt")
    try:
        with open(path, "rb") as f:
            data = f.read()
        d.sha256 = hashlib.sha256(data).hexdigest()
        candidates = [d.sha256, hashlib.sha1(data).hexdigest()]
        pe = pefile.PE(data=data, fast_load=True)
    except (OSError, pefile.PEFormatError) as e:
        d.status, d.reasons = ERROR, [f"Datei konnte nicht gelesen werden: {type(e).__name__}"]
        return d
    try:
        d.authentihash, a1 = authentihash(data, pe)
        candidates += [d.authentihash, a1]
        d.score, d.reasons = heuristics(data, pe)
    except Exception as e:  # damaged PE files must not abort the scan
        d.reasons.append(f"Analyse unvollständig: {type(e).__name__}")
    # pe.close() is missing on purpose: there is no open file, but it would walk the whole memory every time
    inbox = d.signature == "Valid" and d.signer == "Microsoft Windows"
    if d.score >= THRESHOLD and not inbox:
        d.status = SUSPICIOUS
    hits = [lists["hashes"][h] for h in candidates if h in lists["hashes"]]
    if hits:
        h = hits[0]
        kind = "bösartig" if h["category"] == "malicious" else "verwundbar"
        d.status, d.url = KNOWN, h["url"]
        d.reasons.insert(0, f"Exakter Treffer auf {h['source']} ({kind}): {h['name']}")
    elif rules := list(match_rules(info, lists["rules"])):
        if any(r["deny"] for r in rules):
            d.status = KNOWN
            d.reasons.insert(0, "Name und Version stehen auf der Microsoft-Blockliste")
        elif not inbox:
            d.status = SUSPICIOUS
            d.reasons.insert(0, "Name und Version passen zu einer Microsoft-Blockregel, "
                                "der Unterzeichner wurde nicht abgeglichen")
    if d.status != KNOWN and d.signature != "Valid":
        d.reasons.append(f"Signatur nicht gültig ({d.signature})")
    return d


def scan(files, lists, progress=lambda done, total, text: None):
    if not files:
        return []
    progress(0, len(files), "Ziel wird erfasst: Signaturen werden gelesen")
    # read signatures in four groups at once, distributed in turn
    parts = [x for x in (files[k::4] for k in range(4)) if x] if len(files) > 40 else [files]
    infos = {}
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        for got in ex.map(file_info, parts):
            infos |= got
    out = []
    for i, p in enumerate(files, 1):
        out.append(analyze(p, infos.get(p.lower(), {}), lists))
        progress(i, len(files), f"Prüfe {os.path.basename(p)}")
    return sorted(out, key=lambda d: (ORDER[d.status], -d.score, d.name.lower()))
