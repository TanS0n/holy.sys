"""Takes a BIOS/UEFI file apart and checks the modules inside. Reads files only, never the chip."""
import contextlib, hashlib, io
import pefile, uefi_firmware

KINDS = {10: "Anwendung", 11: "Boot-Treiber", 12: "Laufzeit-Treiber"}


def modules(data):
    """Finds PE modules in the unpacked firmware tree. Returns (name, bytes)."""
    with contextlib.redirect_stdout(io.StringIO()):
        root = uefi_firmware.AutoParser(data).parse()
    if root is None:
        raise ValueError("Das Format dieser BIOS-Datei wird nicht erkannt.")
    found, stack, seen = [], [(root, "")], set()
    while stack:
        o, name = stack.pop()
        if id(o) in seen:
            continue
        seen.add(id(o))
        kids = [k for k in (getattr(o, "objects", None) or []) if k is not None]
        for k in kids:
            if getattr(k, "name", None) and "User interface" in str(getattr(k, "attrs", {}).get("type_name", "")):
                name = str(k.name)
        label = getattr(o, "name", None)
        for k in kids:
            n = getattr(k, "name", None)
            if type(k).__name__ == "FirmwareFileSystemSection" and k.type == 0x15 and n:
                name = n.decode("utf-16-le", "ignore").strip("\0") if isinstance(n, bytes) else str(n)
        if type(o).__name__ == "FirmwareFileSystemSection" and o.type == 0x10:
            found.append((name or str(label or "unbenannt"), bytes(o.data)))
        stack.extend((k, name) for k in kids)
    return found


def scan(path, lists):
    with open(path, "rb") as f:
        data = f.read(256 * 1024 * 1024 + 1)
    if len(data) > 256 * 1024 * 1024:
        raise ValueError("Die Datei ist zu groß für ein BIOS.")
    out = []
    for name, blob in modules(data):
        at = blob.find(b"MZ")
        if at < 0:
            continue
        blob, sha = blob[at:], hashlib.sha256(blob[at:]).hexdigest()
        kind, why = "Unbekannt", []
        try:
            pe = pefile.PE(data=blob, fast_load=True)
            kind = KINDS.get(pe.OPTIONAL_HEADER.Subsystem, "Anderes Modul")
            if any(s.Characteristics & 0xA0000000 == 0xA0000000 for s in pe.sections):
                why.append("Enthält Bereiche, die zugleich beschreibbar und ausführbar sind")
        except pefile.PEFormatError:
            why.append("Modul ist nicht lesbar")
        hit = lists["hashes"].get(sha)
        if hit:
            why.insert(0, f"Exakter Treffer auf {hit['source']}: {hit['name']}")
        out.append({"name": name, "kind": kind, "size": len(blob), "sha256": sha,
                    "status": "Bekannt" if hit else "Ohne Treffer", "reasons": why})
    if not out:
        raise ValueError("In der Datei wurden keine lesbaren UEFI-Module gefunden, vielleicht ist sie verschlüsselt.")
    return out
