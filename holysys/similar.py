"""Search for related drivers and version comparison through shared code pieces."""
import zlib
import pefile


def prints(path):
    """Fingerprint: checksums of short code pieces, about one in sixteen of them."""
    with pefile.PE(path, fast_load=True) as pe:
        code = b"".join(s.get_data()[:s.Misc_VirtualSize] for s in pe.sections if s.Characteristics & 0x20000000)
    out = set()
    for i in range(0, len(code) - 12):
        if code[i] % 16 == 8:  # content-defined, so that moved code stays the same
            piece = code[i:i + 12]
            if len(set(piece)) > 4:
                h = zlib.crc32(piece)
                if h % 4 == 0:
                    out.add(h)
    return out


def likeness(a, b):
    """0 to 100: share of the smaller fingerprint that is also part of the other one."""
    small = min(len(a), len(b))
    return round(100 * len(a & b) / small) if small >= 40 else 0


def twins(target, drivers, least=50, say=lambda i, n: None):
    """Finds drivers with similar code. Similarity is a hint, not proof of the same bug."""
    base, out, seen = prints(target["path"]), [], {target["sha256"]}
    for i, d in enumerate(drivers):
        say(i + 1, len(drivers))
        if d["sha256"] in seen or not d["sha256"]:
            continue
        seen.add(d["sha256"])
        try:
            n = likeness(base, prints(d["path"]))
        except (OSError, pefile.PEFormatError):
            continue
        if n >= least:
            out.append((n, d))
    return sorted(out, key=lambda x: -x[0])


def compare(old, new):
    """Compares two code analyses (deep.analyze) of the same software in different versions."""
    pos = lambda r: sorted(p["position"] for p in r.get("patterns", []))
    gone, fresh = pos(old), pos(new)
    for p in list(gone):
        if p in fresh:
            gone.remove(p)
            fresh.remove(p)
    return {"codes_new": sorted(set(new["ioctls"]) - set(old["ioctls"])), "codes_gone": sorted(set(old["ioctls"]) - set(new["ioctls"])),
            "patterns_gone": gone, "patterns_new": fresh, "patterns_same": len(pos(new)) - len(fresh)}
