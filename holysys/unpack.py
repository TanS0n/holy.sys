"""Extracts drivers from installers without running them (7-Zip only unpacks)."""
import os, shutil, subprocess
import paths
import deep

INNER = (".exe", ".msi", ".cab", ".zip", ".7z", ".msp")


def seven():
    for p in [os.path.join(d, "7zip", "7z.exe") for d in deep.tool_dirs()] + [
            os.path.join(os.environ.get("ProgramFiles", ""), "7-Zip", "7z.exe")]:
        if os.path.isfile(p):
            return p
    raise RuntimeError("7-Zip wurde nicht gefunden.")


def drivers(path, out, depth=3, limit=8 * 2 ** 30, budget=None):
    """Unpacks nested archives and returns all .sys files. Limits protect against archive bombs."""
    budget = budget or {"files": 40, "n": 0}
    os.makedirs(out, exist_ok=True)
    listing = subprocess.run([seven(), "l", "-slt", "-p", path], capture_output=True, text=True, errors="replace",
                             stdin=subprocess.DEVNULL, creationflags=paths.NOWIN, timeout=120).stdout
    size = sum(int(l[7:]) for l in listing.splitlines() if l.startswith("Size = ") and l[7:].isdigit())
    if size > limit or size > shutil.disk_usage(out).free // 2:
        raise RuntimeError("Der Installer ist entpackt zu groß.")
    subprocess.run([seven(), "x", "-y", "-p", "-bd", "-o" + out, path], capture_output=True, stdin=subprocess.DEVNULL,
                   creationflags=paths.NOWIN, timeout=900)
    found, inner = [], []
    for root, _, names in os.walk(out):
        for n in names:
            p = os.path.join(root, n)
            if os.path.islink(p):
                continue
            if n.lower().endswith(".sys"):
                found.append(p)
            elif n.lower().endswith(INNER):
                inner.append(p)
    if depth > 1:
        for p in sorted(inner, key=os.path.getsize, reverse=True):
            if budget["n"] >= budget["files"]:
                break
            budget["n"] += 1
            try:
                found += drivers(p, p + ".inhalt", depth - 1, limit, budget)
            except (RuntimeError, subprocess.SubprocessError, OSError):
                continue
    return found
