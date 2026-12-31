import argparse, concurrent.futures, json, os, subprocess, sys
import cover, deep, fetch, full, i18n, lists, needs, programs, report, scanner, similar, unpack, vmsetup, vulndb


def say(text):
    print("..", i18n.t(text), file=sys.stderr, flush=True)


def update(o):
    print("List date:", lists.update()["date"])
    if o.cve:
        print("Entries:", vulndb.update(vulndb.file(), say))
    return 0


def setup(o):
    if o.folder:
        needs.remember(os.path.abspath(o.folder))
    needs.unpack(say)
    if o.download and (keys := fetch.missing()):
        found = fetch.offers(keys)
        for f in found:
            print(f"{f['name']}: {f['size'] / 2 ** 20:.0f} MB, {f['source']}, {f['file']}")
        if input("Download and set up these files? [y/N] ").strip().lower() in ("y", "yes"):
            fetch.get(found, say)
    if o.iso:
        vmsetup.install(os.path.abspath(o.iso), say)
    rows = needs.check()
    for r in rows:
        page = needs.PAGES.get("windows" if r["key"] == "vm" else r["key"], "")
        print(f"{'OK      ' if r['ok'] else 'MISSING '}{i18n.t(r['name'])}" + ("" if r["ok"] else f"\n        {i18n.t(r['text'])}\n        {page}".rstrip()))
    return 0 if all(r["ok"] for r in rows) else 1


def check_programs(o):
    r = programs.scan(os.path.join(os.path.dirname(vulndb.file()), "ausgenutzt.json"), vulndb.file(), say)
    for f in r["found"]:
        print(f"{i18n.t(f['level']):<8}{f['name']}  {f['version']}\n        {i18n.t(f['text'])}\n        {i18n.t(f['next'])}")
    print(i18n.t(f"Fertig: {len(r['programs'])} Programme und alle Dienste geprüft, {len(r['found'])} auffällig."))
    if not os.path.isfile(vulndb.file()):
        print("Note: without the vulnerability database only the services were checked. Download it with: holy update --cve")
    return 0


def compare(o):
    say("Beide Versionen werden mit Ghidra gelesen")
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        r = similar.compare(*ex.map(deep.analyze, (o.old, o.new)))
    for k, name in (("codes_new", "New request codes"), ("codes_gone", "Removed request codes"), ("patterns_new", "New suspicious spots (position)"),
                    ("patterns_gone", "Suspicious spots that are gone (position)"), ("patterns_same", "Unchanged suspicious spots")):
        v = r[k]
        print(f"{name}: {(', '.join(map(str, v)) or '-') if isinstance(v, list) else v}")
    return 0


def extract(o):
    for f in unpack.drivers(o.target, o.folder):
        print(f)
    return 0


def measure(o):
    print(i18n.t(cover.measure(os.path.abspath(o.target), deep.analyze(o.target), o.requests)["text"]))
    return 0


def open_window(p):
    gui = os.path.join(os.path.dirname(sys.executable), "HolySys.exe")
    if getattr(sys, "frozen", False) and os.path.isfile(gui):
        subprocess.Popen([gui])
    else:
        p.print_help()
    return 0


def drivers(o):
    """scan, check, full and report: read drivers and print the result."""
    files = scanner.find_drivers() if o.cmd == "scan" else scanner.collect(o.target)
    res = scanner.scan(files, lists.load())
    if o.cmd == "full":
        for d in res:
            r = full.check(d.dict(), o.requests, say)
            print(i18n.t(full.text(r)))
            if f := full.fields(r):
                print("\n" + report.build(d.dict(), f, "vendor", "en"))
        return 0
    if o.cmd == "report":
        for d in res:
            print(report.build(d.dict(), {"setup": report.windows_version()}, "forum" if o.forum else "vendor",
                               "de" if o.de else "en"))
        return 0
    if o.cmd == "scan" and o.json:
        with open(o.json, "w", encoding="utf-8") as f:
            json.dump([d.dict() | {"status": i18n.t(d.status), "reasons": [i18n.t(r) for r in d.reasons]} for d in res], f, ensure_ascii=False, indent=2)
    show = [d for d in res if d.status != scanner.CLEAN] if o.cmd == "scan" else res
    for d in show:
        print(f"{i18n.t(d.status):<18}{d.score:>3}  {d.name}  {d.version}  {d.company}")
        for r in d.reasons:
            print("                       -", i18n.t(r))
    print(f"{len(res)} checked, {len([d for d in res if d.status != scanner.CLEAN])} hits")
    return 0


COMMANDS = {"update": update, "setup": setup, "programs": check_programs, "compare": compare, "unpack": extract, "cover": measure}


def main():
    i18n.lang = "en"
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(encoding="utf-8" if s.isatty() else None, errors="replace")
    p = argparse.ArgumentParser(prog="holy", description="Holy.sys: check Windows drivers. They are only ever loaded in the test VM.")
    sub = p.add_subparsers(dest="cmd")
    a = sub.add_parser("scan", help="check the drivers on this PC")
    a.add_argument("--json", metavar="FILE", help="save all results")
    a = sub.add_parser("check", help="check a file or folder")
    a.add_argument("target")
    a = sub.add_parser("full", help="full check with Ghidra and the test VM")
    a.add_argument("target")
    a.add_argument("--requests", type=int, default=20000)
    a = sub.add_parser("report", help="print a draft report")
    a.add_argument("target")
    a.add_argument("--forum", action="store_true", help="public version without details")
    a.add_argument("--de", action="store_true", help="in German")
    a = sub.add_parser("programs", help="check installed programs and services")
    a = sub.add_parser("compare", help="compare two versions of a driver")
    a.add_argument("old")
    a.add_argument("new")
    a = sub.add_parser("unpack", help="extract drivers from an installer without running it")
    a.add_argument("target")
    a.add_argument("folder")
    a = sub.add_parser("cover", help="measure how much code the requests reach (slow)")
    a.add_argument("target")
    a.add_argument("--requests", type=int, default=1000)
    a = sub.add_parser("update", help="update the driver lists")
    a.add_argument("--cve", action="store_true", help="also download the vulnerability database (about 300 MB)")
    a = sub.add_parser("setup", help="show what the full check still needs and build the test VM")
    a.add_argument("--iso", metavar="FILE", help="Windows image to build the test VM from (accepts the Microsoft license terms)")
    a.add_argument("--download", action="store_true", help="download missing tools from their official sources, asks first")
    a.add_argument("--folder", help="also look for Ghidra, Java and QEMU in this folder")
    o = p.parse_args()
    if not o.cmd:
        return open_window(p)
    for x in [getattr(o, k) for k in ("target", "old", "new") if hasattr(o, k)]:
        if not os.path.exists(x):
            print("Not found:", x, file=sys.stderr)
            return 2
    return COMMANDS.get(o.cmd, drivers)(o)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
        print("Error:", i18n.t(str(e)), file=sys.stderr)
        sys.exit(1)
